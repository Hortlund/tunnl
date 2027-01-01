package server

import (
	"context"
	"database/sql"
	"errors"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
	"golang.org/x/time/rate"
)

type PortalConfig struct {
	Mode, Issuer, ClientID, Secret string
	Emails                         []string
	Plans                          Plans
	MonthlyBytes                   int64
	UniqueEmail                    bool
	SignupsPerDay                  int
	Limit, RPS, EgressMiB          int
}

func (p PortalConfig) validate(c Config) error {
	if p.Plans != nil && p.Mode != "open" {
		return errors.New("account plans require open registration")
	}
	if p.Mode == "" {
		return nil
	}
	if c.HTTPSAddr == "" || (!c.ACMEEnabled && c.TLSCert == "") || (c.AdminAddr == "" && !c.AdminPublic) {
		return errors.New("accounts require HTTPS with a configured certificate and an admin listener")
	}
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || p.ClientID == "" || p.Secret == "" {
		return errors.New("configure an HTTPS OIDC issuer, client ID and secret")
	}
	if p.MonthlyBytes < 0 || p.MonthlyBytes > 1e15 || p.SignupsPerDay < 0 {
		return errors.New("invalid monthly byte or signup limit")
	}
	if p.EgressMiB < 0 || p.EgressMiB > 1024 {
		return errors.New("account egress must be between 0 and 1024 MiB/s")
	}
	if p.Limit < 1 || p.Limit > 100 || p.RPS < 1 || p.RPS > 10000 {
		return errors.New("account limits must be 1–100 tunnels and 1–10000 requests per second")
	}
	switch p.Mode {
	case "private":
		if len(p.Emails) == 0 {
			return errors.New("private accounts require TUNNL_ALLOWED_EMAILS")
		}
		for _, email := range p.Emails {
			if !validEmail(email) {
				return errors.New("invalid allowed email address")
			}
		}
	case "open":
		if p.Plans != nil {
			return p.Plans.Validate(p.limits())
		}
	default:
		return errors.New("TUNNL_ACCOUNTS must be private, open or empty")
	}
	return nil
}

func validEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return len(s) <= 254 && err == nil && a.Address == s
}
func (p PortalConfig) allowed(email string) bool {
	return email != "" && p.Mode == "open" || p.Mode == "private" && slices.ContainsFunc(p.Emails, func(v string) bool { return strings.EqualFold(email, v) })
}

func (p PortalConfig) active(a store.Account) bool {
	return !a.Suspended && a.Issuer == p.Issuer && p.allowed(a.Email)
}

var errLimit = errors.New("account reservation limit reached")
var errCapacity = errors.New("account tunnel limit reached")

type usage struct {
	shared     atomic.Bool
	db         *store.Store
	owner      string
	monthly    atomic.Int64
	limiter    *rate.Limiter
	egress     *rate.Limiter
	concurrent atomic.Int64
	limits     Limits
	validUntil int64     // entitlement deadline, guarded by tokenMu
	last       time.Time // registration time, guarded by tokenMu
}

func (u *usage) acquire() bool {
	if u.limiter != nil && !u.limiter.Allow() {
		return false
	}
	if u.concurrent.Add(1) > 64 && u.limiter != nil {
		u.release()
		return false
	}
	return true
}
func (u *usage) release() { u.concurrent.Add(-1) }

// Caller holds tokenMu through registration, including the reservation write.
func (p *portal) authorizeTunnel(ctx context.Context, hash, domain string) (string, *usage, error) {
	return p.authorize(ctx, hash, domain, nil)
}
func (p *portal) authorize(ctx context.Context, hash, domain string, expires *int64) (string, *usage, error) {
	a, until, err := p.loginToken(ctx, hash, domain)
	if expires != nil {
		*expires = until
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && !p.cfg.active(a) {
		return "", nil, errAuthentication
	}
	if err != nil {
		return "", nil, err
	}
	owner := a.Owner()
	tier, err := p.resolveTier(ctx, a)
	if err != nil {
		return "", nil, err
	}
	p.syncUsage(owner, tier)
	if domain != "" {
		names, err := p.s.store.OwnedDomains(ctx, owner)
		if err != nil {
			return "", nil, err
		}
		// Retain ownership on downgrade. Only the first names in stable
		// alphabetical order can connect until the owner releases extras.
		if len(names) >= tier.Limit && !slices.Contains(names[:tier.Limit], domain) {
			return "", nil, errLimit
		}
	}
	if p.s.registry.activeForOwner(owner, domain) >= tier.Limit {
		return "", nil, errCapacity
	}
	u := p.usage[owner]
	if u == nil {
		u = newUsage(p.s.store, owner, tier.Limits)
		p.usage[owner] = u
	}
	u.last = time.Now()
	u.validUntil = tier.ValidUntil
	return owner, u, nil
}

func (s *Server) Suspend(ctx context.Context, id string, suspended bool) error {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	if err := s.store.SetSuspended(ctx, id, suspended); err != nil {
		return errors.New("could not update account")
	}
	if suspended {
		s.registry.disconnectAccount((store.Account{ID: id}).Owner())
	}
	return nil
}

func (s *Server) Accounts(ctx context.Context, after string) ([]store.Account, error) {
	accounts, err := s.store.Accounts(ctx, after)
	return s.describeAccounts(accounts), err
}
func (s *Server) describeAccounts(accounts []store.Account) []store.Account {
	for i, a := range accounts {
		cfg := s.config.Portal
		switch {
		case a.Issuer != cfg.Issuer || !cfg.allowed(a.Email):
			accounts[i].Status = "disabled"
		case cfg.Plans != nil:
			accounts[i].Status = cfg.tier(a).Name
		case a.Suspended:
			accounts[i].Status = "disabled"
		default:
			accounts[i].Status = "active"
		}
	}
	return accounts
}
func (s *Server) Audit(ctx context.Context) ([]store.Event, error) {
	return s.store.Audit(ctx)
}

// Registration and billing update the shared deadline under tokenMu.
// Suspension, token changes and identity revocation disconnect immediately.
// Only the passage of time can invalidate a remaining session.
func (p *portal) sweep() {
	p.s.tokenMu.Lock()
	now := time.Now()
	active := make(map[string]bool)
	expired := p.s.registry.detach(func(v *session) bool {
		if v.usage == nil {
			return false
		}
		if v.usage.validUntil != 0 && v.usage.validUntil <= now.Unix() {
			return true
		}
		active[v.owner] = true
		return false
	})
	for owner, u := range p.usage {
		if !active[owner] && u.concurrent.Load() == 0 && now.Sub(u.last) > time.Minute {
			delete(p.usage, owner)
		}
	}
	p.s.tokenMu.Unlock()
	closeRevoked(expired)
}

func (p *portal) run(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	if p.billing.Run != nil {
		go p.billing.Run(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			p.sweep()
		}
	}
}

func (p PortalConfig) egress() int {
	if p.EgressMiB == 0 {
		return 8
	}
	return p.EgressMiB
}

// Pace response payloads across every connection for the same account.
// The relay's ordinary Copy buffers fit within a single burst.
func (u *usage) pace(ctx context.Context, n int) error {
	if u == nil || u.egress == nil {
		return nil
	}
	for n > 0 {
		size := min(n, u.egress.Burst())
		if err := u.egress.WaitN(ctx, size); err != nil {
			return err
		}
		n -= size
	}
	return nil
}
