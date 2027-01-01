package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/time/rate"
)

var errExpired = errors.New("access has expired")

func prefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	for _, part := range strings.Split(list, ",") {
		raw := strings.TrimSpace(part)
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			ip, e := netip.ParseAddr(raw)
			if e != nil || ip.Zone() != "" {
				return nil, err
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Addr().Is4In6() || len(out) >= 32 {
			return nil, errors.New("use up to 32 IPv4 or IPv6 networks")
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

type access struct {
	rule        store.VisitorRule
	allow, deny []netip.Prefix
	attempts    *rate.Limiter
	verified    *atomic.Pointer[string]
}

func parseRule(v store.VisitorRule) (access, error) {
	a := access{rule: v}
	var err error
	if a.allow, err = prefixes(v.Allow); err != nil {
		return access{}, err
	}
	if a.deny, err = prefixes(v.Deny); err != nil {
		return access{}, err
	}
	if v.Password != "" {
		a.attempts = rate.NewLimiter(3, 10)
		a.verified = &atomic.Pointer[string]{}
	}
	return a, nil
}

// Use the socket peer only. A visitor-supplied forwarding header must never
// grant access. The relay password is consumed here, never sent upstream.
func (a access) authorize(w http.ResponseWriter, r *http.Request) int {
	if a.rule.Expires > 0 && time.Now().Unix() >= a.rule.Expires {
		return http.StatusGone
	}
	if len(a.allow)+len(a.deny) > 0 {
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return http.StatusForbidden
		}
		matches := func(p netip.Prefix) bool { return p.Contains(addr.Addr().Unmap()) }
		if slices.ContainsFunc(a.deny, matches) || len(a.allow) > 0 && !slices.ContainsFunc(a.allow, matches) {
			return http.StatusForbidden
		}
	}
	if a.rule.Password == "" {
		return 0
	}
	if r.TLS == nil {
		return http.StatusForbidden
	}
	name, secret, ok := r.BasicAuth()
	if ok && name == "tunnl" && len(secret) <= 72 {
		// Do not charge a separate bcrypt attempt for every page asset.
		digest := hashToken(secret)
		if prior := a.verified.Load(); prior != nil && constantTimeEqual(*prior, digest) {
			r.Header.Del("Authorization")
			return 0
		}
		if !a.attempts.Allow() {
			w.Header().Set("Retry-After", "1")
			return 429
		}
		if bcrypt.CompareHashAndPassword([]byte(a.rule.Password), []byte(secret)) == nil {
			a.verified.Store(&digest)
			r.Header.Del("Authorization")
			return 0
		}
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="tunnl", charset="UTF-8"`)
	return http.StatusUnauthorized
}

func (s *Server) updateRule(ctx context.Context, actor, owner, domain, revision, password string, clear bool, v store.VisitorRule) error {
	if _, err := parseRule(v); err != nil {
		return err
	}
	if v.Expires < 0 || v.Expires > 253402300799 {
		return errExpired
	}
	var digest []byte
	if password != "" {
		if clear || len(password) < 12 || len(password) > 72 {
			return errors.New("password must be 12 to 72 bytes")
		}
		var err error
		digest, err = bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
	}
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	current, err := s.store.Rule(ctx, domain)
	if err != nil {
		return err
	}
	v.Password = current.Password
	if clear || len(digest) > 0 {
		v.Password = string(digest)
	}
	if err = s.store.SaveRule(ctx, actor, owner, domain, revision, v); err != nil {
		return err
	}
	s.registry.disconnect(func(sess *session) bool { return sess.domain == domain })
	return nil
}

func deadline(a, b int64) int64 {
	if a == 0 {
		return b
	}
	if b == 0 {
		return a
	}
	return min(a, b)
}

func (p *portal) resolveTier(ctx context.Context, a store.Account) (Tier, error) {
	tier := p.cfg.tier(a)
	v, err := p.s.store.Allowance(ctx, a.Owner())
	if err != nil {
		return Tier{}, err
	}
	if v.Tunnels > 0 {
		tier.Limit = v.Tunnels
	}
	if v.RPS > 0 {
		tier.RPS = v.RPS
	}
	if v.MiB > 0 {
		tier.EgressMiB = v.MiB
	}
	if v.Monthly > 0 {
		tier.MonthlyBytes = v.Monthly
	}
	return tier, nil
}

func (s *Server) managedUsage(ctx context.Context, hash, domain string) (*usage, int64, error) {
	id, err := s.store.ManagedID(ctx, hash)
	if err != nil || id == "" {
		return nil, 0, err
	}
	owner := "token:" + id
	v, err := s.store.Allowance(ctx, owner)
	if err != nil {
		return nil, 0, err
	}
	if v.Expires > 0 && v.Expires <= time.Now().Unix() {
		return nil, 0, errExpired
	}
	if v.Scope != "" && domain != v.Scope {
		return nil, 0, errAuthentication
	}
	if v.Tunnels > 0 {
		if domain != "" {
			names, err := s.store.OwnedDomains(ctx, hash)
			if err != nil {
				return nil, 0, err
			}
			if len(names) >= v.Tunnels && !slices.Contains(names[:v.Tunnels], domain) {
				return nil, 0, errLimit
			}
		}
		count := 0
		for _, session := range s.registry.snapshot() {
			if session.tokenHash == hash && session.domain != domain && s.registry.connected(session.domain) {
				count++
			}
		}
		if count >= v.Tunnels {
			return nil, 0, errCapacity
		}
	}
	if s.managed == nil {
		s.managed = map[string]*usage{}
	}
	u := s.managed[owner]
	if u == nil {
		u = newUsage(s.store, owner, Limits{Limit: v.Tunnels, RPS: v.RPS, EgressMiB: v.MiB, MonthlyBytes: v.Monthly})
		s.managed[owner] = u
	}
	u.last = time.Now()
	return u, v.Expires, nil
}

func newUsage(db *store.Store, owner string, limits Limits) *usage {
	u := &usage{db: db, owner: owner, limits: limits}
	u.monthly.Store(limits.MonthlyBytes)
	if limits.RPS > 0 {
		u.limiter = rate.NewLimiter(rate.Limit(limits.RPS), limits.RPS)
	}
	if limits.EgressMiB > 0 {
		mib := limits.EgressMiB << 20
		u.egress = rate.NewLimiter(rate.Limit(mib), mib)
	}
	return u
}
func (u *usage) meter(ctx context.Context, n, requests int64) error {
	if u == nil || u.db == nil {
		return nil
	}
	return u.db.Meter(ctx, u.owner, time.Now(), n, requests, u.monthly.Load())
}

func (p *portal) loginToken(ctx context.Context, hash, domain string) (store.Account, int64, error) {
	a, err := p.s.store.AccountByToken(ctx, hash)
	if errors.Is(err, sql.ErrNoRows) {
		return p.s.store.DeviceLogin(ctx, hash, domain)
	}
	return a, 0, err
}

// Charge the available tail of the quota on the final write. Never issue an
// unmetered retry if another stream consumes the remaining allowance first.
func (u *usage) charge(ctx context.Context, n int) (int, error) {
	if n == 0 || u == nil || u.db == nil {
		return n, nil
	}
	now := time.Now()
	limit := u.monthly.Load()
	err := u.db.Meter(ctx, u.owner, now, int64(n), 0, limit)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, store.ErrQuota) {
		report, readErr := u.db.Usage(ctx, u.owner, now)
		if readErr != nil {
			return 0, readErr
		}
		left := limit - report.Bytes
		if left > 0 && left < int64(n) && u.db.Meter(ctx, u.owner, now, left, 0, limit) == nil {
			return int(left), store.ErrQuota
		}
	}
	return 0, err
}

func (s *Server) housekeeping(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		s.checkForRelease(ctx)
		now := time.Now()
		if err := s.store.Prune(ctx, now, s.config.AuditDays); err != nil && ctx.Err() == nil {
			s.logger.Warn("usage and audit retention failed")
		}
		s.tokenMu.Lock()
		live := map[*usage]bool{}
		s.registry.mu.RLock()
		for _, v := range s.registry.sessions {
			live[v.usage] = true
		}
		s.registry.mu.RUnlock()
		for k, u := range s.managed {
			if !live[u] && u.concurrent.Load() == 0 && now.Sub(u.last) > time.Minute {
				delete(s.managed, k)
			}
		}
		s.tokenMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
