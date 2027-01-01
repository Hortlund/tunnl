package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
	"golang.org/x/time/rate"
)

// Limits apply to the entire account across all its sessions.
type Limits struct {
	Limit, RPS, EgressMiB int
}

type Tier struct {
	Limits
	Name       string
	ValidUntil int64 // Zero means no expiry.
}

// Plans is an optional extension supplied by the embedding binary.
// Tier must be deterministic and local. The relay calls it under tokenMu.
type Plans interface {
	Validate(Limits) error
	Tier(store.Account, Limits, time.Time) Tier
	Connect(BillingHost) Billing
}

type BillingHost struct {
	Store     *store.Store
	Origin    string
	ApplyPlan func(context.Context, store.Account, string, store.Entitlement) error
	Failure   func(string)
}

type Billing struct {
	Templates, FormOrigins, WebhookPath string
	Webhook                             http.HandlerFunc
	Action                              func(context.Context, string, string) (string, error)
	Run                                 func(context.Context)
}

var ErrBillingEmail = errors.New("billing provider rejected the customer email")

func (p PortalConfig) limits() Limits {
	return Limits{Limit: p.Limit, RPS: p.RPS, EgressMiB: p.egress()}
}

func (p PortalConfig) tier(a store.Account) Tier {
	if p.Plans == nil {
		return Tier{Limits: p.limits()}
	}
	return p.Plans.Tier(a, p.limits(), time.Now())
}

func (p *portal) applyPlan(ctx context.Context, a store.Account, plan string, grant store.Entitlement) error {
	p.s.tokenMu.Lock()
	defer p.s.tokenMu.Unlock()
	if err := p.s.store.SetPlan(ctx, a, plan, grant); err != nil {
		return err
	}
	a.Plan, a.Entitlement = plan, grant
	p.syncUsage(a.Owner(), p.cfg.tier(a))
	return nil
}

// Caller holds tokenMu. Updates and reconnects both check for reductions,
// including an expiry that occurs before the periodic sweep.
func (p *portal) syncUsage(owner string, tier Tier) {
	u := p.usage[owner]
	if u == nil {
		return
	}
	if tier.Limit < u.limits.Limit || tier.RPS < u.limits.RPS || tier.EgressMiB < u.limits.EgressMiB {
		p.s.registry.disconnectAccount(owner)
		delete(p.usage, owner)
		return
	}
	if tier.Limits != u.limits {
		u.limiter.SetLimit(rate.Limit(tier.RPS))
		u.limiter.SetBurst(tier.RPS)
		u.egress.SetLimit(rate.Limit(tier.EgressMiB << 20))
		u.egress.SetBurst(tier.EgressMiB << 20)
		u.limits = tier.Limits
	}
	u.validUntil = tier.ValidUntil
}
