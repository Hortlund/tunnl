package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/store"
)

func TestManualBillingRefreshFailures(t *testing.T) {
	p := testPortal(t, "open")
	a := signIn(t, p, "a")
	if err := p.s.store.BindCustomer(t.Context(), a.ID, "cus_test"); err != nil {
		t.Fatal(err)
	}
	available := false
	p.billing.Action = func(ctx context.Context, id, action string) (string, error) {
		if available {
			return "/", nil
		}
		return "", errors.New("unavailable")
	}
	visit(t, p, "a", "POST", "/refresh", "", http.StatusServiceUnavailable)
	if got := p.s.Counters().BillingFailures; got != 1 {
		t.Fatalf("one failed refresh recorded %d failures", got)
	}
	visit(t, p, "a", "POST", "/manage", "", http.StatusServiceUnavailable)
	available = true
	visit(t, p, "a", "POST", "/refresh", "", http.StatusSeeOther)

	key := strings.Repeat("x", 32)
	h, err := admin.NewHandler(key, p.s, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	h.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "\ntunnl_billing_refresh_failures_total 1\n") {
		t.Fatalf("expected one failed refresh in scrape, got %d %s", w.Code, w.Body)
	}
}

// Exercise the relay-side extension contract independently of a payment SDK.
type testPlans struct{}

func (testPlans) Validate(Limits) error       { return nil }
func (testPlans) Connect(BillingHost) Billing { return Billing{} }
func (testPlans) Tier(a store.Account, max Limits, now time.Time) Tier {
	if a.Status == "active" && a.ValidUntil > now.Unix() {
		return Tier{Name: "large", Limits: max, ValidUntil: a.ValidUntil}
	}
	return Tier{Name: "small", Limits: Limits{Limit: 1, RPS: 2, EgressMiB: 1}}
}

func TestPlanChangePreservesIdentityAndEnforcesLimits(t *testing.T) {
	p := testPortal(t, "open")
	ctx := t.Context()
	p.cfg.Plans = testPlans{}
	p.cfg.Limit, p.cfg.RPS = 3, 10
	p.s.config.Portal = p.cfg
	a := signIn(t, p, "new")
	key := hashToken(issue(t, p, "new", ""))
	connect := func(domain string) *usage {
		t.Helper()
		owner, u, err := p.authorizeTunnel(ctx, key, domain)
		if err != nil {
			t.Fatal(err)
		}
		p.s.registry.register(&session{domain: domain, owner: owner, usage: u, conn: testTunnelConnection{ctx: ctx}})
		return u
	}
	visit(t, p, "new", "POST", "/reserve", "domain=alpha", 303)
	visit(t, p, "new", "POST", "/reserve", "domain=beta", 409)
	u := connect("alpha")
	if _, _, err := p.authorizeTunnel(ctx, key, ""); !errors.Is(err, errCapacity) {
		t.Fatal(err)
	}
	a.Customer = "customer"
	if err := p.s.store.BindCustomer(ctx, a.ID, a.Customer); err != nil {
		t.Fatal(err)
	}
	apply := func(until int64) {
		t.Helper()
		grant := store.Entitlement{Status: "active", ValidUntil: until}
		if until == 0 {
			grant.Status = "inactive"
		}
		if err := p.applyPlan(ctx, a, "plan", grant); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	apply(now + 100)
	visit(t, p, "new", "POST", "/reserve", "domain=beta", 303)
	if u != connect("beta") || u.limiter.Burst() != 10 || u.egress.Burst() != 8<<20 {
		t.Fatal("upgrade did not update existing limits")
	}
	apply(now + 200)
	p.sweep()
	if u.validUntil != now+200 || p.s.registry.count() != 2 {
		t.Fatal("renewal interrupted tunnels")
	}
	apply(0)
	if p.s.registry.count() != 0 {
		t.Fatal("downgrade left sessions running")
	}
	if _, _, err := p.authorizeTunnel(ctx, key, "beta"); !errors.Is(err, errLimit) {
		t.Fatal("excess name allowed", err)
	}
	u = connect("alpha")
	p.sweep()
	if u.limiter.Burst() != 2 || u.egress.Burst() != 1<<20 || !p.s.registry.connected("alpha") {
		t.Fatal("base limits not restored")
	}
	apply(now + 300)
	connect("beta")
	if err := p.s.store.SetPlan(ctx, a, "plan", store.Entitlement{Status: "active", ValidUntil: now - 1}); err != nil {
		t.Fatal(err)
	}
	connect("alpha")
	if p.s.registry.connected("beta") {
		t.Fatal("reconnect kept expired capacity")
	}
	if err := p.s.Suspend(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.authorizeTunnel(ctx, key, "alpha"); !errors.Is(err, errAuthentication) {
		t.Fatal("suspended account authorized", err)
	}
}
