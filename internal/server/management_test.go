package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/store"
)

func TestScopedDevicesAndOffboarding(t *testing.T) {
	p := testPortal(t, "open")
	ctx := t.Context()
	a := signIn(t, p, "a")
	signIn(t, p, "b")
	key := issue(t, p, "a", "")
	visit(t, p, "a", "POST", "/reserve", "domain=preview", 303)
	visit(t, p, "a", "POST", "/device", "label=invalid&expires=2020-01-01T10:00", 409)
	page := visit(t, p, "a", "POST", "/device", "label=laptop&scope=preview", 200).Body.String()
	token := regexp.MustCompile("tna_[A-Z2-7]{52}").FindString(page)
	if token == "" || !strings.Contains(page, "laptop") || !strings.Contains(page, key[:12]) {
		t.Fatal("device issuance failed")
	}
	if _, _, err := p.authorizeTunnel(ctx, hashToken(token), ""); !errors.Is(err, errAuthentication) {
		t.Fatal(err)
	}
	owner, u, err := p.authorizeTunnel(ctx, hashToken(token), "preview")
	if err != nil || owner != a.Owner() {
		t.Fatal(owner, err)
	}
	if _, other, err := p.authorizeTunnel(ctx, hashToken(key), "preview"); err != nil || other != u {
		t.Fatal("separate quota", err)
	}
	p.s.registry.register(&session{owner: owner, domain: "preview", usage: u, connectedAt: time.Now(), tokenHash: hashToken(token), conn: testTunnelConnection{ctx: ctx}})
	devices, err := p.s.store.Devices(ctx, a.ID)
	if err != nil || len(devices) != 1 || devices[0].LastUsed == 0 {
		t.Fatal(devices, err)
	}
	body := "device=" + devices[0].ID
	visit(t, p, "b", "POST", "/remove-device", body, 409)
	if !p.s.registry.connected("preview") {
		t.Fatal("unrelated device disconnected")
	}
	visit(t, p, "a", "POST", "/remove-device", body, 303)
	if p.s.registry.connected("preview") {
		t.Fatal("stale connection")
	}
	if _, _, err := p.authorizeTunnel(ctx, hashToken(token), "preview"); !errors.Is(err, errAuthentication) {
		t.Fatal(err)
	}
	if _, _, err := p.authorizeTunnel(ctx, hashToken(key), "preview"); err != nil {
		t.Fatal(err)
	}
	visit(t, p, "a", "POST", "/delete", "confirm=b@example.com", 409)
	visit(t, p, "a", "POST", "/delete", "confirm=a@example.com", 303)
	if _, err = p.s.store.Account(ctx, a.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	visit(t, p, "a", "POST", "/token", "", 303)
	visit(t, p, "b", "POST", "/reserve", "domain=preview", 409)
	if err = u.meter(ctx, 1, 0); err == nil {
		t.Fatal("late write recreated account usage")
	}
	if err = p.s.store.Prune(ctx, time.Now().Add(8*24*time.Hour), 90); err != nil {
		t.Fatal(err)
	}
	visit(t, p, "b", "POST", "/reserve", "domain=preview", 303)
}

func TestAccessOwnershipRevisionAndAliases(t *testing.T) {
	p := testPortal(t, "open")
	p.s.config.CustomDomains = true
	ctx := t.Context()
	a := signIn(t, p, "a")
	signIn(t, p, "b")
	visit(t, p, "a", "POST", "/reserve", "domain=preview", 303)
	form := releaseForm(t, p, "a", "preview")
	visit(t, p, "b", "POST", "/access", form+"&allow=10.0.0.0/8", 409)
	visit(t, p, "a", "POST", "/access", form+"&deny=invalid", 409)
	visit(t, p, "a", "POST", "/access", form+"&allow=127.0.0.1&password=example-test-password", 303)
	visit(t, p, "a", "POST", "/access", form+"&clear=yes", 409)
	rule, err := p.s.store.Rule(ctx, "preview")
	if err != nil || rule.Version == "" || rule.Password == "" || rule.Password == "example-test-password" {
		t.Fatal("access settings not stored")
	}
	gate, err := parseRule(rule)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		req := httptest.NewRequest("GET", "https://preview.relay.test", nil)
		req.RemoteAddr = "127.0.0.1:8080"
		req.SetBasicAuth("tunnl", "example-test-password")
		if code := gate.authorize(httptest.NewRecorder(), req); code != 0 || req.Header.Get("Authorization") != "" {
			t.Fatal(i, code)
		}
	}
	req := httptest.NewRequest("GET", "https://preview.relay.test", nil)
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	if code := gate.authorize(httptest.NewRecorder(), req); code != 403 {
		t.Fatal(code)
	}
	claims, _ := p.s.store.OwnedReservations(ctx, a.Owner())
	if err = p.s.store.SetAlias(ctx, a, "preview", claims[0].Revision, "preview.example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err = p.s.checkAlias(ctx, "preview.example.org"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"relay.test", "www.relay.test", "localhost", "127.0.0.1", "com", "co.uk", "test", "*.example.org", "demo.relay.test"} {
		if p.s.externalHost(name) {
			t.Error(name)
		}
	}
	if err = p.s.Suspend(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err = p.s.checkAlias(ctx, "preview.example.org"); err == nil {
		t.Fatal("alias survived suspension")
	}
	if err = p.s.Suspend(ctx, a.ID, false); err != nil {
		t.Fatal(err)
	}
	visit(t, p, "a", "POST", "/release", form, 303)
	visit(t, p, "b", "POST", "/reserve", "domain=preview", 303)
	if _, err = p.s.checkAlias(ctx, "preview.example.org"); err == nil {
		t.Fatal("alias transferred")
	}
	if v, err := p.s.store.Rule(ctx, "preview"); err != nil || v.Version != "" {
		t.Fatal("rule transferred", err)
	}
}

func TestMeterTailAndOperatorLimits(t *testing.T) {
	p := testPortal(t, "open")
	ctx := t.Context()
	a := signIn(t, p, "a")
	if _, err := p.s.Control(ctx, "account", a.ID, "", &store.Allowance{Monthly: 101}); err != nil {
		t.Fatal(err)
	}
	_, u, err := p.authorizeTunnel(ctx, hashToken(issue(t, p, "a", "")), "")
	if err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	writer := publicResponseWriter{ctx: ctx, Writer: &dst, usage: u}
	if _, err = writer.Write(make([]byte, 91)); err != nil {
		t.Fatal(err)
	}
	page := visit(t, p, "a", "GET", "/", "", 200).Body.String()
	if !strings.Contains(page, "90%") || !strings.Contains(page, "10 B remaining") {
		t.Fatal("missing quota warning")
	}
	if n, err := writer.Write(make([]byte, 35)); n != 10 || !errors.Is(err, store.ErrQuota) || dst.Len() != 101 {
		t.Fatal(n, err, dst.Len())
	}
	if err = u.meter(ctx, 0, 1); !errors.Is(err, store.ErrQuota) {
		t.Fatal(err)
	}
	key, err := p.s.CreateToken(ctx, "limited")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.s.Control(ctx, "token", key.ID, "outdated", &store.Allowance{Monthly: 100}); err == nil {
		t.Fatal("stale token")
	}
	if _, err = p.s.Control(ctx, "token", key.ID, key.Revision, &store.Allowance{Monthly: 100, Scope: "demo"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = p.s.managedUsage(ctx, hashToken(key.Secret), "other"); !errors.Is(err, errAuthentication) {
		t.Fatal(err)
	}
	m, _, err := p.s.managedUsage(ctx, hashToken(key.Secret), "demo")
	if err != nil {
		t.Fatal(err)
	}
	if err = m.meter(ctx, 100, 1); err != nil {
		t.Fatal(err)
	}
	rotated, err := p.s.RotateToken(ctx, key.ID, key.Revision)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err = p.s.managedUsage(ctx, hashToken(rotated.Secret), "demo")
	if err != nil || !errors.Is(m.meter(ctx, 1, 0), store.ErrQuota) {
		t.Fatal("rotation cleared quota", err)
	}
}

func TestRolesAndAdminAudit(t *testing.T) {
	p := testPortal(t, "open")
	a := signIn(t, p, "a")
	key := func(c string) string { return strings.Repeat(c, 32) }
	h, err := admin.NewHandler(key("a"), p.s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.ConfigureOperators("watch:viewer:"+key("b")+",staff:operator:"+key("c")+",scrape:metrics:"+key("d"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })); err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	check := func(auth, method, path string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "https://admin.relay.test"+path, nil)
		req.Header.Set("Authorization", "Bearer "+key(auth))
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	check("d", "GET", "/metrics", 200)
	check("d", "GET", "/api/v1/status", 403)
	check("b", "GET", "/api/v1/status", 200)
	check("b", "GET", "/business", 403)
	check("c", "GET", "/business/cloud.css", 403)
	check("a", "GET", "/business", 204)
	check("c", "POST", "/api/v1/tokens", 403)
	account := "/api/v1/accounts/" + a.ID
	check("b", "POST", account+"/suspend", 403)
	check("c", "POST", account+"/suspend", 204)
	check("c", "DELETE", account+"?confirm="+a.ID, 403)
	body := check("a", "GET", "/api/v1/audit/export", 200)
	if !strings.Contains(body, `"actor":"staff"`) {
		t.Fatal(body)
	}
	check("a", "DELETE", account+"?confirm="+a.ID, 204)
}

func TestBillingDeleteAndInspection(t *testing.T) {
	p := testPortal(t, "open")
	a := signIn(t, p, "a")
	if err := p.s.store.BindCustomer(t.Context(), a.ID, "customer"); err != nil {
		t.Fatal(err)
	}
	p.billing.Delete = func(context.Context, store.Account) error { return errors.New("still subscribed") }
	visit(t, p, "a", "POST", "/delete", "confirm=a@example.com", 409)
	if _, err := p.s.store.Account(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://preview.relay.test/path/secret?token=private", nil)
	r.Header.Set("Authorization", "Bearer private")
	r.Header.Set("Content-Type", "application/json; secret")
	data, _ := json.Marshal(inspectRequest(r))
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), "private") || !strings.Contains(string(data), "JSON") {
		t.Fatal(string(data))
	}
}

func TestConflictingEmailRevokesOnlyReturningSubject(t *testing.T) {
	p := testPortal(t, "open")
	p.cfg.UniqueEmail = true
	ctx := t.Context()
	a := signIn(t, p, "a")
	b := signIn(t, p, "b")
	primary := issue(t, p, "a", "")
	other := issue(t, p, "b", "")
	device, err := p.device(ctx, a, "work", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.startSession(ctx, "a", strings.ToUpper(b.Email), ""); !errors.Is(err, store.ErrSignup) {
		t.Fatal("duplicate verified address accepted", err)
	}
	if _, ok := p.sessions[hashToken("a")]; ok {
		t.Fatal("rejected subject retained its session")
	}
	if _, err := p.startSession(ctx, "a", a.Email, ""); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{primary, device} {
		if _, _, err := p.authorizeTunnel(ctx, hashToken(secret), ""); !errors.Is(err, errAuthentication) {
			t.Fatal("rejected subject regained an old credential", err)
		}
	}
	if owner, _, err := p.authorizeTunnel(ctx, hashToken(other), ""); err != nil || owner != b.Owner() {
		t.Fatal("other subject affected", err)
	}
}

func TestOperationalControlsAndAccountExport(t *testing.T) {
	p := testPortal(t, "open")
	ctx := t.Context()
	a := signIn(t, p, "a")
	signIn(t, p, "b")
	key := issue(t, p, "a", "")
	if err := p.s.store.SetNote(ctx, a.ID, "internal note"); err != nil {
		t.Fatal(err)
	}
	cfg := store.ServiceSettings{PausePurchases: true, PauseTunnels: true, Announcement: "<strong>scheduled</strong>"}
	if _, err := p.s.ServiceSettings(ctx, &cfg); err != nil {
		t.Fatal(err)
	}
	page := visit(t, p, "a", "GET", "/", "", 200).Body.String()
	if strings.Contains(page, cfg.Announcement) || !strings.Contains(page, "&lt;strong&gt;scheduled") {
		t.Fatal("announcement not rendered as plain text")
	}
	if _, err := p.s.registerTunnel(ctx, nil, protocol.Hello{Token: key}); !errors.Is(err, errCapacity) {
		t.Fatal(err)
	}
	p.billing.Action = func(context.Context, string, string) (string, error) {
		t.Fatal("paused checkout reached provider")
		return "", nil
	}
	for _, route := range []string{"/checkout", "/checkout-annual"} {
		visit(t, p, "a", "POST", route, "", 503)
	}
	visit(t, p, "", "POST", "/export", "", 303)
	visitRaw(t, p, "b", "POST", "/export", "account="+a.ID, 409)
	w := visit(t, p, "a", "POST", "/export", "", 200)
	if !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), a.Email) || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), "internal note") {
		t.Fatal("unexpected account export")
	}
}
