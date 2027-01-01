package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/store"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/quic-go/quic-go"
	"golang.org/x/oauth2"
)

func testPortal(t *testing.T, mode string) *portal {
	t.Helper()
	s, err := New(Config{BaseDomain: "relay.test", HTTPAddr: ":8080", QUICAddr: ":8443", AuthTokens: []string{"bootstrap"}, Database: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.config.Portal = PortalConfig{Mode: mode, Issuer: "https://identity.test", ClientID: "app", Secret: "secret", Limit: 1, RPS: 1, Emails: []string{"a@example.com", "b@example.com"}}
	s.portal = newPortal(s)
	return s.portal
}

func signIn(t *testing.T, p *portal, id string) store.Account {
	t.Helper()
	a, err := p.s.store.SignIn(t.Context(), p.cfg.Issuer, id, id+"@example.com")
	if err != nil {
		t.Fatal(err)
	}
	p.sessions[hashToken(id)] = portalSession{id: a.ID, until: time.Now().Add(time.Hour)}
	return a
}

func visit(t *testing.T, p *portal, who, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	if method == http.MethodPost && who != "" {
		p.mu.Lock()
		id := p.sessions[hashToken(who)].id
		p.mu.Unlock()
		body = "account=" + url.QueryEscape(id) + "&" + body
	}
	return visitRaw(t, p, who, method, path, body, want)
}

func visitRaw(t *testing.T, p *portal, who, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, p.origin+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", p.origin)
	if who != "" {
		req.AddCookie(&http.Cookie{Name: sessionName, Value: who})
	}
	w := httptest.NewRecorder()
	p.s.routes().ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, want, w.Body.String())
	}
	return w
}

func issue(t *testing.T, p *portal, who, prefix string) string {
	t.Helper()
	res := visit(t, p, who, "POST", "/token", "prefix="+prefix, 200)
	secret := regexp.MustCompile("tna_[A-Z2-7]{52}").FindString(res.Body.String())
	if secret == "" {
		t.Fatal("missing account token")
	}
	return secret
}

func releaseForm(t *testing.T, p *portal, who, domain string) string {
	t.Helper()
	page := visit(t, p, who, "GET", "/", "", 200).Body.String()
	for _, block := range strings.Split(page, `action="/release"`)[1:] {
		form, _, _ := strings.Cut(block, "</form>")
		if !strings.Contains(form, `name="domain" value="`+domain+`"`) {
			continue
		}
		match := regexp.MustCompile(`name="revision" value="([^"]+)"`).FindStringSubmatch(form)
		if match == nil {
			t.Fatalf("release form for %s has no revision", domain)
		}
		return "domain=" + url.QueryEscape(domain) + "&revision=" + url.QueryEscape(match[1])
	}
	t.Fatalf("no release form for %s", domain)
	return ""
}

func TestPortalRejectsStaleReservationRelease(t *testing.T) {
	p := testPortal(t, "private")
	signIn(t, p, "a")
	visit(t, p, "a", "POST", "/reserve", "domain=demo", 303)
	visit(t, p, "a", "POST", "/release", "domain=demo", 409)
	original := releaseForm(t, p, "a", "demo")
	visit(t, p, "a", "POST", "/release", original, 303)
	visit(t, p, "a", "POST", "/reserve", "domain=demo", 303)
	current := releaseForm(t, p, "a", "demo")
	visit(t, p, "a", "POST", "/release", original, 409)
	if got := releaseForm(t, p, "a", "demo"); got != current {
		t.Fatal("stale release changed the new claim")
	}
	visit(t, p, "a", "POST", "/release", current, 303)
}

func TestPortalRejectsFormsAfterAccountSwitch(t *testing.T) {
	p := testPortal(t, "private")
	a := signIn(t, p, "a")
	b := signIn(t, p, "b")
	// Simulate an old tab submitting after login replaced the shared cookie.
	for _, path := range []string{"/reserve", "/token", "/revoke", "/release", "/checkout", "/manage", "/refresh", "/logout"} {
		visitRaw(t, p, "b", "POST", path, "account="+a.ID+"&domain=demo", http.StatusConflict)
	}
	visitRaw(t, p, "b", "POST", "/reserve?account="+b.ID, "domain=demo", http.StatusConflict)
	if names, err := p.s.store.OwnedDomains(t.Context(), b.Owner()); err != nil || len(names) != 0 {
		t.Fatal("stale form changed the current account", names, err)
	}
	visit(t, p, "b", "POST", "/reserve", "domain=demo", http.StatusSeeOther)
}

func TestPortalFormsIncludeAccount(t *testing.T) {
	p := testPortal(t, "open")
	a := signIn(t, p, "a")
	check := func(actions ...string) {
		t.Helper()
		body := visit(t, p, "a", "GET", "/", "", 200).Body.String()
		for _, action := range actions {
			_, rest, found := strings.Cut(body, `action="/`+action+`"`)
			form, _, closed := strings.Cut(rest, "</form>")
			if !found || !closed || !strings.Contains(form, `name="account" value="`+a.ID+`"`) {
				t.Errorf("missing account field for %s", action)
			}
		}
	}
	check("logout")
	check("token", "reserve")
	issue(t, p, "a", "")
	visit(t, p, "a", "POST", "/reserve", "domain=demo", 303)
	check("token", "revoke", "release")
}

func TestAccountBoundaries(t *testing.T) {
	p := testPortal(t, "private")
	ctx := t.Context()
	a := signIn(t, p, "a")
	b := signIn(t, p, "b")
	key := issue(t, p, "a", "")
	owner, u, err := p.authorizeTunnel(ctx, hashToken(key), "demo")
	if err != nil || owner != a.Owner() {
		t.Fatal("invalid tunnel owner", err)
	}
	if !u.acquire() || u.acquire() {
		t.Fatal("rate limit not shared")
	}
	u.release()
	if err = p.s.store.Reserve(ctx, "demo", owner); err != nil {
		t.Fatal(err)
	}
	if _, _, err = p.authorizeTunnel(ctx, hashToken(key), "extra"); !errors.Is(err, errLimit) {
		t.Fatal("reservation quota bypassed", err)
	}
	if err = p.s.store.Reserve(ctx, "demo", b.Owner()); !errors.Is(err, store.ErrDomainTaken) {
		t.Fatal("ownership changed")
	}
	release := releaseForm(t, p, "a", "demo")
	visit(t, p, "b", "POST", "/release", release, 409)
	if body := visit(t, p, "b", "GET", "/", "", 200).Body.String(); strings.Contains(body, "demo.relay.test") || strings.Contains(body, key) {
		t.Fatal("another account leaked")
	}
	req := httptest.NewRequest("POST", p.origin+"/token", nil)
	req.AddCookie(&http.Cookie{Name: sessionName, Value: "b"})
	req.Header.Set("Origin", "https://demo.relay.test")
	w := httptest.NewRecorder()
	p.s.routes().ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("sibling tunnel allowed to submit")
	}
	newKey := issue(t, p, "a", key[:12])
	visit(t, p, "a", "POST", "/token", "prefix="+key[:12], 409)
	if _, _, err = p.authorizeTunnel(ctx, hashToken(key), "demo"); !errors.Is(err, errAuthentication) {
		t.Fatal("old token accepted")
	}
	if next, limits, err := p.authorizeTunnel(ctx, hashToken(newKey), "demo"); err != nil || next != owner || limits != u {
		t.Fatal("lost reservation or quota", err)
	}
	p.s.registry.register(&session{domain: "demo", owner: owner, tokenHash: hashToken(newKey), conn: testTunnelConnection{ctx: ctx}})
	if _, _, err = p.authorizeTunnel(ctx, hashToken(newKey), ""); !errors.Is(err, errCapacity) {
		t.Fatal("temporary tunnel bypassed limit")
	}
	visit(t, p, "a", "POST", "/release", release, 409)
	if err = p.s.Suspend(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err = p.authorizeTunnel(ctx, hashToken(newKey), "demo"); !errors.Is(err, errAuthentication) {
		t.Fatal("suspended token accepted")
	}
	visit(t, p, "a", "POST", "/token", "prefix="+newKey[:12], 409)
	visit(t, p, "a", "POST", "/logout", "", 303)
	if body := visit(t, p, "a", "GET", "/", "", 200).Body.String(); strings.Contains(body, a.Email) {
		t.Fatal("session survived logout")
	}
	events, err := p.s.Audit(ctx)
	if err != nil || len(events) < 5 || events[0].Action != "suspend" {
		t.Fatal("missing audit events", events, err)
	}
}

func TestPortalSessionLimit(t *testing.T) {
	p := testPortal(t, "private")
	login := func(id, previous string) string {
		t.Helper()
		key, err := p.startSession(t.Context(), id, id+"@example.com", previous)
		if err != nil {
			t.Fatal(err)
		}
		return hashToken(key)
	}
	other := login("b", "")
	first := login("a", "")
	for i := 1; i < maxAccountSessions; i++ {
		login("a", "")
	}
	// Replacing the same browser must leave other devices alone at the cap.
	replacement := login("a", first)
	if _, ok := p.sessions[first]; ok || len(p.sessions) != maxAccountSessions+1 {
		t.Fatal("browser session not replaced")
	}
	for range maxAccountSessions {
		login("a", "")
	}
	if _, ok := p.sessions[replacement]; ok || len(p.sessions) != maxAccountSessions+1 {
		t.Fatal("oldest sessions were not retired")
	}
	if _, ok := p.sessions[other]; !ok {
		t.Fatal("evicted a different account's session")
	}
}

func TestLoginOIDC(t *testing.T) {
	p := testPortal(t, "private")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var nonce, challenge atomic.Value
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		base := "http://" + r.Host
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys"})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey}}})
		case "/token":
			if oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != challenge.Load() {
				t.Error("wrong PKCE verifier")
			}
			email := "a@example.com"
			if r.FormValue("code") == "changed" {
				email = "former@example.com"
			}
			signed, err := jwt.Signed(signer).Claims(map[string]any{"iss": base, "sub": "customer1", "aud": "app", "nonce": nonce.Load(), "email": email, "email_verified": r.FormValue("code") != "unverified", "exp": time.Now().Unix() + 60}).Serialize()
			if err != nil {
				t.Error(err)
			}
			json.NewEncoder(w).Encode(map[string]string{"access_token": "opaque", "id_token": signed})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()
	p.cfg.Issuer = issuer.URL
	var oldCookie, oldToken string
	for _, code := range []string{"unverified", "verified", "verified", "changed", "verified", "unverified"} {
		res := visit(t, p, "", "GET", "/login", "", 302).Result()
		redirect, err := res.Location()
		if err != nil {
			t.Fatal(err)
		}
		q := redirect.Query()
		nonce.Store(q.Get("nonce"))
		challenge.Store(q.Get("code_challenge"))
		req := httptest.NewRequest("GET", p.origin+"/callback?code="+code+"&state="+url.QueryEscape(q.Get("state")), nil)
		req.AddCookie(res.Cookies()[0])
		if oldCookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionName, Value: oldCookie})
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if code != "verified" {
			if w.Code != 403 {
				t.Fatal("unapproved account admitted")
			}
			accounts, err := p.s.store.Accounts(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			if oldToken == "" {
				if len(accounts) != 0 {
					t.Fatal("created an ineligible account")
				}
			} else {
				if len(accounts) != 1 || accounts[0].Email != "" || accounts[0].Prefix != "" || p.s.registry.connected("old") {
					t.Fatal("retained revoked identity", accounts)
				}
				if _, _, err := p.authorizeTunnel(t.Context(), hashToken(oldToken), ""); !errors.Is(err, errAuthentication) {
					t.Fatal("old credential still works", err)
				}
				visit(t, p, oldCookie, "POST", "/token", "", 303)
			}
			continue
		}
		if w.Code != 303 {
			t.Fatalf("login failed %d %s", w.Code, w.Body.String())
		}
		cookies := w.Result().Cookies()
		cookie := cookies[len(cookies)-1]
		if cookie.Name != sessionName || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" {
			t.Fatal("session cookie missing protection")
		}
		if !strings.Contains(visit(t, p, cookie.Value, "GET", "/", "", 200).Body.String(), "a@example.com") {
			t.Fatal("account missing")
		}
		if oldCookie != "" {
			visit(t, p, oldCookie, "POST", "/token", "", 303)
		}
		oldCookie = cookie.Value
		if oldToken != "" && p.s.registry.connected("old") {
			continue
		}
		oldToken = issue(t, p, oldCookie, "")
		owner, u, err := p.authorizeTunnel(t.Context(), hashToken(oldToken), "")
		if err != nil {
			t.Fatal(err)
		}
		p.s.registry.register(&session{domain: "old", owner: owner, usage: u, conn: testTunnelConnection{ctx: t.Context()}})
	}
}

func TestRotationReportsDuplicateBootstrapCredential(t *testing.T) {
	s := testPortal(t, "private").s
	token, err := s.CreateToken(t.Context(), "client")
	if err != nil {
		t.Fatal(err)
	}
	s.config.AuthTokens = append(s.config.AuthTokens, token.Secret)
	adminToken := strings.Repeat("x", 32)
	handler, err := admin.NewHandler(adminToken, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tokens/"+token.ID+"/rotate?revision="+url.QueryEscape(token.Revision), nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	w := httptest.NewRecorder()
	handler.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "TUNNL_AUTH_TOKENS") || strings.Contains(w.Body.String(), token.Secret) {
		t.Fatalf("expected actionable rotation conflict, got %d %s", w.Code, w.Body)
	}
}

func TestManagedRotationAndHistory(t *testing.T) {
	s := testPortal(t, "private").s
	ctx := t.Context()
	token, err := s.CreateToken(ctx, "client")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.Reserve(ctx, "name", hashToken(token.Secret)); err != nil {
		t.Fatal(err)
	}
	impact, err := s.Impact(ctx, token.ID)
	if err != nil || impact.Revision == "" {
		t.Fatal("missing credential revision", err)
	}
	rotated, err := s.RotateToken(ctx, token.ID, impact.Revision)
	if err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{"", impact.Revision} {
		if _, err := s.RotateToken(ctx, token.ID, stale); !errors.Is(err, admin.ErrStaleToken) {
			t.Fatal("stale rotation accepted", err)
		}
		if err := s.RevokeToken(ctx, token.ID, stale); !errors.Is(err, admin.ErrStaleToken) {
			t.Fatal("stale revoke accepted", err)
		}
	}
	listed, err := s.Tokens(ctx)
	if err != nil || len(listed) != 1 || rotated.Token != listed[0] || rotated.Label != "client" || rotated.CreatedAt.IsZero() {
		t.Fatal("rotation lost token metadata", err)
	}
	if ok, _ := s.authenticate(ctx, token.Secret); ok {
		t.Fatal("old credential accepted")
	}
	if ok, err := s.authenticate(ctx, rotated.Secret); !ok || err != nil {
		t.Fatal("new credential rejected")
	}
	if err = s.store.Reserve(ctx, "name", hashToken(rotated.Secret)); err != nil {
		t.Fatal(err)
	}
	if err = s.store.Reserve(ctx, "name", hashToken(token.Secret)); !errors.Is(err, store.ErrDomainTaken) {
		t.Fatal("old owner still active")
	}
	v := &session{domain: "name", connectedAt: time.Now(), conn: testTunnelConnection{ctx: ctx, open: func(ctx context.Context) (*quic.Stream, error) {
		return nil, ctx.Err()
	}}}
	s.registry.register(v)
	req := httptest.NewRequest("PRIVATE", "https://name.relay.test/secret?token=private", nil)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for range 2100 {
		s.history.record(v, time.Now(), "GET", admin.Request{Outcome: "upstream"})
	}
	s.proxy(httptest.NewRecorder(), req.WithContext(canceled))
	rows, _ := s.Requests(ctx, v.domain, time.Time{})
	if len(rows) != 50 || rows[0].Method != "OTHER" || rows[0].Outcome != "canceled" {
		t.Fatal("history limit or redaction failed")
	}
	if rows[0].Status != 0 {
		t.Fatalf("canceled before response, recorded HTTP %d", rows[0].Status)
	}
	if data, err := json.Marshal(rows[0]); err != nil || strings.Contains(string(data), `"status"`) {
		t.Fatalf("expected no status before a response, got %s, %v", data, err)
	}
	s.registry.register(&session{domain: v.domain, connectedAt: v.connectedAt.Add(time.Second), conn: v.conn})
	if _, err := s.Requests(ctx, v.domain, v.connectedAt); !errors.Is(err, admin.ErrStaleTunnel) {
		t.Fatal("accepted previous session", err)
	}
	if rows, _ := s.Requests(ctx, v.domain, time.Time{}); len(rows) != 0 {
		t.Fatal("history visible to next owner")
	}
}

func TestAccountReservationsAndEgress(t *testing.T) {
	p := testPortal(t, "private")
	a := signIn(t, p, "a")
	signIn(t, p, "b")
	visit(t, p, "a", "POST", "/reserve", "domain=www", 409)
	visit(t, p, "a", "POST", "/reserve", "domain=my-demo", 303)
	visit(t, p, "a", "POST", "/reserve", "domain=extra", 409)
	visit(t, p, "b", "POST", "/reserve", "domain=my-demo", 409)
	visit(t, p, "a", "POST", "/release", releaseForm(t, p, "a", "my-demo"), 303)
	visit(t, p, "b", "POST", "/reserve", "domain=my-demo", 303)
	key := issue(t, p, "a", "")
	owner, u, err := p.authorizeTunnel(t.Context(), hashToken(key), "")
	if err != nil || owner != a.Owner() {
		t.Fatal("missing account", err)
	}
	if err = u.pace(t.Context(), u.egress.Burst()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = u.pace(ctx, u.egress.Burst()); !errors.Is(err, context.Canceled) {
		t.Fatal("egress did not stop on cancellation")
	}
}

func TestPortalConfig(t *testing.T) {
	valid := testPortal(t, "private").cfg
	c := Config{HTTPSAddr: ":443", TLSCert: "cert", AdminAddr: "localhost:9090"}
	if err := valid.validate(c); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*PortalConfig){
		func(p *PortalConfig) { p.Mode = "public" },
		func(p *PortalConfig) { p.Emails = nil },
		func(p *PortalConfig) { p.Mode = "paid" },
		func(p *PortalConfig) { p.Issuer = "http://example.com" },
		func(p *PortalConfig) { p.RPS = 0 },
	} {
		cfg := valid
		change(&cfg)
		if err := cfg.validate(c); err == nil {
			t.Fatal("incomplete account settings accepted")
		}
	}
	if err := valid.validate(Config{}); err == nil {
		t.Fatal("portal without TLS and admin accepted")
	}
}

func TestSweepAndReconnect(t *testing.T) {
	p := testPortal(t, "private")
	a := signIn(t, p, "a")
	key := issue(t, p, "a", "")
	dead, cancel := context.WithCancel(t.Context())
	cancel()
	p.s.registry.register(&session{domain: "old", owner: a.Owner(), conn: testTunnelConnection{ctx: dead}})
	if _, _, err := p.authorizeTunnel(t.Context(), hashToken(key), ""); err != nil {
		t.Fatal("dead tunnel consumed capacity", err)
	}
	p = testPortal(t, "open")
	conn := testTunnelConnection{ctx: t.Context()}
	p.s.registry.register(&session{domain: "trusted", conn: conn})
	for i := range 500 {
		name := fmt.Sprintf("app-%d", i)
		owner := "account:" + name
		u := &usage{last: time.Now().Add(-time.Hour), validUntil: time.Now().Unix() - 1}
		if i%2 == 0 {
			u.validUntil += 3600
		}
		p.usage[owner] = u
		p.s.registry.register(&session{domain: name, owner: owner, usage: u, conn: conn})
	}
	p.sweep()
	if p.s.registry.count() != 251 || len(p.usage) != 250 || !p.s.registry.connected("trusted") || p.s.registry.connected("app-1") {
		t.Fatal("incorrect sweep")
	}
}

func TestManagedTokenRevisionAPI(t *testing.T) {
	s := testPortal(t, "private").s
	ctx := t.Context()
	key := strings.Repeat("x", 32)
	handler, err := admin.NewHandler(key, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(handler.Routes())
	defer api.Close()
	c, err := admin.NewClient(api.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	token, err := c.CreateToken(ctx, "revision test")
	if err != nil {
		t.Fatal(err)
	}
	old, err := c.Impact(ctx, token.ID)
	listed, listErr := c.Tokens(ctx)
	if err != nil || listErr != nil || len(listed) != 1 || old.Revision == "" ||
		old.Revision != token.Revision || old.Revision != listed[0].Revision || old.Revision == hashToken(token.Secret) {
		t.Fatal("invalid initial credential revision", err, listErr)
	}
	rotated, err := c.RotateToken(ctx, token.ID, old.Revision)
	if err != nil || rotated.Secret == token.Secret {
		t.Fatal("rotation failed", err)
	}
	if _, err = c.RotateToken(ctx, token.ID, old.Revision); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatal("stale rotation", err)
	}
	if err = c.RevokeToken(ctx, token.ID, old.Revision); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatal("stale revoke", err)
	}
	latest, err := c.Impact(ctx, token.ID)
	listed, listErr = c.Tokens(ctx)
	if err != nil || listErr != nil || len(listed) != 1 || latest.Revision == old.Revision ||
		latest.Revision != rotated.Revision || latest.Revision != listed[0].Revision {
		t.Fatal("missing updated revision", err)
	}
	if err = c.RevokeToken(ctx, token.ID, latest.Revision); err != nil {
		t.Fatal(err)
	}
	// A second operator can still have the deleted token's row or preview open.
	_, impactErr := c.Impact(ctx, token.ID)
	_, rotateErr := c.RotateToken(ctx, token.ID, latest.Revision)
	revokeErr := c.RevokeToken(ctx, token.ID, latest.Revision)
	for op, err := range map[string]error{"impact": impactErr, "rotate": rotateErr, "revoke": revokeErr} {
		if err == nil || !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "token was not found") {
			t.Errorf("%s on a revoked token: %v", op, err)
		}
	}
}

func TestAdminReleaseRequiresReviewedReservation(t *testing.T) {
	p := testPortal(t, "private")
	signIn(t, p, "a")
	b := signIn(t, p, "b")
	key := strings.Repeat("x", 32)
	h, err := admin.NewHandler(key, p.s, nil)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(h.Routes())
	defer api.Close()
	c, err := admin.NewClient(api.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	revision := func() string {
		t.Helper()
		rows, err := c.Reservations(ctx, "demo")
		if err != nil || len(rows) != 1 || rows[0].Revision == "" {
			t.Fatalf("missing reservation revision: %+v, %v", rows, err)
		}
		return rows[0].Revision
	}
	visit(t, p, "a", "POST", "/reserve", "domain=demo", 303)
	first := revision()
	visit(t, p, "a", "POST", "/release", releaseForm(t, p, "a", "demo"), 303)
	visit(t, p, "b", "POST", "/reserve", "domain=demo", 303)
	second := revision()
	for _, stale := range []string{"", first} {
		if err := c.ReleaseReservation(ctx, "demo", stale); err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("expected a stale reservation conflict, got %v", err)
		}
	}
	if owned, err := p.s.store.OwnedDomains(ctx, b.Owner()); err != nil || len(owned) != 1 || owned[0] != "demo" {
		t.Fatalf("replacement reservation lost: %v, %v", owned, err)
	}
	if err := c.ReleaseReservation(ctx, "demo", second); err != nil {
		t.Fatal(err)
	}
	visit(t, p, "b", "POST", "/reserve", "domain=demo", 303)
	if revision() == second {
		t.Fatal("same owner received a recycled reservation revision")
	}
}

func TestPortalSetupCopiesOneCommandAtATime(t *testing.T) {
	p := testPortal(t, "private")
	signIn(t, p, "a")
	body := visit(t, p, "a", "GET", "/", "", http.StatusOK).Body.String()
	for _, want := range []string{
		`<code id="setup">tunnl configure --server relay.relay.test:443 --port 3001</code><button data-copy="setup">`,
		`<code id="start">tunnl http --server relay.relay.test:443 --port 3001 --domain=</code><button data-copy="start">`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing standalone command %q", want)
		}
	}
}

func TestPublicQUICSetup(t *testing.T) {
	p := testPortal(t, "private")
	signIn(t, p, "a")
	p.s.config.PublicPort = 443
	p.s.config.PublicQUICHost = "edge.relay.test"
	p.s.config.PublicQUICPort = 18443
	body := visit(t, p, "a", "GET", "/", "", 200).Body.String()
	const command = "tunnl http --server edge.relay.test:18443 --port 3001 --domain="
	if !strings.Contains(body, command+"my-demo</code>") || !strings.Contains(body, command+"</code>") || p.s.publicURL("www") != "https://www.relay.test" {
		t.Fatal("public QUIC and HTTPS endpoints were not independent")
	}
	visit(t, p, "a", "POST", "/reserve", "domain=my-project", 303)
	body = visit(t, p, "a", "GET", "/", "", 200).Body.String()
	if !strings.Contains(body, command+"my-project</code>") {
		t.Fatal("reserved name command must use the portal relay and local port")
	}
	status, err := p.s.Status(t.Context())
	if err != nil || status.PublicQUIC != "edge.relay.test:18443" || status.PublicPort != 443 {
		t.Fatal("admin setup advertised wrong endpoint", err)
	}
	if strings.Join(status.DNSOnlyHosts, ",") != "edge.relay.test,www.relay.test" {
		t.Fatal("incorrect DNS-only hosts", status.DNSOnlyHosts)
	}
	p.s.config.PublicQUICHost = "www.relay.test"
	if got := p.s.directDNSHosts(); len(got) != 1 || got[0] != "www.relay.test" {
		t.Fatal("shared portal hostname must appear once", got)
	}
}

func TestRelayHostnameReserved(t *testing.T) {
	p := testPortal(t, "private")
	signIn(t, p, "a")
	key := issue(t, p, "a", "")
	checkRegistration := func(token string) {
		t.Helper()
		if _, err := p.s.registerTunnel(t.Context(), nil, protocol.Hello{Token: token, Domain: "edge"}); !errors.Is(err, errRelayDomain) {
			t.Fatalf("relay name registration returned %v", err)
		}
	}
	for _, host := range []string{"edge.relay.test", "quic.edge.relay.test", "quic.eu.edge.relay.test"} {
		p.s.config.PublicQUICHost = host
		visit(t, p, "a", "POST", "/reserve", "domain=EDGE", 409)
		checkRegistration("bootstrap")
		checkRegistration(key)
		if reserved, err := p.s.store.HasReservation(t.Context(), "edge"); err != nil || reserved {
			t.Fatal("unexpected reservation", err)
		}
		if p.s.isRelayDomain("quic") || p.s.isRelayDomain("dge") || p.s.isRelayDomain("") {
			t.Fatal("reserved an unrelated tunnel name", host)
		}
	}
	// A reservation predating the override can still be released.
	p.s.config.PublicQUICHost = "edge.other.test"
	visit(t, p, "a", "POST", "/reserve", "domain=edge", 303)
	p.s.config.PublicQUICHost = "quic.edge.relay.test"
	checkRegistration(key)
	visit(t, p, "a", "POST", "/release", releaseForm(t, p, "a", "edge"), 303)
}
