package integration_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/server"
	"github.com/Hortlund/tunnl/internal/store"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

const accountOrigin = "https://www.tunnl.test"
const memberEmail = "owner@example.com"

// Exercise OIDC discovery, code exchange and ID token validation on loopback.
// The relay uses the process default HTTP client for OIDC. Keep this test
// serial and restore the client after the relay has shut down.
func testIssuer(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var auth atomic.Value
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		reply := json.NewEncoder(w)
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = reply.Encode(map[string]string{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "jwks_uri": base + "/keys"})
		case "/keys":
			_ = reply.Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey}}})
		case "/authorize":
			q := r.URL.Query()
			if q.Get("redirect_uri") != accountOrigin+"/callback" || q.Get("client_id") != "app" || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" {
				http.Error(w, "invalid authorization", 400)
				return
			}
			auth.Store(q)
			http.Redirect(w, r, accountOrigin+"/callback?code=approved&state="+url.QueryEscape(q.Get("state")), 302)
		case "/token":
			q, ok := auth.Load().(url.Values)
			if !ok || r.FormValue("code") != "approved" || oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != q.Get("code_challenge") {
				http.Error(w, "invalid exchange", 400)
				return
			}
			signed, err := jwt.Signed(signer).Claims(map[string]any{"iss": base, "sub": "customer1", "aud": "app", "nonce": q.Get("nonce"), "email": memberEmail, "email_verified": true, "exp": time.Now().Unix() + 60}).Serialize()
			if err != nil {
				t.Error(err)
				http.Error(w, "signing failed", 500)
				return
			}
			_ = reply.Encode(map[string]string{"access_token": "opaque", "id_token": signed})
		default:
			http.NotFound(w, r)
		}
	}))
	previous := http.DefaultClient
	http.DefaultClient = idp.Client()
	t.Cleanup(func() { http.DefaultClient = previous; idp.Close() })
	return idp.URL
}

func TestAccountLifecycle(t *testing.T) {
	issuer := testIssuer(t)
	f := newRelayFixture(t, server.PortalConfig{Mode: "open", Issuer: issuer, ClientID: "app", Secret: "secret", Limit: 2, RPS: 20})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Transport: f.visitor.Transport, Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var account string
	visit := func(path string, form url.Values, want int) string {
		t.Helper()
		method := "GET"
		if form != nil {
			method = "POST"
			form.Set("account", account)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, accountOrigin+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", accountOrigin)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s got %d want %d: %v", method, req.URL.Path, resp.StatusCode, want, err)
		}
		if want == 302 || want == 303 {
			return resp.Header.Get("Location")
		}
		return string(body)
	}
	readField := func(body, pattern string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatalf("missing field %q", pattern)
		}
		return match[1]
	}
	auth := visit("/login", nil, 302)
	if !strings.HasPrefix(auth, issuer+"/authorize?") {
		t.Fatal("missing OIDC authorization redirect")
	}
	idp := *http.DefaultClient
	idp.CheckRedirect = browser.CheckRedirect
	idp.Timeout = browser.Timeout
	res, err := idp.Get(auth)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	callback, ok := strings.CutPrefix(res.Header.Get("Location"), accountOrigin)
	if !ok || res.StatusCode != 302 || visit(callback, nil, 303) != "/" {
		t.Fatal("missing OIDC callback redirect")
	}
	home := visit("/", nil, 200)
	if !strings.Contains(home, memberEmail) {
		t.Fatal("identity absent from portal")
	}
	progress := func(page string, step int) {
		t.Helper()
		if !strings.Contains(page, fmt.Sprintf("%d of 3 complete", step)) {
			t.Fatalf("expected setup step %d", step)
		}
	}
	progress(home, 0)
	account = readField(home, `name="account" value="([^"]+)"`)
	visit("/reserve", url.Values{"domain": {"preview"}}, 303)
	devicePage := visit("/device", url.Values{"scope": {"preview"}, "label": {"laptop"}}, 200)
	progress(devicePage, 1)
	deviceID := readField(devicePage, `name="device" value="([^"]+)"`)
	const secretField = `id="secret">(tna_[A-Za-z0-9]+)<`
	device := readField(devicePage, secretField)

	// A live WebSocket must close along with the control connection. Retry
	// each invalidated credential over the other transport as well.
	check := func(mode, token string, terminate func()) {
		t.Helper()
		run := f.connect(t, mode, token, false)
		defer run.cancel()
		if token == device {
			page := visit("/", nil, 200)
			progress(page, 2)
			if !strings.Contains(page, "https://preview.") {
				t.Fatal("missing connected URL")
			}
		}
		if err := f.post([]byte("webhook")); err != nil {
			t.Fatal(err)
		}
		progress(visit("/", nil, 200), 3)
		ws := f.socket(t)
		if err := echoMessage(ws, "preview"); err != nil {
			t.Fatal(err)
		}
		terminate()
		run.wait(t, true)
		assertSocketClosed(t, ws)
		assertOffline(t, f.cfg.HTTPAddr, "preview")
		for _, transport := range []string{"quic", "tcp"} {
			f.connect(t, transport, token, true)
		}
	}
	check("quic", device, func() { visit("/remove-device", url.Values{"device": {deviceID}}, 303) })

	// Portal dates have minute granularity. Seed one short-lived test device
	// through the store so expiry runs without a minute-long sleep in CI.
	db, err := store.Open(f.cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	until := time.Now().Unix() + 3
	const expiring = "tna_expiring_device"
	if err := db.AddDevice(t.Context(), account, "temporary", fmt.Sprintf("%x", sha256.Sum256([]byte(expiring))), expiring[:12], "preview", until); err != nil {
		t.Fatal(err)
	}
	check("tcp", expiring, func() {})
	if time.Now().Unix() < until {
		t.Fatal("device disconnected before expiry")
	}

	primary := readField(visit("/token", url.Values{}, 200), secretField)
	check("quic", primary, func() { visit("/revoke", url.Values{"prefix": {primary[:12]}}, 303) })
	replacement := readField(visit("/token", url.Values{}, 200), secretField)
	visit("/delete", url.Values{"confirm": {"wrong@example.com"}}, 409)
	check("tcp", replacement, func() { visit("/delete", url.Values{"confirm": {memberEmail}}, 303) })
	if strings.Contains(visit("/", nil, 200), memberEmail) {
		t.Fatal("portal session survived deletion")
	}
	accounts, err := db.Accounts(t.Context(), "")
	if value, err := db.Record(t.Context(), account, "first_share"); err != nil || value != "" {
		t.Fatal("setup record survived deletion", err)
	}
	if err != nil || len(accounts) != 0 {
		t.Fatal("account still present", err)
	}
}
