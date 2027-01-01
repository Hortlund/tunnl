package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testAdminToken = "this-is-a-long-test-admin-token-1234567890"

type fakeBackend struct{ Backend }

func (fakeBackend) Counters() Counters                       { return Counters{TotalRequests: 42} }
func (fakeBackend) Status(context.Context) (Status, error)   { return Status{Version: "0.1.0"}, nil }
func (fakeBackend) Metrics(context.Context) (Metrics, error) { return Metrics{}, nil }
func (fakeBackend) Tokens(context.Context) ([]Token, error)  { return []Token{}, nil }
func (fakeBackend) CreateToken(_ context.Context, label string) (CreatedToken, error) {
	return CreatedToken{Token: Token{ID: "one", Label: label}, Secret: "tnl_secret"}, nil
}
func (fakeBackend) RevokeToken(context.Context, string, string) error { return nil }
func (fakeBackend) Reservations(context.Context, string) ([]Reservation, error) {
	return []Reservation{}, nil
}
func (fakeBackend) ReleaseReservation(context.Context, string, string) error { return nil }
func (fakeBackend) PlanDNS(context.Context) (DNSPlan, error)                 { return DNSPlan{}, nil }
func (fakeBackend) DNS(context.Context) (DNSConfig, error) {
	return DNSConfig{Provider: "manual"}, nil
}
func (fakeBackend) SetDNS(_ context.Context, value DNSConfig) (DNSConfig, error) { return value, nil }
func (fakeBackend) ReconcileDNS(context.Context, string) (OperationResult, error) {
	return OperationResult{Message: "done"}, nil
}

type dnsReviewBackend struct{ fakeBackend }

func (dnsReviewBackend) ReconcileDNS(_ context.Context, revision string) (OperationResult, error) {
	if revision != "current-plan" {
		return OperationResult{}, ErrStaleDNSPlan
	}
	return OperationResult{Message: "done"}, nil
}

func TestReconcileDNSRequiresCurrentPlan(t *testing.T) {
	t.Parallel()
	handler, err := NewHandler(testAdminToken, dnsReviewBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := handler.Routes()
	for _, test := range []struct {
		body string
		want int
	}{
		{`{}`, http.StatusBadRequest},
		{`{"revision":"old-plan"}`, http.StatusConflict},
		{`{"revision":"current-plan"}`, http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/dns/reconcile", strings.NewReader(test.body))
		request.Header.Set("Authorization", "Bearer "+testAdminToken)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("reconcile %s returned %d, want %d", test.body, response.Code, test.want)
		}
	}
}

func TestHandlerRequiresStrongAdminToken(t *testing.T) {
	t.Parallel()
	if _, err := NewHandler("short", fakeBackend{}, nil); err == nil {
		t.Fatal("short admin token was accepted")
	}
}

func TestHandlerBearerAuthentication(t *testing.T) {
	t.Parallel()
	handler, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	response := httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("unauthorized response = %d, headers=%v", response.Code, response.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	request.Header.Set("Authorization", "Bearer "+testAdminToken)
	response = httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated response = %d: %s", response.Code, response.Body.String())
	}
	var status Status
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil || status.Version != "0.1.0" {
		t.Fatalf("status = %#v, %v", status, err)
	}
}

func TestMetricsEndpointUsesBearerAuthentication(t *testing.T) {
	t.Parallel()
	handler, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+testAdminToken)
	response := httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics response = %d: %s", response.Code, response.Body.String())
	}
}

func TestHandlerSharesAuthBackoffAcrossBrowserAndAPI(t *testing.T) {
	t.Parallel()
	handler, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	handler.authLimit.now = func() time.Time { return now }
	routes := handler.Routes()

	login := func(token string) *http.Request {
		body := url.Values{"token": {token}}.Encode()
		request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
		request.RemoteAddr = "192.0.2.1:1234"
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return request
	}
	api := func(token, peer string) *http.Request {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
		request.RemoteAddr = peer
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		return request
	}
	check := func(request *http.Request, want int, retryAfter string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		if response.Code != want || response.Header().Get("Retry-After") != retryAfter {
			t.Fatalf("%s %s returned %d, Retry-After %q, want %d and %q", request.Method, request.URL,
				response.Code, response.Header().Get("Retry-After"), want, retryAfter)
		}
		return response
	}

	const peer = "[::ffff:192.0.2.1]:4321"
	const otherPeer = "192.0.2.2:4321"
	cookies := check(login(testAdminToken), http.StatusSeeOther, "").Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login returned %d cookies, want 1", len(cookies))
	}
	request := login("wrong")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	check(request, http.StatusForbidden, "")

	for range authFailureLimit {
		check(api("", peer), http.StatusUnauthorized, "")
	}
	for range 2 {
		check(login("wrong"), http.StatusSeeOther, "")
		check(api("wrong", peer), http.StatusUnauthorized, "")
	}
	limited := check(login("wrong"), http.StatusTooManyRequests, "2")
	if !strings.Contains(limited.Body.String(), "Try again in 2 seconds.") {
		t.Fatalf("login page missing the backoff message: %s", limited.Body)
	}

	request = api(testAdminToken, peer)
	request.Header.Set("X-Forwarded-For", "192.0.2.2")
	limited = check(request, http.StatusTooManyRequests, "2")
	if !strings.HasPrefix(limited.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("rate-limited API returned %q", limited.Header().Get("Content-Type"))
	}
	check(api(testAdminToken, otherPeer), http.StatusOK, "")
	request = api("", peer)
	request.AddCookie(cookies[0])
	check(request, http.StatusOK, "")

	now = now.Add(1500 * time.Millisecond)
	check(api("wrong", peer), http.StatusTooManyRequests, "1")
	now = now.Add(500 * time.Millisecond)
	check(api("wrong", peer), http.StatusTooManyRequests, "4")
	now = now.Add(4 * time.Second)
	check(api(testAdminToken, peer), http.StatusOK, "")
	check(login("wrong"), http.StatusSeeOther, "")
}

func TestHandlerBrowserSessionRequiresCSRF(t *testing.T) {
	t.Parallel()
	handler, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"token": {testAdminToken}}
	request := httptest.NewRequest(http.MethodPost, "https://admin.example.test/login", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || len(response.Result().Cookies()) != 1 {
		t.Fatalf("login response = %d, cookies=%v", response.Code, response.Result().Cookies())
	}
	cookie := response.Result().Cookies()[0]
	if cookie.Name != "__Host-tunnl_admin_session" || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" {
		t.Fatalf("insecure admin session cookie: %#v", cookie)
	}

	request = httptest.NewRequest(http.MethodPost, "https://admin.example.test/api/v1/tokens", strings.NewReader(`{"label":"Andy"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("mutation without CSRF = %d", response.Code)
	}

	handler.mu.Lock()
	csrf := handler.sessions[cookie.Value].csrf
	handler.mu.Unlock()
	request = httptest.NewRequest(http.MethodPost, "https://admin.example.test/api/v1/tokens", strings.NewReader(`{"label":"Andy"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("mutation with CSRF = %d: %s", response.Code, response.Body.String())
	}
}

func TestHandlerAllowsSameOriginLoginOnPrivateHTTP(t *testing.T) {
	t.Parallel()
	handler, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := handler.Routes()
	const origin = "http://192.0.2.10:9090"
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, httptest.NewRequest(http.MethodGet, origin+"/login", nil))
	if got := response.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("login page referrer policy = %q, want same-origin", got)
	}

	body := url.Values{"token": {testAdminToken}}.Encode()
	for _, test := range []struct {
		origin string
		want   int
	}{
		{origin, http.StatusSeeOther},
		{"http://192.0.2.11:9090", http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodPost, origin+"/login", strings.NewReader(body))
		request.Header.Set("Origin", test.origin)
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("login with Origin %q returned %d, want %d", test.origin, response.Code, test.want)
		}
	}
}

func TestPrometheusRequiresAdmin(t *testing.T) {
	h, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	for _, credential := range []string{"", "wrong", testAdminToken} {
		r := httptest.NewRequest("GET", "/metrics", nil)
		if credential != "" {
			r.Header.Set("Authorization", "Bearer "+credential)
		}
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		if credential == testAdminToken {
			if w.Code != 200 || !strings.Contains(w.Body.String(), "tunnl_requests_total 42") || strings.Contains(w.Body.String(), testAdminToken) {
				t.Fatal("invalid scrape")
			}
		} else if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
			t.Fatalf("unauthenticated scrape returned %d %v", w.Code, w.Header())
		}
	}
}

func (fakeBackend) Requests(_ context.Context, domain string, connected time.Time) ([]Request, error) {
	if domain != "preview" || (!connected.IsZero() && !connected.Equal(time.Unix(1, 123))) {
		return nil, ErrStaleTunnel
	}
	return []Request{{Status: 200}}, nil
}

func TestRequestsCanRequireCurrentConnection(t *testing.T) {
	handler, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := handler.Routes()
	for query, want := range map[string]int{
		"": 200,
		"?connected_at=1970-01-01T00:00:01.000000123Z": 200,
		"?connected_at=1970-01-01T00:00:01.000000122Z": 409,
		"?connected_at=invalid":                        400,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tunnels/preview/requests"+query, nil)
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("%q: got %d want %d", query, w.Code, want)
		}
	}
}

func TestBusinessFormAuthentication(t *testing.T) {
	h, err := NewHandler(testAdminToken, fakeBackend{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var csrf string
	if err = h.ConfigureOperators("observer:viewer:"+strings.Repeat("x", 36), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		csrf = CSRFToken(r)
		w.WriteHeader(204)
	})); err != nil {
		t.Fatal(err)
	}
	routes := h.Routes()
	request := func(method, path, body string, cookie *http.Cookie, status int) *http.Response {
		req := httptest.NewRequest(method, "https://admin.example.test"+path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s got %d expected %d", path, w.Code, status)
		}
		return w.Result()
	}
	cookie := request("POST", "/login", url.Values{"token": {testAdminToken}}.Encode(), nil, 303).Cookies()[0]
	request("GET", "/business", "", cookie, 204)
	if csrf == "" {
		t.Fatal("missing csrf")
	}
	request("POST", "/business/controls?_csrf="+url.QueryEscape(csrf), "", cookie, 403)
	request("POST", "/business/controls", "_csrf=bad", cookie, 403)
	request("POST", "/business/controls", "_csrf="+url.QueryEscape(csrf), cookie, 204)
	viewer := request("POST", "/login", "token="+strings.Repeat("x", 36), nil, 303).Cookies()[0]
	request("GET", "/business", "", viewer, 403)
	request("POST", "/business/controls", "_csrf="+url.QueryEscape(h.sessions[viewer.Value].csrf), viewer, 403)
}
