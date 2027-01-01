package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
)

func TestPublicURL(t *testing.T) {
	for port, want := range map[int]string{
		0:     "https://preview.example.test",
		443:   "https://preview.example.test",
		18443: "https://preview.example.test:18443",
	} {
		s := Server{config: Config{BaseDomain: "example.test", PublicPort: port}}
		if got := s.publicURL("preview"); got != want {
			t.Errorf("public port %d: got %q, want %q", port, got, want)
		}
	}
}

func TestPublicQUICDefaults(t *testing.T) {
	for port, want := range map[int]string{0: "relay.example.test:443", 443: "relay.example.test:443", 18443: "relay.example.test:18443"} {
		s := Server{config: Config{BaseDomain: "example.test", PublicPort: port}}
		if got := s.publicQUIC(); got != want {
			t.Errorf("public port %d: got %q, want %q", port, got, want)
		}
	}
}

func TestACMEPublicQUICHost(t *testing.T) {
	for _, host := range []string{"", "EdGe.Example.Test.", "example.test", "a.b.example.test", "edge.other.test"} {
		t.Run(host, func(t *testing.T) {
			config := Config{HTTPAddr: ":8080", QUICAddr: ":8443", AuthTokens: []string{"test"},
				Database: filepath.Join(t.TempDir(), "relay.db"), BaseDomain: "example.test", PublicQUICHost: host,
				ACMEEnabled: true, ACMEEmail: "test@example.test", ACMEStorage: t.TempDir(), CloudflareAPIToken: "fixture"}
			checkErr := CheckConfig(config)
			s, err := New(config)
			if s != nil {
				defer s.Close()
			}
			for _, got := range []error{checkErr, err} {
				if host == "" || host == "EdGe.Example.Test." {
					if got != nil {
						t.Fatal(got)
					}
				} else if got == nil || !strings.Contains(got.Error(), "outside the automatic ACME wildcard") {
					t.Fatalf("expected wildcard coverage error, got %v", got)
				}
			}
		})
	}
}

func TestCountersWithoutDashboard(t *testing.T) {
	s := Server{registry: newRegistry(), metrics: newMetrics()}
	s.registry.register(&session{domain: "preview", conn: testTunnelConnection{ctx: t.Context()}})
	s.metrics.totalConnections.Add(2)
	s.metrics.totalRequests.Add(3)
	s.metrics.failedRequests.Add(4)
	s.metrics.responseBytes.Add(5)
	s.metrics.billingFailures.Add(6)
	s.metrics.limitedRequests.Add(7)
	want := admin.Counters{ActiveTunnels: 1, TotalConnections: 2, TotalRequests: 3, FailedRequests: 4, ResponseBytes: 5, BillingFailures: 6, LimitedRequests: 7}
	if got := s.Counters(); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestConstantTimeEqual(t *testing.T) {
	t.Parallel()
	if !constantTimeEqual("correct horse", "correct horse") {
		t.Fatal("equal tokens were rejected")
	}
	if constantTimeEqual("correct horse", "wrong horse") {
		t.Fatal("different tokens were accepted")
	}
}

func TestRemoveHopByHopHeaders(t *testing.T) {
	t.Parallel()
	headers := http.Header{
		"Connection":         {"keep-alive, X-Private"},
		"Keep-Alive":         {"timeout=5"},
		"Proxy-Authenticate": {"secret"},
		"X-Private":          {"secret"},
		"X-Public":           {"visible"},
	}
	removeHopByHopHeaders(headers)
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "X-Private"} {
		if headers.Get(name) != "" {
			t.Errorf("hop-by-hop header %s was preserved", name)
		}
	}
	if headers.Get("X-Public") != "visible" {
		t.Fatal("end-to-end header was removed")
	}
}

func TestForwardingHeadersRejectSpoofing(t *testing.T) {
	t.Parallel()
	request, err := http.NewRequest(http.MethodGet, "http://demo.tunnl.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.RemoteAddr = "203.0.113.7:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.9")
	request.Header.Set("Forwarded", "for=198.51.100.9")
	request.Header.Set("X-Real-IP", "198.51.100.9")
	request.Header.Set("X-Forwarded-Proto", "https")
	addForwardingHeaders(request, false)
	if got := request.Header.Get("X-Forwarded-For"); got != "203.0.113.7" {
		t.Fatalf("X-Forwarded-For = %q, want direct peer address", got)
	}
	if request.Header.Get("Forwarded") != "" || request.Header.Get("X-Real-IP") != "" {
		t.Fatal("untrusted forwarding headers were preserved")
	}
	if got := request.Header.Get("X-Forwarded-Proto"); got != "http" {
		t.Fatalf("untrusted forwarded scheme = %q, want http", got)
	}
}

func TestForwardingHeadersFromTrustedProxy(t *testing.T) {
	t.Parallel()
	request, err := http.NewRequest(http.MethodGet, "http://demo.tunnl.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.RemoteAddr = "203.0.113.7:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.9")
	request.Header.Set("X-Forwarded-Proto", "https")
	addForwardingHeaders(request, true)
	if got := request.Header.Get("X-Forwarded-For"); got != "198.51.100.9, 203.0.113.7" {
		t.Fatalf("X-Forwarded-For = %q", got)
	}
	if got := request.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("trusted forwarded scheme = %q, want https", got)
	}
}

func TestPublicRoutesDisableIndexing(t *testing.T) {
	t.Parallel()
	service := &Server{config: Config{BaseDomain: "tunnl.test"}, registry: newRegistry(), metrics: newMetrics()}
	routes := service.routes()
	for _, test := range []struct {
		url    string
		status int
	}{
		{"http://status.tunnl.test/_tunnl/health", http.StatusOK},
		{"http://offline.tunnl.test/", http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, test.url, nil)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("%s returned %d, want %d", test.url, response.Code, test.status)
		}
		if got := response.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
			t.Errorf("%s returned X-Robots-Tag %q, want noindex, nofollow", test.url, got)
		}
	}
}

func TestPublicAdminRequiresHTTPSAndAuthentication(t *testing.T) {
	t.Parallel()
	const token = "admin-token-for-https-access-only"
	service, err := New(Config{
		HTTPAddr: "127.0.0.1:0", HTTPSAddr: "127.0.0.1:0", QUICAddr: "127.0.0.1:0",
		BaseDomain: "tunnl.test", Database: ":memory:", AdminPublic: true, AdminToken: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	routes := service.routes()
	for _, test := range []struct {
		url           string
		authenticated bool
		want          int
	}{
		{"https://admin.tunnl.test:8443/login", false, http.StatusOK},
		{"https://admin.tunnl.test/api/v1/status", false, http.StatusUnauthorized},
		{"https://admin.tunnl.test/api/v1/status", true, http.StatusOK},
		{"http://admin.tunnl.test/api/v1/status", true, http.StatusNotFound},
		{"https://user.tunnl.test/api/v1/status", true, http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodGet, test.url, nil)
		if test.authenticated {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := &adminDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		routes.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("%s returned %d, want %d", test.url, response.Code, test.want)
		}
		if test.want == http.StatusNotFound {
			if !response.read.IsZero() || !response.write.IsZero() {
				t.Errorf("admin deadlines were applied to %s", test.url)
			}
		} else if response.read.IsZero() || response.write.Sub(response.read) != adminWriteTimeout-adminReadTimeout {
			t.Errorf("missing admin deadlines for %s: read=%v write=%v", test.url, response.read, response.write)
		}
	}
}

func TestPublicAdminLimitsProxyClientsIndependently(t *testing.T) {
	t.Parallel()
	const token = "admin-token-for-https-access-only"
	service, err := New(Config{
		HTTPAddr: "127.0.0.1:0", HTTPSAddr: "127.0.0.1:0", QUICAddr: "127.0.0.1:0",
		BaseDomain: "tunnl.test", Database: ":memory:", AdminPublic: true, AdminToken: token,
		AdminProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	routes := service.routes()
	for _, test := range []struct {
		peer  string
		chain string
		want  int
	}{
		{"198.51.100.1:8443", "192.0.2.1", http.StatusUnauthorized},
		{"198.51.100.1:8443", "192.0.2.2, 192.0.2.1", http.StatusUnauthorized},
		{"198.51.100.1:8443", "192.0.2.1", http.StatusUnauthorized},
		{"198.51.100.2:8443", "192.0.2.1", http.StatusUnauthorized},
		{"198.51.100.2:8443", "192.0.2.1", http.StatusTooManyRequests},
		{"198.51.100.2:8443", "192.0.2.2", http.StatusOK},
		{"192.0.2.3:8443", "192.0.2.1", http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodGet, "https://admin.tunnl.test/api/v1/status", nil)
		request.RemoteAddr = test.peer
		request.Header.Set("X-Forwarded-For", test.chain)
		if test.want == http.StatusOK {
			request.Header.Set("Authorization", "Bearer "+token)
		} else {
			request.Header.Set("Authorization", "Bearer wrong")
		}
		response := &adminDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		routes.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Fatalf("peer %s with forwarded chain %q returned %d, want %d", test.peer, test.chain, response.Code, test.want)
		}
	}
}

type adminDeadlineRecorder struct {
	*httptest.ResponseRecorder
	read, write time.Time
}

func (r *adminDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	r.read = deadline
	return nil
}

func (r *adminDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.write = deadline
	return nil
}

func TestAdminListenerDefaultsToLoopback(t *testing.T) {
	t.Parallel()
	_, err := New(Config{
		HTTPAddr:   "127.0.0.1:0",
		QUICAddr:   "127.0.0.1:0",
		BaseDomain: "tunnl.test",
		Database:   filepath.Join(t.TempDir(), "tunnl.db"),
		AdminAddr:  ":9090",
		AdminToken: strings.Repeat("a", 32),
	})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("remote admin listener error = %v", err)
	}
}

func TestServerRejectsInvalidListenerAddresses(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		set  func(*Config)
		want string
	}{
		{"HTTP missing port", func(config *Config) { config.HTTPAddr = "localhost" }, "invalid HTTP listen address"},
		{"HTTP host with whitespace", func(config *Config) { config.HTTPAddr = "localhost :8080" }, "invalid HTTP listen host"},
		{"HTTPS out-of-range port", func(config *Config) { config.HTTPSAddr = ":70000" }, "invalid HTTPS listen port"},
		{"QUIC invalid port", func(config *Config) { config.QUICAddr = "[::1]:-1" }, "invalid QUIC listen port"},
		{"public QUIC port", func(config *Config) { config.PublicQUICPort = 65536 }, "public QUIC port"},
		{"public QUIC hostname", func(config *Config) { config.PublicQUICHost = "relay.test --insecure" }, "invalid public QUIC host"},
		{"QUIC malformed IPv6 host", func(config *Config) { config.QUICAddr = "[2001:::1]:8443" }, "invalid QUIC listen host"},
		{"admin missing port", func(config *Config) { config.AdminAddr = "localhost" }, "invalid admin listen address"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := Config{HTTPAddr: "127.0.0.1:0", QUICAddr: "127.0.0.1:0", BaseDomain: "tunnl.test", Database: ":memory:", AuthTokens: []string{"test"}}
			test.set(&config)
			service, err := New(config)
			if service != nil {
				defer service.Close()
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("New returned %v, want %s", err, test.want)
			}
		})
	}
}

func TestValidateListenersAcceptsSupportedAddressForms(t *testing.T) {
	t.Parallel()
	config := Config{HTTPAddr: ":http", HTTPSAddr: "Web_Node.example.test.:0", QUICAddr: "[fe80::1%test0]:8443", AdminAddr: "[::1]:9090"}
	if err := validateListeners(config); err != nil {
		t.Fatal(err)
	}
}

func TestServerAllowsLocalhostBaseDomainWithoutACME(t *testing.T) {
	t.Parallel()
	config := Config{HTTPAddr: "127.0.0.1:0", QUICAddr: "127.0.0.1:0", BaseDomain: "localhost", Database: ":memory:", AuthTokens: []string{"test"}}
	service, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	config.ACMEEnabled = true
	if _, err := New(config); err == nil || !strings.Contains(err.Error(), "automatic ACME requires a fully qualified base domain") {
		t.Fatalf("localhost with automatic ACME returned %v", err)
	}
}

func TestReconcileDNSRejectsSavedSettingsChangedAfterReview(t *testing.T) {
	t.Parallel()
	service, err := New(Config{HTTPAddr: "127.0.0.1:0", QUICAddr: "127.0.0.1:0", BaseDomain: "tunnl.test", Database: ":memory:", AuthTokens: []string{"test"}})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	ctx := context.Background()
	config := admin.DNSConfig{Provider: "cloudflare", Zone: "tunnl.test", Target: "203.0.113.10"}
	previous, err := service.SetDNS(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	config.Target = "203.0.113.11"
	current, err := service.SetDNS(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if previous.Revision == current.Revision || previous.Revision == "" {
		t.Fatal("different DNS targets share a revision")
	}
	if _, err := service.ReconcileDNS(ctx, previous.Revision+".records"); !errors.Is(err, admin.ErrStaleDNSPlan) {
		t.Fatalf("reconcile stale revision returned %v", err)
	}
	if _, err := service.ReconcileDNS(ctx, current.Revision); !errors.Is(err, admin.ErrStaleDNSPlan) {
		t.Fatalf("reconcile config revision without a reviewed record state returned %v", err)
	}
	if _, err := service.ReconcileDNS(ctx, current.Revision+".records"); err == nil || !strings.Contains(err.Error(), "TUNNL_CLOUDFLARE_API_TOKEN is not configured") {
		t.Fatalf("reconcile current revision returned %v, want the provider's missing-credential error", err)
	}
}

func TestAdminSaveDNSRejectsStaleRevision(t *testing.T) {
	t.Parallel()
	token := strings.Repeat("a", 32)
	service, err := New(Config{
		HTTPAddr: "127.0.0.1:0", QUICAddr: "127.0.0.1:0", BaseDomain: "tunnl.test", Database: ":memory:",
		AdminAddr: "127.0.0.1:0", AdminToken: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	ctx := context.Background()
	initial, err := service.DNS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current, err := service.SetDNS(ctx, admin.DNSConfig{Provider: "cloudflare", Zone: "tunnl.test", Target: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}

	put := func(revision string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"provider":"cloudflare","zone":"tunnl.test","target":"203.0.113.11","revision":%q}`, revision)
		request := httptest.NewRequest(http.MethodPut, "/api/v1/dns", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		service.admin.ServeHTTP(response, request)
		return response
	}
	if response := put(initial.Revision); response.Code != http.StatusConflict {
		t.Fatalf("stale write returned %d: %s", response.Code, response.Body)
	}
	if saved, err := service.DNS(ctx); err != nil || saved.Target != current.Target {
		t.Fatalf("stale write changed the saved configuration: %+v, %v", saved, err)
	}
	if response := put(current.Revision); response.Code != http.StatusOK {
		t.Fatalf("current write returned %d: %s", response.Code, response.Body)
	}
	if saved, err := service.DNS(ctx); err != nil || saved.Target != "203.0.113.11" {
		t.Fatalf("current write did not save the requested target: %+v, %v", saved, err)
	}
}

func TestManagedClientTokenAuthenticationAndRevocation(t *testing.T) {
	t.Parallel()
	service, err := New(Config{
		HTTPAddr:   "127.0.0.1:0",
		QUICAddr:   "127.0.0.1:0",
		BaseDomain: "tunnl.test",
		Database:   filepath.Join(t.TempDir(), "tunnl.db"),
		AdminAddr:  "127.0.0.1:9090",
		AdminToken: strings.Repeat("a", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	ctx := context.Background()
	created, err := service.CreateToken(ctx, "test client")
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := service.authenticate(ctx, created.Secret); err != nil || !valid {
		t.Fatal("managed client token was rejected")
	}
	impact, err := service.Impact(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RevokeToken(ctx, created.ID, impact.Revision); err != nil {
		t.Fatal(err)
	}
	if valid, err := service.authenticate(ctx, created.Secret); err != nil || valid {
		t.Fatal("revoked managed client token was accepted")
	}
}

type handshakeWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w handshakeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestWebSocketHandshakeInterruptsStalledWrite(t *testing.T) {
	for _, event := range []string{"session shutdown", "write timeout", "visitor disconnect"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, visitor := net.Pipe()
				defer conn.Close()
				defer visitor.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := Server{metrics: newMetrics()}
				v := &session{conn: testTunnelConnection{ctx: ctx}}
				result := admin.Request{Outcome: "relay"}
				done := make(chan struct{})
				start := time.Now()
				go func() {
					defer close(done)
					s.serveWebSocket(handshakeWriter{httptest.NewRecorder(), conn}, v, nil, nil, &result)
				}()
				synctest.Wait()
				want := webSocketHandshakeTimeout
				outcome, failures := "canceled", uint64(0)
				if event == "session shutdown" {
					cancel()
					want = 0
					outcome, failures = "relay", 1
				} else if event == "visitor disconnect" {
					visitor.Close()
					want = 0
				}
				select {
				case <-done:
					if elapsed := time.Since(start); elapsed != want {
						t.Fatalf("handshake took %v, want %v", elapsed, want)
					}
					if result.Status != 101 || result.Outcome != outcome || s.metrics.failedRequests.Load() != failures || s.metrics.originResponses.Load() != 0 {
						t.Fatalf("unexpected handshake result %+v, failures %d", result, s.metrics.failedRequests.Load())
					}
				case <-time.After(webSocketHandshakeTimeout + time.Second):
					t.Fatal("handshake remained blocked")
				}
			})
		})
	}
}
