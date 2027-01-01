package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func TestJoinURLPath(t *testing.T) {
	t.Parallel()
	tests := []struct{ base, request, want string }{
		{"", "/users", "/users"},
		{"/api", "/users", "/api/users"},
		{"/api/", "/users/", "/api/users/"},
	}
	for _, test := range tests {
		if got := joinURLPath(test.base, test.request); got != test.want {
			t.Errorf("joinURLPath(%q, %q) = %q, want %q", test.base, test.request, got, test.want)
		}
	}
}

func TestApplyTargetPreservesEscapingAndQueries(t *testing.T) {
	target, err := url.Parse("https://example.com/prefix%2F?target=1")
	if err != nil {
		t.Fatal(err)
	}
	request, err := url.Parse("/items/a%2Fb?request=2")
	if err != nil {
		t.Fatal(err)
	}
	applyTarget(request, target)
	if got := DisplayTarget(target.String()); got != "https://example.com/prefix%2F?[redacted]" {
		t.Fatalf("displayed target = %q", got)
	}
	const want = "https://example.com/prefix%2F/items/a%2Fb?target=1&request=2"
	if request.String() != want {
		t.Fatalf("target URL = %q, want %q", request, want)
	}
}

func TestResponseHeaderTimeoutConfiguration(t *testing.T) {
	t.Parallel()
	target, err := url.Parse("http://127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	withoutTimeout, err := New(Config{Server: "relay.test:443", Token: "secret", Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if withoutTimeout.transport.ResponseHeaderTimeout != 0 {
		t.Fatalf("default timeout = %s, want disabled", withoutTimeout.transport.ResponseHeaderTimeout)
	}
	withTimeout, err := New(Config{Server: "relay.test:443", Token: "secret", Target: target, ResponseHeaderTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if withTimeout.transport.ResponseHeaderTimeout != 2*time.Minute {
		t.Fatalf("configured timeout = %s", withTimeout.transport.ResponseHeaderTimeout)
	}
}

func TestForwardRequestLogging(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/private/items/a%2Fb?key=target-secret&token=public-secret" {
			t.Errorf("forwarded request URI = %q", r.RequestURI)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer target.Close()
	base, err := url.Parse(target.URL + "/private?key=target-secret")
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	var level slog.LevelVar
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: &level}))
	c, err := New(Config{Server: "relay.test:443", Token: "secret", Target: base, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	defer c.transport.CloseIdleConnections()
	forward := func(ctx context.Context, wantError bool) {
		t.Helper()
		output.Reset()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/items/a%2Fb?token=public-secret", strings.NewReader("body-secret"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer header-secret")
		res, _, err := c.forward(req)
		if res != nil {
			res.Body.Close()
		}
		if (err != nil) != wantError {
			t.Fatalf("forward error = %v, wantError = %v", err, wantError)
		}
	}
	check := func(status int, localFailure bool) {
		t.Helper()
		var event struct {
			Request RequestLog `json:"request"`
		}
		if err := json.Unmarshal(output.Bytes(), &event); err != nil {
			t.Fatalf("expected one request event, got %q: %v", output.String(), err)
		}
		got := event.Request
		if got.Method != "POST" || got.Path != "/items/a%2Fb" || got.Status != status ||
			got.LocalFailure != localFailure || got.Duration < 0 || strings.Contains(output.String(), "secret") {
			t.Fatalf("unexpected request log: %s", output.String())
		}
	}

	forward(t.Context(), false)
	if output.Len() != 0 {
		t.Fatalf("request logged without verbose mode: %s", output.String())
	}
	level.Set(slog.LevelDebug)
	forward(t.Context(), false)
	check(502, false)
	target.Close()
	forward(t.Context(), true)
	check(502, true)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	forward(ctx, true)
	check(0, false)
}

func TestLocalRequestWarningsAreRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		tunnel := &Client{config: Config{
			Target: &url.URL{Scheme: "http", Host: "127.0.0.1:3000", RawQuery: "key=private-value"},
			Logger: slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelWarn})),
		}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		failure := errors.New("connection refused")
		tunnel.logLocalRequestFailure(ctx, failure)
		tunnel.logLocalRequestFailure(t.Context(), &quic.StreamError{Remote: true})
		if output.Len() != 0 {
			t.Fatalf("canceled requests produced warnings: %s", &output)
		}
		for range 3 {
			tunnel.logLocalRequestFailure(t.Context(), failure)
		}
		if count := strings.Count(output.String(), "level=WARN"); count != 1 {
			t.Fatalf("got %d warnings during the first interval, want 1", count)
		}
		if strings.Contains(output.String(), "private-value") {
			t.Fatal("local failure log included the target query")
		}
		time.Sleep(time.Minute)
		tunnel.logLocalRequestFailure(t.Context(), failure)
		if count := strings.Count(output.String(), "level=WARN"); count != 2 {
			t.Fatalf("got %d warnings after the interval elapsed, want 2", count)
		}
	})
}

func TestClientReportsReplacementBeforeWelcome(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	certificates, err := tlsutil.NewSource(ctx, tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certificates.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", certificates.TLSConfig(tls.VersionTLS13, protocol.ALPN), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	tunnel, err := New(Config{
		Server: listener.Addr().String(), Token: "test-token", Domain: "test-domain",
		Target: &url.URL{Scheme: "http", Host: "127.0.0.1:3000"}, InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	relayDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			relayDone <- err
			return
		}
		defer conn.CloseWithError(0, "test complete")
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			relayDone <- err
			return
		}
		deadline, _ := ctx.Deadline()
		_ = stream.SetReadDeadline(deadline)
		var hello protocol.Hello
		if err := protocol.NewControlReader(stream).Decode(&hello); err != nil {
			relayDone <- err
			return
		}
		relayDone <- conn.CloseWithError(protocol.ReplacedCode, "tunnel replaced by a newer connection")
	}()
	runErr := tunnel.Run(ctx)
	if err := <-relayDone; err != nil {
		t.Fatalf("test relay: %v", err)
	}
	if !errors.Is(runErr, ErrReplaced) {
		t.Fatalf("Run() = %v, want ErrReplaced", runErr)
	}
}

func TestRejectedWebSocketSwitchLogsLocalFailure(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "other")
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer target.Close()
	base, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c, err := New(Config{Server: "relay.test:443", Token: "secret", Target: base, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	defer c.transport.CloseIdleConnections()
	req := httptest.NewRequest(http.MethodGet, "/socket", nil)
	req.RequestURI = ""
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	if res, socket, err := c.forward(req); err == nil || res != nil || socket != nil {
		t.Fatalf("invalid upgrade returned response %v, socket %v, error %v", res, socket, err)
	}
	var event struct {
		Request RequestLog `json:"request"`
	}
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Request.Status != http.StatusBadGateway || !event.Request.LocalFailure {
		t.Fatalf("unexpected request log: %s", output.String())
	}
}
