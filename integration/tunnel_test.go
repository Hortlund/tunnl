package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
)

func TestHTTPForwardingAndStableReservation(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Target", "reached")
		writer.Header().Set("X-Robots-Tag", "index, follow, indexifembedded")
		writer.Header().Set("X-Seen-Forwarded-For", request.Header.Get("X-Forwarded-For"))
		if request.URL.Path == "/events" {
			writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			_, _ = io.WriteString(writer, "data: ready\n\n")
			_ = http.NewResponseController(writer).Flush()
			<-request.Context().Done()
			return
		}
		if request.URL.Path == "/reject-upload" {
			writer.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = io.WriteString(writer, "rejected")
			return
		}
		_, _ = io.WriteString(writer, "hello through tunnl: "+request.URL.Path)
	}))
	defer target.Close()

	httpAddr := freeTCPAddr(t)
	quicAddr := freeUDPAddr(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service, err := server.New(server.Config{
		HTTPAddr:   httpAddr,
		QUICAddr:   quicAddr,
		BaseDomain: "tunnl.test",
		PublicPort: 443,
		Database:   filepath.Join(t.TempDir(), "tunnl.db"),
		AuthTokens: []string{"integration-secret"},
		Logger:     logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	serverCtx, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- service.Run(serverCtx) }()
	waitForHealth(t, httpAddr)

	targetURL := targetURL(t, target.URL)
	clientCtx, stopClient := context.WithCancel(context.Background())
	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{
		Server:             quicAddr,
		Token:              "integration-secret",
		Domain:             "stable-name",
		Target:             targetURL,
		InsecureSkipVerify: true,
		DisableState:       true,
		Logger:             logger,
		OnReady:            func(welcome protocol.Welcome) { ready <- welcome },
	})
	if err != nil {
		t.Fatal(err)
	}
	clientErrors := make(chan error, 1)
	go func() { clientErrors <- tunnel.Run(clientCtx) }()
	select {
	case welcome := <-ready:
		if welcome.Domain != "stable-name" {
			t.Fatalf("domain = %q, want stable-name", welcome.Domain)
		}
	case err := <-clientErrors:
		t.Fatalf("client stopped before ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("client did not become ready")
	}

	request, err := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/working", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "stable-name.tunnl.test"
	request.Header.Set("X-Forwarded-For", "198.51.100.9")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "hello through tunnl: /working" || response.Header.Get("X-Target") != "reached" {
		t.Fatalf("unexpected response: status=%d header=%q body=%q", response.StatusCode, response.Header.Get("X-Target"), body)
	}
	if got := response.Header.Values("X-Robots-Tag"); len(got) != 1 || got[0] != "noindex, nofollow" {
		t.Fatalf("forwarded X-Robots-Tag = %q, want only noindex, nofollow", got)
	}
	if got := response.Header.Get("X-Seen-Forwarded-For"); got == "198.51.100.9" || got == "" {
		t.Fatalf("untrusted forwarding address reached target: %q", got)
	}

	healthRequest, err := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/_tunnl/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	healthRequest.Host = "stable-name.tunnl.test"
	healthResponse, err := http.DefaultClient.Do(healthRequest)
	if err != nil {
		t.Fatal(err)
	}
	healthBody, err := io.ReadAll(healthResponse.Body)
	healthResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(healthBody); got != "hello through tunnl: /_tunnl/health" {
		t.Fatalf("tunnel health path was intercepted: %q", got)
	}
	eventsCtx, cancelEvents := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelEvents()
	eventsRequest, err := http.NewRequestWithContext(eventsCtx, http.MethodGet, "http://"+httpAddr+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	eventsRequest.Host = "stable-name.tunnl.test"
	eventsResponse, err := http.DefaultClient.Do(eventsRequest)
	if err != nil {
		t.Fatal(err)
	}
	firstEvent, err := bufio.NewReader(eventsResponse.Body).ReadString('\n')
	eventsResponse.Body.Close()
	cancelEvents()
	if err != nil || firstEvent != "data: ready\n" {
		t.Fatalf("first streaming event = %q, error = %v", firstEvent, err)
	}

	uploadCtx, cancelUpload := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelUpload()
	uploadRequest, err := http.NewRequestWithContext(uploadCtx, http.MethodPost, "http://"+httpAddr+"/reject-upload", bytes.NewReader(make([]byte, 16<<20)))
	if err != nil {
		t.Fatal(err)
	}
	uploadRequest.Host = "stable-name.tunnl.test"
	uploadResponse, err := http.DefaultClient.Do(uploadRequest)
	if err != nil {
		t.Fatalf("early upload response deadlocked: %v", err)
	}
	uploadBody, err := io.ReadAll(uploadResponse.Body)
	uploadResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if uploadResponse.StatusCode != http.StatusRequestEntityTooLarge || string(uploadBody) != "rejected" {
		t.Fatalf("early upload response: status=%d body=%q", uploadResponse.StatusCode, uploadBody)
	}

	stopClient()
	select {
	case err := <-clientErrors:
		if err != nil {
			t.Fatalf("client shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not stop")
	}
	stopServer()
	select {
	case err := <-serverErrors:
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestTunnelOriginResponseMetrics(t *testing.T) {
	t.Parallel()
	const originHeader = "Tunnl-Origin-Response"
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set(originHeader, "app-defined-value")
		http.Error(writer, "origin sent Bad Gateway", http.StatusBadGateway)
	}))
	defer target.Close()

	httpAddr, quicAddr := freeTCPAddr(t), freeUDPAddr(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const token = "integration-secret"
	service, err := server.New(server.Config{
		HTTPAddr: httpAddr, QUICAddr: quicAddr, BaseDomain: "tunnl.test",
		Database: filepath.Join(t.TempDir(), "tunnl.db"), AuthTokens: []string{token}, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- service.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-serverErrors; err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	}()
	waitForHealth(t, httpAddr)

	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{
		Server: quicAddr, Token: token, Domain: "response-source", Target: targetURL(t, target.URL),
		InsecureSkipVerify: true, DisableState: true, Logger: logger,
		OnReady: func(welcome protocol.Welcome) { ready <- welcome },
	})
	if err != nil {
		t.Fatal(err)
	}
	clientErrors := make(chan error, 1)
	go func() { clientErrors <- tunnel.Run(ctx) }()
	select {
	case welcome := <-ready:
		if !welcome.ResponseSource {
			t.Fatal("origin response metadata was not negotiated")
		}
	case err := <-clientErrors:
		t.Fatalf("client stopped before ready: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	fetch := func(wantBody, wantHeader string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+httpAddr, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "response-source.tunnl.test"
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if got := response.Header.Get(originHeader); got != wantHeader {
			t.Errorf("public response header = %q, want %q", got, wantHeader)
		}
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusBadGateway || strings.TrimSpace(string(body)) != wantBody {
			t.Fatalf("status=%d body=%q read error=%v", response.StatusCode, body, err)
		}
	}
	fetch("origin sent Bad Gateway", "app-defined-value")
	target.Close()
	fetch("local service unavailable", "")

	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		metrics, err := service.Metrics(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var completed, failures, origins uint64
		for _, sample := range metrics.Samples {
			completed += sample.CompletedRequests
			failures += sample.FailedRequests
			origins += sample.OriginResponses
		}
		if completed >= 2 {
			if completed != 2 || failures != 0 || origins != 1 {
				t.Fatalf("telemetry reported %d completions, %d relay failures, %d app responses", completed, failures, origins)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("relay did not sample both responses")
		case <-ticker.C:
		}
	}
}

func TestHeartbeatTimeoutDisconnectsClient(t *testing.T) {
	httpAddr := freeTCPAddr(t)
	quicAddr := freeUDPAddr(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service, err := server.New(server.Config{
		HTTPAddr:         httpAddr,
		QUICAddr:         quicAddr,
		BaseDomain:       "tunnl.test",
		Database:         filepath.Join(t.TempDir(), "tunnl.db"),
		AuthTokens:       []string{"integration-secret"},
		HeartbeatTimeout: 200 * time.Millisecond,
		Logger:           logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	serverCtx, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- service.Run(serverCtx) }()
	waitForHealth(t, httpAddr)

	target := targetURL(t, "http://127.0.0.1:3001")
	clientCtx, stopClient := context.WithCancel(context.Background())
	defer stopClient()
	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{
		Server:             quicAddr,
		Token:              "integration-secret",
		Domain:             "heartbeat-test",
		Target:             target,
		InsecureSkipVerify: true,
		DisableState:       true,
		Logger:             logger,
		OnReady:            func(welcome protocol.Welcome) { ready <- welcome },
	})
	if err != nil {
		t.Fatal(err)
	}
	clientErrors := make(chan error, 1)
	go func() { clientErrors <- tunnel.Run(clientCtx) }()
	select {
	case <-ready:
	case err := <-clientErrors:
		t.Fatalf("client stopped before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("client did not become ready")
	}
	select {
	case err := <-clientErrors:
		if err == nil {
			t.Fatal("heartbeat timeout closed client without a reconnectable error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client remained connected after heartbeat timeout")
	}
	stopServer()
	select {
	case err := <-serverErrors:
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestManagedTokenConnectsAndRevocationDisconnects(t *testing.T) {
	httpAddr := freeTCPAddr(t)
	quicAddr := freeUDPAddr(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service, err := server.New(server.Config{
		HTTPAddr:   httpAddr,
		QUICAddr:   quicAddr,
		BaseDomain: "tunnl.test",
		Database:   filepath.Join(t.TempDir(), "tunnl.db"),
		AdminAddr:  "127.0.0.1:0",
		AdminToken: strings.Repeat("a", 32),
		Logger:     logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	created, err := service.CreateToken(context.Background(), "integration client")
	if err != nil {
		t.Fatal(err)
	}
	serverCtx, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- service.Run(serverCtx) }()
	waitForHealth(t, httpAddr)

	clientCtx, stopClient := context.WithCancel(context.Background())
	defer stopClient()
	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{
		Server:             quicAddr,
		Token:              created.Secret,
		Domain:             "managed-token",
		Target:             targetURL(t, "http://127.0.0.1:3001"),
		InsecureSkipVerify: true,
		DisableState:       true,
		Logger:             logger,
		OnReady:            func(welcome protocol.Welcome) { ready <- welcome },
	})
	if err != nil {
		t.Fatal(err)
	}
	clientErrors := make(chan error, 1)
	go func() { clientErrors <- tunnel.Run(clientCtx) }()
	select {
	case <-ready:
	case err := <-clientErrors:
		t.Fatalf("managed-token client stopped before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("managed-token client did not become ready")
	}
	reservations, err := service.Reservations(context.Background(), "managed")
	if err != nil || len(reservations) != 1 || !reservations[0].Connected {
		t.Fatalf("active reservations = %#v, error = %v", reservations, err)
	}
	if err := service.ReleaseReservation(context.Background(), "managed-token"); err == nil {
		t.Fatal("active reservation was released")
	}
	if err := service.RevokeToken(context.Background(), created.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-clientErrors:
		if err == nil {
			t.Fatal("revocation stopped client without an error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("revocation did not disconnect client")
	}
	if err := service.ReleaseReservation(context.Background(), "managed-token"); err != nil {
		t.Fatal(err)
	}
	reservations, err = service.Reservations(context.Background(), "managed")
	if err != nil || len(reservations) != 0 {
		t.Fatalf("released reservations = %#v, error = %v", reservations, err)
	}
	stopServer()
	select {
	case err := <-serverErrors:
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.LocalAddr().String()
	listener.Close()
	return address
}

func waitForHealth(t *testing.T, address string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		response, err := http.Get("http://" + address + "/_tunnl/ready")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server health endpoint did not become ready")
}

func targetURL(t *testing.T, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
