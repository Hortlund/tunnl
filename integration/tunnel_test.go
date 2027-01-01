package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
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

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
)

func TestHTTPForwardingAndStableReservation(t *testing.T) {
	for _, transport := range []string{"quic", "tcp"} {
		t.Run(transport, func(t *testing.T) { checkHTTPForwarding(t, transport) })
	}
}

func checkHTTPForwarding(t *testing.T, transport string) {
	truncateResponse := make(chan struct{})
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
			_ = http.NewResponseController(writer).EnableFullDuplex()
			writer.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = io.WriteString(writer, "rejected")
			return
		}
		if request.URL.Path == "/truncated" {
			writer.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(writer, "data: ready\n\n")
			_ = http.NewResponseController(writer).Flush()
			select {
			case <-truncateResponse:
			case <-request.Context().Done():
			}
			panic(http.ErrAbortHandler)
		}
		_, _ = io.WriteString(writer, "hello through tunnl: "+request.URL.Path)
	}))
	defer target.Close()

	httpAddr := loopback
	quicAddr := loopback
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	httpsAddr := ""
	if transport == "tcp" {
		httpsAddr = loopback
	}
	service, err := server.New(server.Config{HTTPSAddr: httpsAddr,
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
	httpAddr, httpsAddr, quicAddr = startRelay(t, serverCtx, service, serverErrors)
	relay := quicAddr
	if transport == "tcp" {
		relay = httpsAddr
	}
	waitForHealth(t, httpAddr)

	targetURL := targetURL(t, target.URL)
	clientCtx, stopClient := context.WithCancel(context.Background())
	defer stopClient()
	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{Transport: transport,
		Server:             relay,
		Token:              "integration-secret",
		Domain:             "stable-name",
		Target:             targetURL,
		InsecureSkipVerify: true,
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
		if welcome.Domain != "stable-name" || welcome.Temporary {
			t.Fatalf("domain = %q, want stable-name", welcome.Domain)
		}
		status, err := service.Status(t.Context())
		if err != nil || len(status.Tunnels) != 1 || status.Tunnels[0].URL != welcome.URL || welcome.URL != "https://stable-name.tunnl.test" {
			t.Fatalf("admin tunnels = %+v, client URL = %q, error = %v", status.Tunnels, welcome.URL, err)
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
	assertEarlyUploadRejection(t, httpAddr)
	for deadline := time.Now().Add(2 * time.Second); ; {
		rows, err := service.Requests(t.Context(), "stable-name", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		streamCanceled := false
		for _, row := range rows {
			if row.Outcome == "canceled" && row.Status == http.StatusOK {
				streamCanceled = true
			}
			if row.Status == 413 {
				if row.Outcome != "upstream" {
					t.Fatalf("early rejection misclassified: %+v", row)
				}
				count++
			}
		}
		if count == 2 && streamCanceled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing upload or canceled stream history: %+v", rows)
		}
		time.Sleep(10 * time.Millisecond)
	}
	assertOffline(t, httpAddr, "unassigned")
	status, err := service.Status(t.Context())
	if err != nil || status.FailedRequests != 0 {
		t.Fatalf("visitor cancellation, upload rejection, or offline host counted as a failure: status=%+v error=%v", status, err)
	}

	truncatedCtx, cancelTruncated := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelTruncated()
	truncatedRequest, err := http.NewRequestWithContext(truncatedCtx, http.MethodGet, "http://"+httpAddr+"/truncated", nil)
	if err != nil {
		t.Fatal(err)
	}
	truncatedRequest.Host = "stable-name.tunnl.test"
	truncated, err := http.DefaultClient.Do(truncatedRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer truncated.Body.Close()
	truncatedBody := bufio.NewReader(truncated.Body)
	firstEvent, err = truncatedBody.ReadString('\n')
	if err != nil || firstEvent != "data: ready\n" {
		t.Fatalf("first event before truncation = %q, error = %v", firstEvent, err)
	}
	close(truncateResponse)
	if _, err := io.ReadAll(truncatedBody); err == nil || truncatedCtx.Err() != nil {
		t.Fatalf("expected the relay to abort the truncated response, read error = %v, context error = %v", err, truncatedCtx.Err())
	}
	status, err = service.Status(t.Context())
	if err != nil || status.FailedRequests != 1 {
		t.Fatalf("truncated response should count as a proxy failure: status=%+v error=%v", status, err)
	}

	stopServer()
	select {
	case err := <-clientErrors:
		var applicationError *quic.ApplicationError
		if err == nil || transport == "quic" && (!errors.As(err, &applicationError) || !applicationError.Remote) {
			t.Fatalf("client did not receive the relay's close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client waited for its idle timeout after a graceful relay shutdown")
	}
	select {
	case err := <-serverErrors:
		if err != nil {
			t.Fatalf("server shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}

func assertEarlyUploadRejection(t *testing.T, address string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Leave the request body incomplete while waiting for the response.
	if _, err := fmt.Fprint(conn, "POST /reject-upload HTTP/1.1\r\nHost: stable-name.tunnl.test\r\nContent-Length: 16777216\r\n\r\nstart"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("tunnel waited for an upload the origin already rejected: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusRequestEntityTooLarge || string(body) != "rejected" {
		t.Fatalf("early upload rejection: status=%d body=%q error=%v", response.StatusCode, body, err)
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

	httpAddr, quicAddr := loopback, loopback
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
	httpAddr, _, quicAddr = startRelay(t, ctx, service, serverErrors)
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
		InsecureSkipVerify: true, Logger: logger,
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
			requests, err := service.Requests(ctx, "response-source", time.Time{})
			if err != nil || len(requests) != 2 || requests[0].Outcome != "client" || requests[1].Outcome != "upstream" || requests[0].Status != 502 || requests[1].Status != 502 {
				t.Fatalf("request history = %+v, error %v", requests, err)
			}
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
	httpAddr := loopback
	quicAddr := loopback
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
	httpAddr, _, quicAddr = startRelay(t, serverCtx, service, serverErrors)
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
	httpAddr := loopback
	quicAddr := loopback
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
	httpAddr, _, quicAddr = startRelay(t, serverCtx, service, serverErrors)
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
	if err := service.ReleaseReservation(context.Background(), "managed-token", reservations[0].Revision); err == nil {
		t.Fatal("active reservation was released")
	}
	impact, err := service.Impact(context.Background(), created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RevokeToken(context.Background(), created.ID, impact.Revision); err != nil {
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
	assertOffline(t, httpAddr, "managed-token")
	if err := service.ReleaseReservation(context.Background(), "managed-token", reservations[0].Revision); err != nil {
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

func TestRandomTunnelNamesExpireOnDisconnect(t *testing.T) {
	t.Parallel()
	const token = "temporary-tunnel-client"
	const otherToken = "other-tunnel-client"
	httpAddr, quicAddr := loopback, loopback
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service, err := server.New(server.Config{
		HTTPAddr: httpAddr, QUICAddr: quicAddr, BaseDomain: "tunnl.test",
		Database: filepath.Join(t.TempDir(), "tunnl.db"), AuthTokens: []string{token, otherToken}, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	serverCtx, stopServer := context.WithCancel(context.Background())
	serverDone := make(chan error, 1)
	httpAddr, _, quicAddr = startRelay(t, serverCtx, service, serverDone)
	defer func() {
		stopServer()
		if err := <-serverDone; err != nil {
			t.Error(err)
		}
	}()
	waitForHealth(t, httpAddr)

	clientCtx, stopClient := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopClient()
	ready := make(chan protocol.Welcome, 1)
	config := client.Config{
		Server: quicAddr, Token: token, Target: targetURL(t, "http://127.0.0.1:3001"),
		InsecureSkipVerify: true, Logger: logger, OnReady: func(welcome protocol.Welcome) { ready <- welcome },
	}
	randomTunnel, err := client.New(config)
	if err != nil {
		t.Fatal(err)
	}
	clientDone := make(chan error, 1)
	go func() { clientDone <- randomTunnel.Run(clientCtx) }()
	var temporaryDomain string
	select {
	case welcome := <-ready:
		if !welcome.Temporary {
			t.Fatal("automatic tunnel was not marked temporary")
		}
		temporaryDomain = welcome.Domain
	case err := <-clientDone:
		t.Fatalf("random tunnel stopped before ready: %v", err)
	case <-clientCtx.Done():
		t.Fatal("random tunnel did not become ready")
	}
	if !names.IsTemporary(temporaryDomain) {
		t.Fatalf("random tunnel used a user-selectable name: %q", temporaryDomain)
	}
	if values, err := service.Reservations(clientCtx, ""); err != nil || len(values) != 0 {
		t.Fatalf("random tunnel created a reservation: %#v, %v", values, err)
	}
	namedConfig := config
	namedConfig.Token, namedConfig.Domain = otherToken, temporaryDomain
	namedTunnel, err := client.New(namedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := namedTunnel.Run(clientCtx); !errors.Is(err, client.ErrRejected) {
		t.Fatalf("active random name could be claimed: %v", err)
	}
	stopClient()
	if err := <-clientDone; err != nil {
		t.Fatal(err)
	}
	assertOffline(t, httpAddr, temporaryDomain)
	if values, err := service.Reservations(context.Background(), ""); err != nil || len(values) != 0 {
		t.Fatalf("disconnect left a reservation: %#v, %v", values, err)
	}

	assertLegacyHintIgnored(t, service, quicAddr, httpAddr, token)

	nextCtx, stopNext := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopNext()
	if err := namedTunnel.Run(nextCtx); !errors.Is(err, client.ErrRejected) {
		t.Fatalf("expired random name could be reserved: %v", err)
	}
	config.Token = otherToken
	nextTunnel, err := client.New(config)
	if err != nil {
		t.Fatal(err)
	}
	nextDone := make(chan error, 1)
	go func() { nextDone <- nextTunnel.Run(nextCtx) }()
	select {
	case welcome := <-ready:
		if !names.IsTemporary(welcome.Domain) || welcome.Domain == temporaryDomain {
			t.Errorf("next tunnel received an invalid or previously used name: %q", welcome.Domain)
		}
		assertOffline(t, httpAddr, temporaryDomain)
		stopNext()
		if err := <-nextDone; err != nil {
			t.Fatal(err)
		}
	case err := <-nextDone:
		t.Fatalf("next random tunnel failed: %v", err)
	case <-nextCtx.Done():
		t.Fatal("next random tunnel did not connect")
	}
}

func assertLegacyHintIgnored(t *testing.T, service *server.Server, address, httpAddr, token string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	connection, err := quic.DialAddr(ctx, address, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{protocol.ALPN},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.CloseWithError(0, "test complete")
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	const legacyName = "old-otter-1234"
	if err := json.NewEncoder(stream).Encode(protocol.Hello{
		Version: protocol.Version, Token: token, Domain: legacyName, Mode: "http", EphemeralNames: true,
	}); err != nil {
		t.Fatal(err)
	}
	var welcome protocol.Welcome
	if err := protocol.NewControlReader(stream).Decode(&welcome); err != nil {
		t.Fatal(err)
	}
	if !welcome.OK || !welcome.Temporary || !names.IsTemporary(welcome.Domain) {
		t.Fatalf("updated relay did not assign a temporary name: %#v", welcome)
	}
	if welcome.WebSocket {
		t.Fatal("relay enabled WebSockets for a legacy client")
	}
	assertUpgradeResponse(t, httpAddr, welcome.Domain, "/", http.StatusNotImplemented, "WebSockets require an updated tunnl client and relay\n")
	assertUploadStreamFailure(t, ctx, service, connection, httpAddr, welcome.Domain)
	if values, err := service.Reservations(ctx, legacyName); err != nil || len(values) != 0 {
		t.Fatalf("legacy hint produced a durable reservation: %#v, %v", values, err)
	}
}

func assertUploadStreamFailure(t *testing.T, ctx context.Context, service *server.Server, tunnel *quic.Conn, address, domain string) {
	t.Helper()
	visitor, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	deadline, _ := ctx.Deadline()
	_ = visitor.SetDeadline(deadline)
	// Force the relay to wait for more HTTP/1 upload data, then reset only
	// the response stream. The visitor is still connected to receive the 502.
	if _, err := fmt.Fprintf(visitor, "POST / HTTP/1.1\r\nHost: %s.tunnl.test\r\nContent-Length: 16777216\r\n\r\n%s", domain, strings.Repeat("x", 8192)); err != nil {
		t.Fatal(err)
	}
	stream, err := tunnel.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetReadDeadline(deadline)
	if _, err := io.CopyN(io.Discard, stream, 4096); err != nil {
		t.Fatal(err)
	}
	stream.CancelWrite(3)
	defer stream.CancelRead(3)
	resp, err := http.ReadResponse(bufio.NewReader(visitor), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rows, err := service.Requests(ctx, domain, time.Time{})
	if err != nil || resp.StatusCode != 502 || len(rows) == 0 || rows[0].Status != 502 || rows[0].Outcome != "relay" {
		t.Fatalf("stream failure during upload: HTTP %d, history %+v, error %v", resp.StatusCode, rows, err)
	}
}

func assertOffline(t *testing.T, address, domain string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = domain + ".tunnl.test"
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode == http.StatusNotFound {
			if string(body) != "404 page not found\n" || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("offline tunnel exposed an unexpected response: %q, %v", body, response.Header)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s still responds as an active tunnel", domain)
}

const loopback = "127.0.0.1:0"

// Let the relay bind ephemeral ports directly. Closing a probe listener
// before startup allows another service to reuse its port.
func startRelay(t testing.TB, ctx context.Context, relay *server.Server, done chan error) (httpAddr, httpsAddr, quicAddr string) {
	t.Helper()
	started := make(chan server.Addresses, 1)
	go func() { done <- relay.RunWithListeners(ctx, func(a server.Addresses) { started <- a }) }()
	select {
	case a := <-started:
		return a.HTTP, a.HTTPS, a.QUIC
	case err := <-done:
		t.Fatalf("relay startup failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out binding relay sockets")
	}
	return "", "", ""
}

func waitForHealth(t testing.TB, address string) {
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

func targetURL(t testing.TB, value string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
