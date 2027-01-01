package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func TestClosedVerboseStderr(t *testing.T) {
	const child = "TUNNL_TEST_CLOSED_STDERR"
	if os.Getenv(child) == "1" {
		flags := relayFlags{server: "relay.test:443", token: "test", verbose: true}
		config, stop, err := flags.config(settings{}, map[string]bool{"token": true}, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		config.Logger.Debug("HTTP request", "request", client.RequestLog{Method: "GET", Path: "/", Status: 200})
		// The worker must exit on its own while the tunnel is still running.
		select {
		case <-config.Logger.Handler().(*eventHandler).queue.done:
		case <-time.After(3 * time.Second):
			t.Fatal("log worker kept running after stderr disconnected")
		}
		return
	}
	// Only a real pipe on file descriptor 2 exercises the Go runtime's SIGPIPE handling.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestClosedVerboseStderr$")
	cmd.Env = append(os.Environ(), child+"=1")
	cmd.Stderr = writer
	if out, err := cmd.Output(); err != nil {
		t.Fatalf("client exited on a closed log pipe: %v\n%s", err, out)
	}
}

func TestProfileErrorsSurviveFullVerboseQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		log, queue := (&eventHandler{writer: writer, level: slog.LevelDebug, mu: &sync.Mutex{}}).tunnelLogger(2)
		log.Info("First")
		synctest.Wait()
		for range verboseQueueSize + 1 {
			log.Warn("Queued")
		}
		log.With("tunnel", "shop/web").Error("Tunnel stopped", "error", client.ErrRejected)
		log.With("tunnel", "shop/api").Error("Tunnel stopped", "error", client.ErrReplaced)
		go func() {
			stopEventQueues(queue)
			writer.Close()
		}()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		got := string(data)
		beforeBacklog, _, _ := strings.Cut(got, "Log output fell behind")
		if !strings.Contains(beforeBacklog, "[shop/web] Tunnel stopped") || !strings.Contains(beforeBacklog, client.ErrRejected.Error()) ||
			!strings.Contains(beforeBacklog, "[shop/api] Tunnel stopped") || !strings.Contains(beforeBacklog, client.ErrReplaced.Error()) ||
			strings.Contains(beforeBacklog, "Queued") || strings.Count(got, "Tunnel stopped") != 2 || !strings.Contains(got, "dropped   1\n") {
			t.Fatalf("missing or delayed profile failures: %.400s", got)
		}
	})
}

func TestVerboseOutputBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		log, queue := (&eventHandler{writer: writer, level: slog.LevelDebug, mu: &sync.Mutex{}}).tunnelLogger(2)
		web, api := log.With("tunnel", "shop/web"), log.With("tunnel", "shop/api")
		request := client.RequestLog{Method: "GET", Path: "/items", Status: 200}
		web.Debug("HTTP request", "request", request)
		synctest.Wait() // The worker is blocked writing the first row.
		for range verboseDebugLimit + 7 {
			api.Debug("HTTP request", "request", request)
		}
		web.Warn("Reconnecting")
		stopEventQueues(queue) // Must return even while stderr is blocked.
		api.Debug("Late event")

		go func() {
			<-queue.done
			writer.Close()
		}()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		got := string(data)
		if strings.Count(got, "[shop/web] /items") != 1 || strings.Count(got, "[shop/api] /items") != verboseDebugLimit ||
			!strings.Contains(got, "[shop/web] Reconnecting") || strings.Contains(got, "Late event") ||
			strings.Count(got, "Log output fell behind") != 1 || !strings.Contains(got, "dropped   7\n") {
			t.Fatalf("unexpected output after recovery (%d bytes): %.400s", len(data), got)
		}
	})
}

func TestBlockedVerboseOutputDoesNotStallTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	certs, err := tlsutil.NewSource(ctx, tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", certs.TLSConfig(tls.VersionTLS13, protocol.ALPN), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Simulate 2>&1 with no reader until after replacement and shutdown.
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	output := &eventHandler{writer: writer, level: slog.LevelDebug, mu: &sync.Mutex{}}
	logger, diagnostics := output.tunnelLogger(1)
	ready, announcements := output.tunnelLogger(1)
	defer stopEventQueues(diagnostics, announcements)
	base, err := targetURL(0, target.URL)
	if err != nil {
		t.Fatal(err)
	}
	config := tunnelConfig{Config: client.Config{
		Server: listener.Addr().String(), Target: base, Token: "test", Domain: "demo",
		InsecureSkipVerify: true, Logger: logger,
	}, readyLogger: ready}
	done := make(chan error, 1)
	go func() { done <- runSingleTunnel(ctx, config) }()
	deadline, _ := ctx.Deadline()
	connect := func(url string) *quic.Conn {
		t.Helper()
		conn, err := listener.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		control, err := conn.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = control.SetDeadline(deadline)
		var hello protocol.Hello
		if err := protocol.NewControlReader(control).Decode(&hello); err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(control).Encode(protocol.Welcome{OK: true, URL: url}); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	conn := connect("https://demo.tunnl.test")
	for _, status := range []int{200, 502} {
		if status == 502 {
			_ = conn.CloseWithError(0, "restart")
			conn = connect("https://demo.tunnl.test:8443")
			target.Close() // Exercise the additional local failure warning.
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.SetDeadline(deadline)
		if _, err := io.WriteString(stream, "GET / HTTP/1.1\r\nHost: demo.tunnl.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		_ = stream.Close()
		response, err := http.ReadResponse(bufio.NewReader(stream), nil)
		if err != nil {
			t.Fatalf("waiting for %d with blocked output: %v", status, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != status || len(body) == 0 {
			t.Fatalf("wanted %d, got %d %q, err=%v", status, response.StatusCode, body, err)
		}
	}
	_ = conn.CloseWithError(protocol.ReplacedCode, "replaced")
	select {
	case err := <-done:
		var reported reportedError
		if !errors.Is(err, client.ErrReplaced) || !errors.As(err, &reported) {
			t.Fatalf("expected a reported replacement, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("blocked output prevented tunnel shutdown")
	}
	stopEventQueues(diagnostics, announcements)
	go func() {
		<-diagnostics.done
		<-announcements.done
		writer.Close()
	}()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.Contains(got, "[demo] Reconnected") || !strings.Contains(got, "https://demo.tunnl.test:8443") ||
		strings.Count(got, "Command failed") != 1 || !strings.Contains(got, client.ErrReplaced.Error()) {
		t.Fatalf("unexpected output after recovery: %s", got)
	}
}

func TestAccountCapacityStopsNewTunnelButRetriesReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	certs, err := tlsutil.NewSource(ctx, tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", certs.TLSConfig(tls.VersionTLS13, protocol.ALPN), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	target, err := targetURL(0, origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	start := func() <-chan error {
		logger := slog.New(slog.DiscardHandler)
		cfg := tunnelConfig{Config: client.Config{Server: listener.Addr().String(), Target: target, Token: "test", DisableState: true, InsecureSkipVerify: true, Logger: logger}, readyLogger: logger}
		done := make(chan error, 1)
		go func() { done <- runSingleTunnel(ctx, cfg) }()
		return done
	}
	accept := func(grant bool) *quic.Conn {
		t.Helper()
		conn, err := listener.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		control, err := conn.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		_ = control.SetDeadline(deadline)
		var hello protocol.Hello
		if err = protocol.NewControlReader(control).Decode(&hello); err != nil {
			t.Fatal(err)
		}
		if !grant {
			_ = conn.CloseWithError(protocol.CapacityCode, "limit")
			return conn
		}
		if err = json.NewEncoder(control).Encode(protocol.Welcome{OK: true, Temporary: true, URL: "https://temp.tunnl.test"}); err != nil {
			t.Fatal(err)
		}
		// A request stream proves the client received the welcome.
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.SetDeadline(deadline)
		if _, err = io.WriteString(stream, "GET / HTTP/1.1\r\nHost: temp.tunnl.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		_ = stream.Close()
		if _, err = io.Copy(io.Discard, stream); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	done := start()
	accept(false)
	if err := <-done; !errors.Is(err, client.ErrCapacity) {
		t.Fatalf("new connection should stop: %v", err)
	}
	done = start()
	_ = accept(true).CloseWithError(0, "network changed")
	accept(false)
	_ = accept(true).CloseWithError(protocol.ReplacedCode, "finished")
	if err := <-done; !errors.Is(err, client.ErrReplaced) {
		t.Fatalf("failed to reconnect: %v", err)
	}
}
