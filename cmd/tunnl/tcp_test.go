package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func TestTCPReconnectAndLifetime(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	certs, err := tlsutil.NewSource(ctx, tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	raw, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	target, err := targetURL(0, origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	cfg := tunnelConfig{Config: client.Config{Server: raw.Addr().String(), Target: target, Token: "test", Transport: "tcp", Domain: "stable", InsecureSkipVerify: true, Logger: logger}, readyLogger: logger}
	run := func() <-chan error {
		done := make(chan error, 1)
		go func() { done <- runSingleTunnel(ctx, cfg) }()
		return done
	}
	accept := func() (net.Conn, protocol.Connection) {
		t.Helper()
		conn, err := raw.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(deadline)
		secure := tls.Server(conn, certs.TLSConfig(tls.VersionTLS13, protocol.TCPALPN))
		if err = secure.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		session, err := protocol.NewTCP(secure, false)
		if err != nil {
			t.Fatal(err)
		}
		stream, err := session.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.SetDeadline(deadline)
		var hello protocol.Hello
		if err = protocol.NewControlReader(stream).Decode(&hello); err != nil || hello.Domain != "stable" {
			t.Fatal("missing saved name", err)
		}
		if err = json.NewEncoder(stream).Encode(protocol.Welcome{OK: true, URL: "https://stable.tunnl.test", Domain: hello.Domain}); err != nil {
			t.Fatal(err)
		}
		probe, err := session.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = probe.SetDeadline(deadline)
		if _, err = io.WriteString(probe, "GET / HTTP/1.1\r\nHost: stable.tunnl.test\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, probe); err != nil || n == 0 {
			t.Fatal("no response", n, err)
		}
		_ = probe.Close()
		return conn, session
	}
	done := run()
	conn, _ := accept()
	conn.Close() // Simulate a network interruption without a protocol-level close.
	_, next := accept()
	_ = next.CloseWithError(protocol.ReplacedCode, "replaced")
	if err := <-done; !errors.Is(err, client.ErrReplaced) {
		t.Fatal("replacement did not stop retries", err)
	}
	cfg.lifetime = 750 * time.Millisecond
	done = run()
	_, last := accept()
	if err := <-done; err != nil || ctx.Err() != nil {
		t.Fatalf("timeout: %v / %v", err, ctx.Err())
	}
	select {
	case <-last.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("expired tunnel remained connected")
	}
}

func TestDoctorTCPNegotiation(t *testing.T) {
	certs, err := tlsutil.NewSource(t.Context(), tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	cfg := certs.TLSConfig(tls.VersionTLS13, protocol.TCPALPN)
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cfg.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(http.NotFoundHandler())
	defer app.Close()
	writeTestSettings(t, settings{Server: listener.Addr().String(), Target: app.URL, Token: "SECRET"})
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_TOKEN", "")
	observed := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err == nil {
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
			buf := make([]byte, 1)
			_, err = raw.Read(buf)
		}
		observed <- err
	}()
	report := diagnose(t, true, "--transport", "tcp", "--ca-cert", ca)
	requireCheck(t, report, "tcp_ok", "pass")
	requireCheck(t, report, "tls_ok", "pass")
	if !strings.Contains(report.Next, "--transport tcp") {
		t.Fatal("missing transport override")
	}
	if err := <-observed; !errors.Is(err, io.EOF) {
		t.Fatalf("expected no data on the probe connection, got %v", err)
	}
	for _, args := range [][]string{{"--tcp-port", "65536"}, {"--transport", "SECRET"}} {
		requireCheck(t, diagnose(t, false, args...), "options_invalid", "fail")
	}
}
