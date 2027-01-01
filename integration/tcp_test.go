package integration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
)

func TestTCPFallback(t *testing.T) {
	t.Parallel()
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cert, key := accountCertificate(t, "tunnl.test")
	cfg := server.Config{BaseDomain: "tunnl.test", Database: filepath.Join(t.TempDir(), "relay.db"),
		HTTPAddr: loopback, HTTPSAddr: loopback, QUICAddr: loopback, TLSCert: cert, TLSKey: key,
		AuthTokens: []string{"tcp-test"}, Logger: logger}
	relay, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	cfg.HTTPAddr, cfg.HTTPSAddr, cfg.QUICAddr = startRelay(t, ctx, relay, done)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitForHealth(t, cfg.HTTPAddr)
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(cert)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing test certificate", err)
	}
	_, portText, _ := net.SplitHostPort(cfg.HTTPSAddr)
	port, _ := strconv.Atoi(portText)
	if err := client.ProbeTCP(ctx, cfg.HTTPSAddr, "127.0.0.1", 0, roots); err != nil {
		t.Fatal(err)
	}
	if status, err := relay.Status(ctx); err != nil || len(status.Tunnels) != 0 {
		t.Fatal("probe registered a tunnel", err)
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		// The client's upload has finished. The relay must still wait for the response.
		time.Sleep(25 * time.Millisecond)
		_, _ = w.Write(body)
	}))
	defer app.Close()
	ready := make(chan protocol.Welcome, 1)
	base := client.Config{Server: silent.LocalAddr().String(), TCPPort: port, Token: "tcp-test", Domain: "fallback", Target: targetURL(t, app.URL), Logger: logger, RootCAs: roots, OnReady: func(w protocol.Welcome) { ready <- w }}
	start := func(config client.Config) <-chan error {
		t.Helper()
		tunnel, err := client.New(config)
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- tunnel.Run(ctx) }()
		return result
	}
	invalid := base
	invalid.Transport = "tcp"
	invalid.Token = "wrong"
	if err := <-start(invalid); !errors.Is(err, client.ErrRejected) {
		t.Fatalf("expected rejection, got %v", err)
	}
	active := start(base)
	select {
	case <-ready:
	case err := <-active:
		t.Fatalf("TCP fallback failed: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// A normal HTTPS client should still negotiate HTTP/2 on the same socket.
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	visitor := &http.Client{Transport: transport}
	send := func(seed byte) error {
		body := bytes.Repeat([]byte{seed}, 1<<20)
		req, err := http.NewRequestWithContext(ctx, "POST", "https://"+cfg.HTTPSAddr+"/", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Host = "fallback.tunnl.test"
		resp, err := visitor.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 || resp.ProtoMajor != 2 || !bytes.Equal(got, body) {
			return fmt.Errorf("upload via %s status %d, received %d bytes: %v", resp.Proto, resp.StatusCode, len(got), err)
		}
		return nil
	}
	results := make(chan error, 4)
	for i := range cap(results) {
		go func() { results <- send(byte(i)) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	base.Transport = "tcp"
	replacement := start(base)
	select {
	case <-ready:
	case err := <-replacement:
		t.Fatalf("replacement failed: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := <-active; !errors.Is(err, client.ErrReplaced) {
		t.Fatalf("expected replaced, got %v", err)
	}
	if err := send(9); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-replacement; err != nil {
		t.Fatal(err)
	}
}
