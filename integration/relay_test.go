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
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
	"golang.org/x/net/websocket"
)

const preview = "https://preview.tunnl.test"
const loadToken = "test-load-only"

type relayFixture struct {
	cfg     server.Config
	origin  string
	visitor *http.Client
	roots   *x509.CertPool
}

func newRelayFixture(t testing.TB, portal server.PortalConfig) *relayFixture {
	t.Helper()
	cert, key := accountCertificate(t, "tunnl.test")
	return relayWithCertificate(t, portal, cert, key)
}

func relayWithCertificate(t testing.TB, portal server.PortalConfig, cert, key string) *relayFixture {
	t.Helper()
	cfg := server.Config{BaseDomain: "tunnl.test", Database: filepath.Join(t.TempDir(), "relay.db"),
		HTTPAddr: loopback, HTTPSAddr: loopback, QUICAddr: loopback, TLSCert: cert, TLSKey: key,
		AdminAddr: "127.0.0.1:0", AdminToken: strings.Repeat("x", 32), Logger: slog.New(slog.DiscardHandler),
		PublicPort: 443, Portal: portal}
	if portal.Mode == "" {
		cfg.AuthTokens = []string{loadToken}
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			websocket.Handler(func(ws *websocket.Conn) {
				for {
					var text string
					if websocket.Message.Receive(ws, &text) != nil || websocket.Message.Send(ws, text) != nil {
						return
					}
				}
			}).ServeHTTP(w, r)
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", 400)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(origin.Close)
	s, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	cfg.HTTPAddr, cfg.HTTPSAddr, cfg.QUICAddr = startRelay(t, ctx, s, done)
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	waitForHealth(t, cfg.HTTPAddr)
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(cert)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing relay certificate", err)
	}
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, cfg.HTTPSAddr)
		}}
	t.Cleanup(tr.CloseIdleConnections)
	return &relayFixture{cfg: cfg, origin: origin.URL, roots: roots, visitor: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
}

type tunnelRun struct {
	cancel  context.CancelFunc
	stopped chan error
}

func (f *relayFixture) connect(t testing.TB, mode, token string, reject bool) *tunnelRun {
	t.Helper()
	address := f.cfg.QUICAddr
	if mode == "tcp" {
		address = f.cfg.HTTPSAddr
	}
	_, portText, _ := net.SplitHostPort(f.cfg.HTTPSAddr)
	port, _ := strconv.Atoi(portText)
	ready := make(chan struct{}, 1)
	c, err := client.New(client.Config{Transport: mode, Server: address, TCPPort: port, RootCAs: f.roots, Token: token, Domain: "preview",
		Target: targetURL(t, f.origin), Logger: f.cfg.Logger, OnReady: func(protocol.Welcome) { ready <- struct{}{} }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	run := &tunnelRun{cancel, make(chan error, 1)}
	go func() { run.stopped <- c.Run(ctx) }()
	select {
	case <-ready:
		if !reject {
			return run
		}
		cancel()
		t.Fatal("invalid token was accepted")
	case err := <-run.stopped:
		cancel()
		if !reject || !errors.Is(err, client.ErrRejected) {
			t.Fatalf("unexpected tunnel exit: %v", err)
		}
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("tunnel registration timed out")
	}
	return nil
}

func (r *tunnelRun) wait(t testing.TB, disconnected bool) {
	t.Helper()
	defer r.cancel()
	select {
	case err := <-r.stopped:
		if disconnected != (err != nil) {
			t.Fatalf("unexpected tunnel exit (disconnected=%t): %v", disconnected, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel did not exit")
	}
}

func (f *relayFixture) post(body []byte) error {
	resp, err := f.visitor.Post(preview+"/echo", "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || !bytes.Equal(body, got) {
		return fmt.Errorf("%s status %d, received %d bytes, expected %d matching bytes", resp.Proto, resp.StatusCode, len(got), len(body))
	}
	return nil
}

func (f *relayFixture) socket(t testing.TB) *websocket.Conn {
	t.Helper()
	config, err := websocket.NewConfig("wss://preview.tunnl.test/ws", preview)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", f.cfg.HTTPSAddr, &tls.Config{RootCAs: f.roots, ServerName: "preview.tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	ws, err := websocket.NewClient(config, raw)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	return ws
}

func echoMessage(ws *websocket.Conn, text string) error {
	if err := ws.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if err := websocket.Message.Send(ws, text); err != nil {
		return err
	}
	var got string
	if err := websocket.Message.Receive(ws, &got); err != nil {
		return err
	}
	if text != got {
		return errors.New("WebSocket message corrupted")
	}
	return nil
}
