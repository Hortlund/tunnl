package integration_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
	"github.com/Hortlund/tunnl/internal/store"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/websocket"
)

func TestVisitorPolicyAndMonthlyQuota(t *testing.T) {
	for _, mode := range []string{"quic", "tcp"} {
		t.Run(mode, func(t *testing.T) { checkVisitorAccess(t, mode) })
	}
}

func checkVisitorAccess(t *testing.T, mode string) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cert, key := accountCertificate(t, "tunnl.test")
	cfg := server.Config{BaseDomain: "tunnl.test", Database: filepath.Join(t.TempDir(), "relay.db"),
		HTTPAddr: loopback, HTTPSAddr: loopback, QUICAddr: loopback, TLSCert: cert, TLSKey: key,
		AdminAddr: "127.0.0.1:0", AdminToken: strings.Repeat("x", 32), Logger: slog.New(slog.DiscardHandler),
		Portal: server.PortalConfig{Mode: "open", Issuer: "https://identity.test", ClientID: "app", Secret: "secret", Limit: 3, RPS: 20}}
	db, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err := db.SignIn(ctx, cfg.Portal.Issuer, "visitor-test", "member@example.org")
	if err != nil {
		t.Fatal(err)
	}
	const secret = "tna_access_control_test"
	const device = "tna_scoped_device_test"
	const password = "visitor-access-test"
	digest, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetAccountToken(ctx, a.ID, fmt.Sprintf("%x", sha256.Sum256([]byte(secret))), secret[:12]); err != nil {
		t.Fatal(err)
	}
	if err = db.AddDevice(ctx, a.ID, "test-device", fmt.Sprintf("%x", sha256.Sum256([]byte(device))), device[:12], "preview", 0); err != nil {
		t.Fatal(err)
	}
	// Three HTTP bytes and a four-byte WebSocket frame consume exactly this quota.
	if err = db.SetAllowance(ctx, a.Owner(), store.Allowance{Monthly: 7}); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"preview", "blocked", "expired"} {
		if err = db.Reserve(ctx, domain, a.Owner()); err != nil {
			t.Fatal(err)
		}
		rows, err := db.Reservations(ctx, domain)
		if err != nil || len(rows) != 1 {
			t.Fatal("missing reservation", domain, err)
		}
		rule := store.VisitorRule{Password: string(digest), Allow: "127.0.0.1"}
		if domain == "blocked" {
			rule.Deny = "127.0.0.0/8"
		}
		if domain == "expired" {
			rule.Expires = time.Now().Unix() - 1
		}
		if err = db.SaveRule(ctx, a.ID, a.Owner(), domain, rows[0].Revision, rule); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(cert)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("cannot read relay cert", err)
	}
	var forwards atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwards.Add(1)
		if len(r.Header.Values("Authorization")) != 0 {
			t.Error("relay credentials leaked to the target")
		}
		if r.URL.Path == "/ws" {
			websocket.Handler(func(ws *websocket.Conn) {
				if err := websocket.Message.Send(ws, "hi"); err != nil {
					t.Error(err)
				}
				_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(io.Discard, ws)
			}).ServeHTTP(w, r)
			return
		}
		_, _ = io.WriteString(w, "hey")
	}))
	defer target.Close()
	relay, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	done := make(chan error, 1)
	cfg.HTTPAddr, cfg.HTTPSAddr, cfg.QUICAddr = startRelay(t, ctx, relay, done)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	waitForHealth(t, cfg.HTTPAddr)
	addr := cfg.QUICAddr
	if mode == "tcp" {
		addr = cfg.HTTPSAddr
	}
	start := func(name, token string, want error) <-chan error {
		t.Helper()
		ready := make(chan struct{}, 1)
		tunnel, err := client.New(client.Config{Transport: mode, Server: addr, Token: token, Domain: name, Target: targetURL(t, target.URL),
			RootCAs: roots, Logger: cfg.Logger, OnReady: func(protocol.Welcome) { ready <- struct{}{} }})
		if err != nil {
			t.Fatal(err)
		}
		stopped := make(chan error, 1)
		go func() { stopped <- tunnel.Run(ctx) }()
		select {
		case <-ready:
			if want != nil {
				t.Fatalf("%s unexpectedly connected", name)
			}
		case err := <-stopped:
			if want == nil || !errors.Is(err, want) {
				t.Fatalf("%s stopped: %v", name, err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return stopped
	}
	start("expired", secret, client.ErrRejected)
	start("blocked", device, client.ErrRejected)
	blocked := start("blocked", secret, nil)
	active := start("preview", device, nil)
	defer func() { cancel(); <-blocked; <-active }()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer transport.CloseIdleConnections()
	visitor := &http.Client{Transport: transport}
	check := func(scheme, domain, pass string, want int) {
		t.Helper()
		endpoint := cfg.HTTPSAddr
		if scheme == "http" {
			endpoint = cfg.HTTPAddr
		}
		request, err := http.NewRequestWithContext(ctx, "GET", scheme+"://"+endpoint+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = domain + ".tunnl.test"
		request.Header.Set("X-Forwarded-For", "192.0.2.1")
		if pass != "" {
			request.SetBasicAuth("tunnl", pass)
		}
		res, err := visitor.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want || want == 200 && string(data) != "hey" {
			t.Fatalf("%s %s: status=%d, body=%q, err=%v", scheme, domain, res.StatusCode, data, err)
		}
		if want == 200 && res.Header.Get("Cache-Control") != "private, no-store" {
			t.Fatal("protected response permits caching")
		}
		if want == 401 && res.Header.Get("WWW-Authenticate") == "" {
			t.Fatal("missing password challenge")
		}
	}
	check("http", "preview", password, 403)
	check("https", "preview", "", 401)
	check("https", "preview", "incorrect", 401)
	check("https", "blocked", password, 403)
	check("https", "preview", password, 200)
	wsConfig, err := websocket.NewConfig("wss://preview.tunnl.test/ws", "https://preview.tunnl.test")
	if err != nil {
		t.Fatal(err)
	}
	wsConfig.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("tunnl:"+password)))
	raw, err := tls.Dial("tcp", cfg.HTTPSAddr, &tls.Config{RootCAs: roots, ServerName: "preview.tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	ws, err := websocket.NewClient(wsConfig, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	var message string
	if err := websocket.Message.Receive(ws, &message); err != nil || message != "hi" {
		t.Fatalf("greeting %q: %v", message, err)
	}
	check("https", "preview", password, 429)
	if forwards.Load() != 2 {
		t.Fatalf("unexpected forwarded request count %d", forwards.Load())
	}
	report, err := db.Usage(ctx, a.Owner(), time.Now())
	if err != nil || report.Requests != 2 || report.Bytes != 7 {
		t.Fatalf("meter = %+v, %v", report, err)
	}
}
