package integration_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
	"github.com/Hortlund/tunnl/internal/store"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func accountCertificate(t testing.TB, domain string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cert, _, err := tlsutil.LoadOrGenerate("", "", domain)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("cert", "CERTIFICATE", cert.Certificate[0]), write("key", "PRIVATE KEY", key)
}

func TestAccountSuspensionClosesLiveTunnel(t *testing.T) {
	cert, key := accountCertificate(t, "tunnl.test")
	cfg := server.Config{BaseDomain: "tunnl.test", Database: filepath.Join(t.TempDir(), "relay.db"),
		HTTPAddr: loopback, HTTPSAddr: loopback, QUICAddr: loopback,
		TLSCert: cert, TLSKey: key,
		AdminAddr: "127.0.0.1:0", AdminToken: strings.Repeat("x", 32), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Portal: server.PortalConfig{Mode: "private", Issuer: "https://identity.test", ClientID: "app", Secret: "secret", Emails: []string{"team@example.com"}, Limit: 1, RPS: 5}}
	// A certificate covering the relay alone cannot serve the account portal.
	mismatch := cfg
	mismatch.BaseDomain = "other.test"
	mismatch.PublicQUICHost = "edge.tunnl.test"
	if err := server.CheckConfig(mismatch); err == nil || !strings.Contains(err.Error(), "account portal") {
		t.Fatalf("expected a portal certificate mismatch, got %v", err)
	}
	mismatch = cfg
	mismatch.TLSCert, mismatch.TLSKey = accountCertificate(t, "www.tunnl.test")
	if err := server.CheckConfig(mismatch); err == nil || !strings.Contains(err.Error(), "public QUIC host") {
		t.Fatalf("expected a default relay certificate mismatch, got %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db, err := store.Open(cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	account, err := db.SignIn(ctx, cfg.Portal.Issuer, "identity", cfg.Portal.Emails[0])
	if err != nil {
		t.Fatal(err)
	}
	const secret = "tna_integration_test"
	if err = db.SetAccountToken(ctx, account.ID, fmt.Sprintf("%x", sha256.Sum256([]byte(secret))), secret[:12]); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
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
	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{Server: cfg.QUICAddr, Token: secret, Domain: "preview", Target: targetURL(t, "http://127.0.0.1:3001"), InsecureSkipVerify: true, Logger: cfg.Logger, OnReady: func(w protocol.Welcome) { ready <- w }})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- tunnel.Run(ctx) }()
	select {
	case <-ready:
	case err := <-stopped:
		t.Fatalf("registration failed %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	status, err := relay.Status(ctx)
	if err != nil || len(status.Tunnels) != 1 || status.Tunnels[0].AccountID != account.ID {
		t.Fatal("missing account on active tunnel", err)
	}
	// A temporary reconnect must retry while the old connection still
	// consumes capacity. A second reservation is a permanent rejection.
	for _, domain := range []string{"", "second"} {
		extra, err := client.New(client.Config{Server: cfg.QUICAddr, Token: secret, Domain: domain, DisableState: true, Target: targetURL(t, "http://127.0.0.1:3001"), InsecureSkipVerify: true, Logger: cfg.Logger})
		if err != nil {
			t.Fatal(err)
		}
		probe, stop := context.WithTimeout(ctx, 2*time.Second)
		err = extra.Run(probe)
		stop()
		want := client.ErrCapacity
		if domain != "" {
			want = client.ErrRejected
		}
		if !errors.Is(err, want) {
			t.Fatalf("unexpected capacity response for %q: %v", domain, err)
		}
	}
	if err := relay.Suspend(ctx, account.ID, true); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("missing disconnect error")
		}
	case <-ctx.Done():
		t.Fatal("tunnel remained connected after suspension")
	}
	assertOffline(t, cfg.HTTPAddr, "preview")
}
