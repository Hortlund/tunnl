package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckACMEStorage(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	storage := filepath.Join(root, "acme")
	if err := CheckACMEStorage(storage); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(storage)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("ACME storage check left %d temporary files", len(entries))
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckACMEStorage(file); err == nil || !strings.Contains(err.Error(), "create ACME storage") {
		t.Fatalf("check ACME storage on a regular file returned %v", err)
	}
}

func TestNewSourceGeneratesDevelopmentWildcard(t *testing.T) {
	t.Parallel()
	source, err := NewSource(context.Background(), Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if !source.Generated() || source.Managed() {
		t.Fatalf("generated = %v, managed = %v", source.Generated(), source.Managed())
	}
	config := source.TLSConfig(tls.VersionTLS13, "tunnl/1")
	if config.MinVersion != tls.VersionTLS13 || len(config.Certificates) != 1 {
		t.Fatal("development certificate was not installed in TLS config")
	}
	certificate, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyHostname("demo.tunnl.test"); err != nil {
		t.Fatalf("development wildcard does not cover tunnel hostname: %v", err)
	}
	status := source.Status()
	if status.Mode != "development" || status.State != "valid" || status.NotAfter.IsZero() || status.RenewalWindowStart.IsZero() {
		t.Fatalf("unexpected certificate status: %#v", status)
	}
}

func TestSourceTracksCertificateEvents(t *testing.T) {
	t.Parallel()
	source := &Source{}
	if err := source.onEvent(context.Background(), "cert_failed", map[string]any{"error": "challenge failed"}); err != nil {
		t.Fatal(err)
	}
	status := source.Status()
	if status.LastEvent != "cert_failed" || status.LastError != "challenge failed" {
		t.Fatalf("event status = %#v", status)
	}
	if err := source.onEvent(context.Background(), "cert_obtained", nil); err != nil {
		t.Fatal(err)
	}
	status = source.Status()
	if status.LastEvent != "cert_obtained" || status.LastError != "" {
		t.Fatalf("recovery status = %#v", status)
	}
}

func TestNewSourceRejectsIncompleteManualCertificate(t *testing.T) {
	t.Parallel()
	_, err := NewSource(context.Background(), Options{BaseDomain: "tunnl.test", CertPath: "certificate.pem"})
	if err == nil || !strings.Contains(err.Error(), "both TLS certificate and key") {
		t.Fatalf("error = %v", err)
	}
}

func TestNewSourceAcceptsManualCertificateWithExplicitNames(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"relay.tunnl.test", "demo.tunnl.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "certificate.pem"), filepath.Join(directory, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := NewSource(context.Background(), Options{BaseDomain: "tunnl.test", CertPath: certPath, KeyPath: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	status := source.Status()
	if status.Mode != "manual" || status.State != "valid" || len(status.Names) != 2 {
		t.Fatalf("unexpected manual certificate status: %#v", status)
	}
}

func TestNewSourceValidatesACMEBeforeNetworkAccess(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		options Options
		want    string
	}{
		{
			name:    "manual certificate conflict",
			options: Options{ACMEEnabled: true, CertPath: "certificate.pem"},
			want:    "mutually exclusive",
		},
		{
			name:    "missing email",
			options: Options{ACMEEnabled: true, BaseDomain: "tunnl.test"},
			want:    "email is required",
		},
		{
			name:    "missing storage",
			options: Options{ACMEEnabled: true, BaseDomain: "tunnl.test", ACMEEmail: "operator@example.com"},
			want:    "storage path is required",
		},
		{
			name:    "missing Cloudflare token",
			options: Options{ACMEEnabled: true, BaseDomain: "tunnl.test", ACMEEmail: "operator@example.com", ACMEStorage: t.TempDir()},
			want:    "Cloudflare API token is required",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewSource(context.Background(), test.options)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
		})
	}
}
