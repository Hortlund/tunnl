package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func testWizard(t *testing.T, answers string, secrets ...string) (wizard, *bytes.Buffer) {
	t.Helper()
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_TOKEN", "")
	var out bytes.Buffer
	w := wizard{in: bufio.NewReader(strings.NewReader(answers)), out: &out, secret: func(bool) (string, error) {
		if len(secrets) == 0 {
			t.Fatal("unexpected token prompt")
		}
		v := secrets[0]
		secrets = secrets[1:]
		return v, nil
	}}
	t.Cleanup(func() {
		if strings.Contains(out.String(), "SECRET") {
			t.Error("private input appeared in setup output")
		}
	})
	return w, &out
}

func TestWizardInput(t *testing.T) {
	saved := settings{Server: "old.test:443", Token: "SECRET", Target: "https://localhost/?key=SECRET", Domain: "oldapp"}
	writeTestSettings(t, saved)
	w, out := testWizard(t, "invalid\nnew.test:443\n0\n9000\nwww\nApp\n", "", "new-SECRET")
	got, err := w.collect(saved, settings{}, nil)
	if err != nil || got != (settings{Server: "new.test:443", Port: 9000, Token: "new-SECRET", Domain: "app"}) || !strings.Contains(out.String(), "A client token is required") {
		t.Fatalf("expected new token and valid defaults: %v", err)
	}
	w, _ = testWizard(t, "\n\n-\n", "")
	if got, err = w.collect(saved, settings{}, nil); err != nil || got.Token != saved.Token || got.Domain != "" || got.Port != 3001 {
		t.Fatal("failed to reuse same-relay token", err)
	}
	w, _ = testWizard(t, "\n\n\n\n", "updated-SECRET")
	if err = w.run(saved, settings{}, nil); err != nil {
		t.Fatal(err)
	}
	if current, err := loadSettings(); err != nil || current != saved {
		t.Fatal("cancel changed settings")
	}
	for _, key := range []string{"TUNNL_SERVER", "TUNNL_TOKEN"} {
		w, _ = testWizard(t, "\n\n", "new-SECRET")
		t.Setenv(key, "different.test:443")
		_, err = w.collect(saved, settings{Server: saved.Server}, map[string]bool{"server": true})
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("ignored %s", key)
		}
	}
}

func TestSetupNonInteractive(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	original := os.Stdin
	defer func() { os.Stdin = original }()
	os.Stdin = f
	if err := setup(nil); err == nil || !strings.Contains(err.Error(), "--token-stdin") {
		t.Fatal("missing automation guidance", err)
	}
	if err := setup([]string{"--token", "SECRET"}); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatal("invalid flag printed secret")
	}
}

func TestSetupFirstTunnel(t *testing.T) {
	for _, share := range []bool{false, true} {
		t.Run(strconv.FormatBool(share), func(t *testing.T) {
			writeTestSettings(t, settings{})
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
			t.Setenv("TUNNL_CA_CERT", ca)
			t.Setenv("TUNNL_TRANSPORT", "tcp")
			done := make(chan error, 1)
			go func() {
				check, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer check.Close()
				_ = check.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err = check.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					done <- errors.New("setup sent data in diagnostic connection")
					return
				}
				if !share {
					done <- nil
					return
				}
				raw, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				if err := raw.(*tls.Conn).HandshakeContext(t.Context()); err != nil {
					done <- err
					return
				}
				conn, err := protocol.NewTCP(raw.(*tls.Conn), false)
				if err != nil {
					done <- err
					return
				}
				stream, err := conn.AcceptStream(t.Context())
				if err != nil {
					done <- err
					return
				}
				var h protocol.Hello
				if err := protocol.NewControlReader(stream).Decode(&h); err != nil || h.Token != "SECRET" || h.Domain != "app" {
					done <- errors.New("wrong registration")
					return
				}
				if err := json.NewEncoder(stream).Encode(protocol.Welcome{Error: "authentication failed"}); err != nil {
					done <- err
					return
				}
				done <- conn.CloseWithError(protocol.RejectedCode, "authentication failed")
			}()
			answers := "yes\n\n"
			if share {
				answers = "yes\nyes\n"
			}
			w, out := testWizard(t, answers, "SECRET")
			next := settings{Port: app.Listener.Addr().(*net.TCPAddr).Port, Server: listener.Addr().String(), Domain: "app"}
			err = w.run(settings{}, next, map[string]bool{"server": true, "port": true, "domain": true})
			if share && !errors.Is(err, client.ErrRejected) || !share && err != nil {
				t.Fatal("unexpected setup result", err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			next.Token = "SECRET"
			if saved, err := loadSettings(); err != nil || saved != next || !strings.Contains(out.String(), "Start sharing now?") {
				t.Fatal("did not confirm after saving")
			}
		})
	}
}

func TestRecoveryAdvice(t *testing.T) {
	for reason, want := range map[string]string{
		"authentication failed": "tunnl configure", "access has expired": "deadline", "account reservation limit reached": "release", "incompatible protocol version": "--version", "domain is already reserved by another token": "--domain=", "unknown SECRET": "operator",
	} {
		err := rejectionAdvice(fmt.Errorf("%w: %s", client.ErrRejected, reason))
		if !errors.Is(err, client.ErrRejected) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "SECRET") {
			t.Fatal("missing actionable rejection", want)
		}
	}
	if !strings.Contains(connectionAdvice(&net.DNSError{}, "auto"), "DNS") || !strings.Contains(connectionAdvice(&tls.CertificateVerificationError{}, "tcp"), "certificate") {
		t.Fatal("missing connection advice")
	}
}
