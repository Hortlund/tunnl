package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func diagnose(t *testing.T, ok bool, args ...string) doctorReport {
	t.Helper()
	var output bytes.Buffer
	err := runDoctor(t.Context(), append(args, "--json"), &output)
	var reported reportedError
	if (err == nil) != ok || (!ok && !errors.As(err, &reported)) {
		t.Fatalf("unexpected error %v and output %s", err, output.String())
	}
	if strings.Contains(output.String(), "SECRET") {
		t.Fatal("doctor disclosed private input")
	}
	var report doctorReport
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || report.Version != 1 || report.OK != ok || report.Next == "" {
		t.Fatalf("invalid report %s: %v", output.String(), err)
	}
	return report
}

func requireCheck(t *testing.T, report doctorReport, code, status string) doctorCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Code == code && check.Status == status {
			if (status == "fail" || status == "inconclusive") && check.Action == "" {
				t.Fatalf("missing action for %s", code)
			}
			return check
		}
	}
	t.Fatalf("missing %s %s in %+v", code, status, report)
	return doctorCheck{}
}

func TestDoctorHandshakeWithoutRegistration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	certs, err := tlsutil.NewSource(ctx, tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	config := certs.TLSConfig(tls.VersionTLS13, protocol.ALPN)
	// A handshake-only client can disconnect before a normal listener
	// queues its connection. Observe it from the start of the handshake.
	relay, err := quic.ListenAddrEarly("127.0.0.1:0", config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	ca := filepath.Join(t.TempDir(), "SECRET.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: config.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.RequestURI != "/private" || r.Host != "app.test" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected probe %s %s %s", r.Method, r.RequestURI, r.Host)
		}
		w.Header().Set("Location", "/SECRET")
		w.WriteHeader(http.StatusFound)
	}))
	defer app.Close()
	saved := settings{Server: relay.Addr().String(), Token: "SECRET", Domain: "demo", Target: app.URL + "/private?key=SECRET"}
	writeTestSettings(t, saved)
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_TOKEN", "")
	t.Setenv("TUNNL_CA_CERT", ca)
	closed := make(chan error, 1)
	go func() {
		conn, err := relay.Accept(ctx)
		if err == nil {
			_, err = conn.AcceptStream(ctx)
		}
		closed <- err
	}()
	report := diagnose(t, true, "--host-header", "app.test")
	if !strings.Contains(report.Next, "tunnl http --host-header HOST") || strings.Contains(report.Next, "app.test") {
		t.Fatalf("missing redacted Host override: %s", report.Next)
	}
	for _, code := range []string{"target_valid", "token_present", "app_reachable", "dns_ok", "quic_ok", "tls_ok"} {
		requireCheck(t, report, code, "pass")
	}
	// The close may arrive before the server has installed its 1-RTT keys.
	// In either case it must not receive a stream or wait for our deadline.
	if err := <-closed; err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a disconnect without a control stream, got %v", err)
	}
	if current, err := loadSettings(); err != nil || current != saved {
		t.Fatal("diagnostics modified settings")
	}
	report = diagnose(t, true, "--to", app.URL+"/private?key=SECRET", "--domain=", "--host-header", "app.test",
		"--server", saved.Server, "--ca-cert", ca, "--token", "SECRET", "--response-header-timeout", "2s", "--timeout", "8s")
	for _, want := range []string{"tunnl http --to URL --domain=", "--host-header HOST", "--server HOST:PORT", "--ca-cert FILE", "--response-header-timeout 2s", "TUNNL_TOKEN"} {
		if !strings.Contains(report.Next, want) {
			t.Fatalf("missing %q in %s", want, report.Next)
		}
	}
	for _, private := range []string{app.URL, "/private", "app.test", saved.Server, "--timeout", "--json"} {
		if strings.Contains(report.Next, private) {
			t.Fatalf("unexpected %q in %s", private, report.Next)
		}
	}
	report = diagnose(t, false, "--ca-cert=", "--host-header", "app.test")
	requireCheck(t, report, "tls_untrusted", "fail")
	requireCheck(t, report, "quic_response", "pass")
}

func TestDoctorUnexpectedHeadBody(t *testing.T) {
	// Capture the real process stderr, including net/http's own log messages.
	const child = "TUNNL_TEST_DOCTOR_HEAD"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDoctorUnexpectedHeadBody$")
		cmd.Env = append(os.Environ(), child+"=1")
		output, err := cmd.CombinedOutput()
		if bytes.Contains(output, []byte("SECRET")) {
			t.Fatal("doctor printed bytes from an unexpected HEAD response body")
		}
		if err != nil {
			t.Fatalf("doctor subprocess: %v\n%s", err, output)
		}
		return
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || !r.Close {
			t.Error("expected a single-use HEAD request")
		}
		// The normal server writer suppresses response bodies for HEAD.
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET")
		if err != nil {
			t.Error(err)
		}
	}))
	defer app.Close()
	writeTestSettings(t, settings{Server: "invalid", Target: app.URL})
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_RESPONSE_HEADER_TIMEOUT", "0")
	requireCheck(t, diagnose(t, false), "app_reachable", "pass")
	var output bytes.Buffer
	if err := runDoctor(t.Context(), nil, &output); err == nil || !strings.Contains(output.String(), "Local app responded") || strings.Contains(output.String(), "SECRET") {
		t.Fatal("unexpected human report for HEAD response")
	}
}

func TestDoctorShareInstructions(t *testing.T) {
	for _, tt := range []struct {
		options doctorOptions
		flags   []string
		want    string
	}{
		{doctorOptions{}, nil, "tunnl http"},
		{doctorOptions{port: 3001}, []string{"port", "domain", "ca-cert"}, "tunnl http --port 3001 --domain= --ca-cert="},
		{doctorOptions{domain: "private"}, []string{"domain", "host-header"}, "tunnl http --domain DOMAIN_NAME --host-header="},
		{doctorOptions{profile: "shop"}, []string{"profile"}, "tunnl profile run shop"},
		{
			doctorOptions{profile: "shop", tunnel: "web", relay: relayFlags{server: "private:443", caFile: "/private.pem"}},
			[]string{"profile", "tunnel", "server", "ca-cert", "response-header-timeout"},
			"tunnl profile run shop web --server HOST:PORT --ca-cert FILE --response-header-timeout 0s",
		},
	} {
		explicit := make(map[string]bool)
		for _, name := range tt.flags {
			explicit[name] = true
		}
		got := tt.options.shareInstructions(explicit)
		if !strings.Contains(got, "\n  "+tt.want+"\n") || strings.Contains(got, "private") {
			t.Errorf("expected command %q, got %q", tt.want, got)
		}
	}
}

func TestDoctorNoUDPResponse(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	writeTestSettings(t, settings{Server: "saved.test:443", Token: "SECRET"})
	t.Setenv("TUNNL_SERVER", silent.LocalAddr().String())
	t.Setenv("TUNNL_TOKEN", "")
	t.Setenv("TUNNL_CA_CERT", "")
	start := time.Now()
	report := diagnose(t, false, "--timeout", "150ms")
	if time.Since(start) > 2*time.Second {
		t.Fatal("doctor exceeded the network budget")
	}
	requireCheck(t, report, "token_missing", "fail")
	requireCheck(t, report, "target_invalid", "fail")
	requireCheck(t, report, "quic_inconclusive", "inconclusive")
	requireCheck(t, report, "tls_unchecked", "skipped")
}

func TestDoctorProfileAndOverrides(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "virtual.test" {
			t.Error("did not preserve Host override")
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer app.Close()
	stopped := httptest.NewServer(nil)
	stopped.Close()
	writeTestSettings(t, settings{Server: "saved.test:443", Token: "SECRET", Target: stopped.URL, Domain: "admin"})
	t.Setenv("TUNNL_SERVER", "saved.test:443")
	t.Setenv("TUNNL_TOKEN", "SECRET-env")
	t.Setenv("TUNNL_CA_CERT", "")
	for _, args := range [][]string{
		{"shop", "web", "--to", app.URL + "?SECRET", "--host-header", "virtual.test", "--domain", "demo"},
		{"shop", "api", "--to", stopped.URL, "--domain", "demo"},
	} {
		if err := setProfileTunnel(args); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--profile", "shop", "--server", "bad..hostname:443"}
	requireCheck(t, diagnose(t, false, args...), "domain_conflict", "fail")
	report := diagnose(t, false, append(args, "--tunnel", "web")...)
	requireCheck(t, report, "token_present", "pass")
	requireCheck(t, report, "dns_failed", "fail")
	if check := requireCheck(t, report, "app_reachable", "pass"); check.Tunnel != "web" {
		t.Fatal("missing profile label")
	}
	if err := setProfileTunnel([]string{"shop", "api", "--to", stopped.URL}); err != nil {
		t.Fatal(err)
	}
	report = diagnose(t, false, args...)
	if check := requireCheck(t, report, "app_unreachable", "fail"); check.Tunnel != "api" {
		t.Fatal("wrong failed tunnel")
	}
	requireCheck(t, report, "app_reachable", "pass")
	report = diagnose(t, false, "--server", "invalid", "--domain=", "--to", app.URL, "--host-header", "virtual.test", "--token=")
	requireCheck(t, report, "app_reachable", "pass")
	requireCheck(t, report, "token_missing", "fail")
	requireCheck(t, report, "relay_invalid", "fail")
}

func TestDoctorFailuresAreRedacted(t *testing.T) {
	writeTestSettings(t, settings{Server: "127.0.0.1:443", Token: "SECRET"})
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_CA_CERT", filepath.Join(t.TempDir(), "SECRET"))
	for _, test := range []struct {
		code string
		args []string
	}{
		{"options_invalid", []string{"--port", "SECRET"}},
		{"options_invalid", []string{"--profile", "demo", "--port", "3000"}},
		{"options_invalid", []string{"--tunnel", "web"}},
		{"options_invalid", []string{"--port", "1", "--to", ""}},
		{"options_invalid", []string{"--timeout", "0"}},
		{"profile_invalid", []string{"--profile", "../SECRET"}},
		{"domain_invalid", []string{"--domain", "admin"}},
		{"target_invalid", []string{"--to", "http://user:SECRET@localhost"}},
		{"ca_invalid", nil},
	} {
		requireCheck(t, diagnose(t, false, test.args...), test.code, "fail")
	}
	path, _ := settingsPath()
	if err := os.WriteFile(path, []byte("SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	requireCheck(t, diagnose(t, false), "settings_invalid", "fail")
	var out bytes.Buffer
	if err := runDoctor(t.Context(), []string{"--token", "SECRET"}, &out); err == nil || strings.Contains(out.String(), "SECRET") || !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("unexpected human output %q", out.String())
	}
	if err := runDoctor(t.Context(), []string{"--help"}, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorDistinguishesProtocolRejectionFromUDPTimeout(t *testing.T) {
	certs, err := tlsutil.NewSource(t.Context(), tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certs.Close()
	other, err := quic.ListenAddr("127.0.0.1:0", certs.TLSConfig(tls.VersionTLS13, "other"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	checks := checkRelay(ctx, relayFlags{server: other.Addr().String()})
	requireCheck(t, doctorReport{Checks: checks}, "quic_rejected", "fail")
}

func TestDoctorInvalidOptionsOutputFormat(t *testing.T) {
	for _, tt := range []struct {
		args []string
		json bool
	}{
		{[]string{"--port", "SECRET", "--json=true"}, true},
		{[]string{"--json=true", "--port", "SECRET"}, true},
		{[]string{"--unknown", "-json=1"}, true},
		{[]string{"--timeout", "SECRET", "--json=T"}, true},
		{[]string{"--port", "SECRET", "--json=false"}, false},
		{[]string{"--json", "--port", "SECRET", "-json=0"}, false},
		{[]string{"--port", "SECRET", "--", "--json"}, false},
	} {
		var output bytes.Buffer
		var reported reportedError
		err := runDoctor(t.Context(), tt.args, &output)
		if !errors.As(err, &reported) || strings.Contains(output.String(), "SECRET") {
			t.Fatalf("unexpected result for %q: %v, %s", tt.args, err, output.String())
		}
		if tt.json {
			var report doctorReport
			if err := json.Unmarshal(output.Bytes(), &report); err != nil || report.OK || report.Version != 1 {
				t.Fatalf("expected JSON error for %q, got %s", tt.args, output.String())
			}
			requireCheck(t, report, "options_invalid", "fail")
		} else if !strings.Contains(output.String(), "FAIL") {
			t.Fatalf("expected human output for %q, got %s", tt.args, output.String())
		}
	}
}

func TestDoctorResponseHeaderTimeout(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(250 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer app.Close()
	writeTestSettings(t, settings{Server: "invalid", Token: "SECRET", Target: app.URL})
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_RESPONSE_HEADER_TIMEOUT", "50ms")
	check := requireCheck(t, diagnose(t, false), "app_timeout", "fail")
	if !strings.Contains(check.Action, "TUNNL_RESPONSE_HEADER_TIMEOUT") {
		t.Fatal("expected guidance about the configured header timeout")
	}
	// A zero override disables only the per-app limit. The relay is still invalid.
	requireCheck(t, diagnose(t, false, "--response-header-timeout=0"), "app_reachable", "pass")
	requireCheck(t, diagnose(t, false, "--response-header-timeout=0", "--timeout=50ms"), "app_timeout", "fail")

	t.Setenv("TUNNL_RESPONSE_HEADER_TIMEOUT", "0")
	if err := setProfileTunnel([]string{"shop", "web", "--to", app.URL}); err != nil {
		t.Fatal(err)
	}
	report := diagnose(t, false, "--profile", "shop", "--response-header-timeout=50ms")
	if check := requireCheck(t, report, "app_timeout", "fail"); check.Tunnel != "web" {
		t.Fatal("expected timeout for the selected profile target")
	}
}

func TestDoctorAppDeadlineAndTrust(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer slow.Close()
	untrusted := httptest.NewTLSServer(nil)
	defer untrusted.Close()
	writeTestSettings(t, settings{Server: "invalid", Token: "SECRET"})
	t.Setenv("TUNNL_SERVER", "")
	report := diagnose(t, false, "--timeout", "150ms", "--to", slow.URL)
	requireCheck(t, report, "app_timeout", "fail")
	report = diagnose(t, false, "--to", untrusted.URL)
	requireCheck(t, report, "app_tls_invalid", "fail")
}
