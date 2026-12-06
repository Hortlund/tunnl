package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func TestClientRemembersNamesOnlyFromLegacyRelays(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("APPDATA", root)
	certificates, err := tlsutil.NewSource(t.Context(), tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certificates.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", certificates.TLSConfig(tls.VersionTLS13, protocol.ALPN), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	target, err := url.Parse("http://127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Server: listener.Addr().String(), Token: "legacy-token", Target: target, InsecureSkipVerify: true}

	const legacyName = "brisk-otter-1234"
	legacyWelcome := protocol.Welcome{OK: true, Domain: legacyName, URL: "https://" + legacyName + ".tunnl.test"}
	temporaryWelcome := protocol.Welcome{
		OK: true, Domain: "tmp-brisk-otter-0123456789abcdef01234567", Temporary: true,
	}
	configWithoutState := config
	configWithoutState.DisableState = true
	configWithOtherToken := config
	configWithOtherToken.Token = "other-token"
	configForWeb := config
	configForWeb.LegacyStateScope = "project/web"
	configForAPI := config
	configForAPI.LegacyStateScope = "project/api"
	for _, step := range []struct {
		name       string
		config     Config
		welcome    protocol.Welcome
		wantDomain string
	}{
		{"initial legacy assignment", config, legacyWelcome, ""},
		{"legacy reconnect", config, legacyWelcome, legacyName},
		{"updated relay", config, temporaryWelcome, legacyName},
		{"legacy rollback", config, legacyWelcome, legacyName},
		{"state disabled", configWithoutState, legacyWelcome, ""},
		{"different token", configWithOtherToken, temporaryWelcome, ""},
		{"temporary name stays uncached", configWithOtherToken, temporaryWelcome, ""},
		{"profile tunnel starts with its own name", configForWeb, legacyWelcome, ""},
		{"another profile tunnel on the same target has separate state", configForAPI, temporaryWelcome, ""},
		{"profile tunnel reuses its legacy name", configForWeb, legacyWelcome, legacyName},
	} {
		t.Run(step.name, func(t *testing.T) {
			hello := openTestTunnel(t, listener, step.config, step.welcome)
			if !hello.EphemeralNames || hello.Domain != step.wantDomain {
				t.Fatalf("client requested domain %q (temporary: %t), want fallback %q", hello.Domain, hello.EphemeralNames, step.wantDomain)
			}
		})
	}

	for _, layout := range []string{"per-target", "aggregate"} {
		t.Run("migrate "+layout, func(t *testing.T) {
			prior := config
			target := *config.Target
			target.Path = "/" + layout
			prior.Target = &target
			previous := writePreviousCache(t, prior, layout, legacyName)

			// A temporary response must not adopt a name from the old cache.
			if hello := openTestTunnel(t, listener, prior, temporaryWelcome); hello.Domain != legacyName {
				t.Fatalf("previous name was not offered as a fallback: %q", hello.Domain)
			}
			tunnel, err := New(prior)
			if err != nil {
				t.Fatal(err)
			}
			if domain := loadLegacyDomain(tunnel.legacyDomainPath()); domain != "" {
				t.Fatalf("temporary response saved a name: %q", domain)
			}

			if hello := openTestTunnel(t, listener, prior, legacyWelcome); hello.Domain != legacyName {
				t.Fatalf("older relay did not receive previous name: %q", hello.Domain)
			}
			if err := os.Remove(previous); err != nil {
				t.Fatal(err)
			}
			if hello := openTestTunnel(t, listener, prior, legacyWelcome); hello.Domain != legacyName {
				t.Fatalf("confirmed name was not migrated to token-scoped cache: %q", hello.Domain)
			}
		})
	}
}

func TestPreviousNameConflictAllowsRetry(t *testing.T) {
	t.Parallel()
	var tunnel Client
	if err := tunnel.relayRejection(legacyDomainTaken, true); err == nil || errors.Is(err, ErrRejected) {
		t.Fatalf("migration conflict was treated as terminal: %v", err)
	}
	if domain := tunnel.legacyDomain.Load(); domain == nil || *domain != "" {
		t.Fatal("retry will still use the previous cache")
	}
	if err := tunnel.relayRejection(legacyDomainTaken, false); !errors.Is(err, ErrRejected) {
		t.Fatalf("explicit reservation conflict was not terminal: %v", err)
	}
	if err := tunnel.relayRejection("authentication failed", true); !errors.Is(err, ErrRejected) {
		t.Fatalf("authentication failure was not terminal: %v", err)
	}
}

func writePreviousCache(t *testing.T, config Config, layout, domain string) string {
	t.Helper()
	root, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	key := config.Server + "|" + config.Target.String()
	path := filepath.Join(root, "tunnl", "state.json")
	var data any = map[string]any{"domains": map[string]string{key: domain}}
	if layout == "per-target" {
		path = filepath.Join(root, "tunnl", "domains", fmt.Sprintf("%x.json", sha256.Sum256([]byte(key))))
		data = map[string]string{"key": key, "domain": domain}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func openTestTunnel(t *testing.T, listener *quic.Listener, config Config, welcome protocol.Welcome) protocol.Hello {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type result struct {
		hello protocol.Hello
		err   error
	}
	relayDone := make(chan result, 1)
	go func() {
		connection, err := listener.Accept(ctx)
		if err != nil {
			relayDone <- result{err: err}
			return
		}
		defer connection.CloseWithError(0, "test complete")
		stream, err := connection.AcceptStream(ctx)
		if err != nil {
			relayDone <- result{err: err}
			return
		}
		deadline, _ := ctx.Deadline()
		_ = stream.SetDeadline(deadline)
		var hello protocol.Hello
		if err := protocol.NewControlReader(stream).Decode(&hello); err != nil {
			relayDone <- result{err: fmt.Errorf("decode hello: %w", err)}
			return
		}
		relayDone <- result{hello: hello, err: json.NewEncoder(stream).Encode(welcome)}
		<-ctx.Done()
	}()
	started := false
	config.OnReady = func(protocol.Welcome) {
		started = true
		cancel()
	}
	tunnel, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := tunnel.Run(ctx); err != nil || !started {
		t.Fatalf("client did not start: %v", err)
	}
	got := <-relayDone
	if got.err != nil {
		t.Fatal(got.err)
	}
	return got.hello
}
