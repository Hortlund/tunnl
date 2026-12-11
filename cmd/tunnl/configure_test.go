package main

import (
	"os"
	"strings"
	"testing"
)

func TestRunRejectsUnexpectedArgumentsBeforeSelectingSavedTarget(t *testing.T) {
	before := os.Args
	defer func() { os.Args = before }()
	for _, args := range [][]string{{"udpate"}, {"http", "3001"}, {"--port", "3001", "extra"}} {
		os.Args = append([]string{"tunnl"}, args...)
		if err := run(); err == nil || !strings.Contains(err.Error(), "unexpected argument") {
			t.Fatalf("run(%v) = %v", args, err)
		}
	}
}

func TestRunScopesSavedTokenToRelay(t *testing.T) {
	const relay = "relay.example.test:443"
	writeTestSettings(t, settings{Server: relay, Token: "saved-token"})
	for _, test := range []struct {
		name        string
		serverEnv   string
		tokenEnv    string
		args        []string
		wantMessage string
	}{
		{"configured relay", "", "", nil, "--to must be a complete HTTP or HTTPS URL"},
		{"server flag", "", "", []string{"--server", "other.example.test:443"}, "a client token is required for other.example.test:443"},
		{"server environment", "other.example.test:443", "", nil, "a client token is required for other.example.test:443"},
		{"explicit environment token", "other.example.test:443", "explicit-token", nil, "--to must be a complete HTTP or HTTPS URL"},
		{"explicit token flag", "", "", []string{"--server", "other.example.test:443", "--token", "explicit-token"}, "--to must be a complete HTTP or HTTPS URL"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TUNNL_SERVER", test.serverEnv)
			t.Setenv("TUNNL_TOKEN", test.tokenEnv)
			t.Setenv("TUNNL_CA_CERT", "")
			before := os.Args
			defer func() { os.Args = before }()
			// A deliberately invalid target stops the CLI after credential selection and before dialing a relay.
			os.Args = append([]string{"tunnl", "--to", "invalid"}, test.args...)
			if err := run(); err == nil || !strings.Contains(err.Error(), test.wantMessage) {
				t.Fatalf("run() = %v, want %q", err, test.wantMessage)
			}
		})
	}
}

func TestConfigureChangingRelayRequiresNewToken(t *testing.T) {
	saved := settings{Server: "relay.example.test:443", Token: "old-token", Port: 3001}
	writeTestSettings(t, saved)
	t.Setenv("TUNNL_TOKEN", saved.Token)

	originalStdin := os.Stdin
	defer func() { os.Stdin = originalStdin }()
	empty, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	os.Stdin = empty
	const nextRelay = "other.example.test:443"
	if err := configure([]string{"--server", nextRelay}); err == nil || !strings.Contains(err.Error(), "client token for the new relay") {
		t.Fatalf("configure() accepted a relay change with a stale token: %v", err)
	}
	if got, err := loadSettings(); err != nil || got != saved {
		t.Fatalf("failed configure changed saved settings: %v", err)
	}

	input, err := os.CreateTemp(t.TempDir(), "token")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if _, err := input.WriteString("new-token\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	os.Stdin = input
	if err := configure([]string{"--server", nextRelay, "--token-stdin"}); err != nil {
		t.Fatal(err)
	}
	if got, err := loadSettings(); err != nil || got != (settings{Server: nextRelay, Token: "new-token", Port: 3001}) {
		t.Fatalf("configuration did not save the new relay and token: %v", err)
	}
}

func TestConfigureRejectsInvalidRelayPortsWithoutChangingSettings(t *testing.T) {
	saved := settings{Server: "relay.example.test:443", Token: "saved-token", Port: 3001}
	writeTestSettings(t, saved)
	for _, invalidPort := range []string{"0", "65536", "unknown-tunnl-service"} {
		if err := configure([]string{"--server", "new.example.test:" + invalidPort}); err == nil || !strings.Contains(err.Error(), "invalid UDP relay port") {
			t.Errorf("configure() with port %s returned %v", invalidPort, err)
		}
	}
	if got, err := loadSettings(); err != nil || got != saved {
		t.Fatalf("invalid port changed saved settings: %v", err)
	}
}

func writeTestSettings(t *testing.T, config settings) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("APPDATA", root)
	path, err := settingsPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeConfig(path, config); err != nil {
		t.Fatal(err)
	}
}
