package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestProfileLifecycle(t *testing.T) {
	defaults := settings{Server: "relay.example.test:443", Token: "saved-token", Port: 3999, Domain: "default-web"}
	writeTestSettings(t, defaults)
	for _, args := range [][]string{
		{"set", "checkout", "web", "--port", "3000", "--domain", "checkout-web"},
		{"set", "checkout", "api", "--to", "http://127.0.0.1:8080", "--host-header", "api.local"},
		{"set", "branch-test", "web", "--port", "3002", "--domain", "branch-test"},
		{"set", "checkout", "web", "--port", "3001", "--domain", "checkout-web"},
		{"list"},
		{"show", "checkout"},
	} {
		if err := profileCommand(args); err != nil {
			t.Fatalf("profile %v: %v", args, err)
		}
	}
	group, err := loadProfile("checkout", "")
	want := []profileTunnel{
		{name: "api", Target: "http://127.0.0.1:8080", HostHeader: "api.local"},
		{name: "web", Target: "http://127.0.0.1:3001", Domain: "checkout-web"},
	}
	if err != nil || !slices.Equal(group, want) {
		t.Fatalf("loaded profile = %v, %v, want %v", group, err, want)
	}
	if err := profileCommand([]string{"remove", "checkout", "api"}); err != nil {
		t.Fatal(err)
	}
	group, err = loadProfile("checkout", "web")
	if err != nil || !slices.Equal(group, want[1:]) {
		t.Fatalf("selected tunnel = %v, %v, want %v", group, err, want[1:])
	}
	if _, err := loadProfile("checkout", "api"); err == nil {
		t.Fatal("removed entry was readable")
	}
	if err := profileCommand([]string{"remove", "checkout"}); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProfile("checkout", ""); err == nil {
		t.Fatal("removed profile was readable")
	}
	if _, err := loadProfile("branch-test", ""); err != nil {
		t.Fatalf("other profile was affected: %v", err)
	}
	if got, err := loadSettings(); err != nil || got != defaults {
		t.Fatalf("profile commands changed default settings: %v", err)
	}
}

func TestProfileValidatesBeforeSavingOrRunning(t *testing.T) {
	writeTestSettings(t, settings{Server: "relay.example.test:443", Token: "saved-token"})
	t.Setenv("TUNNL_SERVER", "")
	t.Setenv("TUNNL_TOKEN", "")
	t.Setenv("TUNNL_CA_CERT", "")
	for _, args := range [][]string{
		{"checkout", "web", "--port", "3001", "--domain", "checkout-web"},
		{"checkout", "api", "--port", "8080", "--domain", "checkout-web"},
	} {
		if err := setProfileTunnel(args); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"../checkout", "web", "--port", "3001"},
		{"checkout", "../web", "--port", "3001"},
		{"checkout", "web", "--port", "70000"},
		{"checkout", "web", "--port", "3001", "--to="},
		{"checkout", "web", "--port", "0", "--to", "http://localhost"},
		{"checkout", "web", "--port", "3001", "--domain", "checkout-web.example.test"},
	} {
		if err := setProfileTunnel(args); err == nil {
			t.Errorf("invalid profile set accepted %v", args)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := runProfile(ctx, []string{"checkout", ""}); err == nil || !strings.Contains(err.Error(), "tunnel name cannot be empty") {
		t.Fatalf("run with an empty tunnel name returned %v", err)
	}
	if err := runProfile(ctx, []string{"checkout"}); err == nil || !strings.Contains(err.Error(), "both request subdomain") {
		t.Fatalf("run with duplicate subdomains returned %v", err)
	}
	if err := runProfile(ctx, []string{"checkout", "web", "--server", "other.example.test:443"}); err == nil || !strings.Contains(err.Error(), "a client token is required for other.example.test:443") {
		t.Fatalf("run with another relay returned %v", err)
	}
}
