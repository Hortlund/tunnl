package main

import (
	"bytes"
	"flag"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestAdminRejectsTrailingArgumentsBeforeMutation(t *testing.T) {
	t.Setenv("TUNNL_ADMIN_URL", "http://127.0.0.1:0")
	t.Setenv("TUNNL_ADMIN_TOKEN", "test-token")
	for _, args := range [][]string{
		{"dns", "set", "cloudflare"},
		{"tokens", "create", "--label", "demo", "extra"},
		{"tokens", "revoke", "--id", "demo", "extra"},
	} {
		if err := runAdmin(args); err == nil || !strings.HasPrefix(err.Error(), "usage:") {
			t.Errorf("runAdmin(%v) = %v, want usage error", args, err)
		}
	}
}

func TestSecretFlagKeepsEnvironmentOutOfHelp(t *testing.T) {
	t.Setenv("TUNNL_ADMIN_TOKEN", "private-token")
	var output bytes.Buffer
	flags := flag.NewFlagSet("tunnld", flag.ContinueOnError)
	flags.SetOutput(&output)
	value := secretFlag(flags, "token", "TUNNL_ADMIN_TOKEN", "admin API token")
	flags.PrintDefaults()
	if *value != "private-token" || bytes.Contains(output.Bytes(), []byte(*value)) {
		t.Fatal("environment token was lost or printed in usage")
	}
	if err := flags.Parse([]string{"--token="}); err != nil || *value != "" {
		t.Fatal("explicit empty token did not override the environment")
	}
}

func TestParseAdminTrustedProxies(t *testing.T) {
	t.Parallel()
	got, err := parseAdminTrustedProxies("192.0.2.1, 2001:db8:1::/48, ::ffff:198.51.100.0/120")
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/32"),
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("parsed %v, %v, want %v", got, err, want)
	}
	for _, invalid := range []string{"192.0.2.1/33", "proxy.example.com", "192.0.2.1,"} {
		if _, err := parseAdminTrustedProxies(invalid); err == nil {
			t.Errorf("accepted invalid admin trusted proxy %q", invalid)
		}
	}
}
