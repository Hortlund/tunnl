package main

import (
	"net/netip"
	"slices"
	"testing"
)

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
