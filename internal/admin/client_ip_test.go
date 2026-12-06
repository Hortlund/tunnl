package admin

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestAuthClientIP(t *testing.T) {
	t.Parallel()
	trusted := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:2::/48")}
	for _, test := range []struct {
		name    string
		peer    string
		headers []string
		want    string
	}{
		{"direct peer ignores header", "192.0.2.1:1234", []string{"192.0.2.2"}, "192.0.2.1"},
		{"mapped proxy peer", "[::ffff:198.51.100.5]:1234", []string{"192.0.2.2"}, "192.0.2.2"},
		{"trusted chain ignores client input", "198.51.100.5:1234", []string{"192.0.2.3, 192.0.2.2", "198.51.100.6"}, "192.0.2.2"},
		{"malformed chain falls back to peer", "198.51.100.5:1234", []string{"192.0.2.2, invalid, 198.51.100.6"}, "198.51.100.5"},
		{"trusted proxy missing header", "198.51.100.5:1234", nil, "198.51.100.5"},
		{"IPv6 client through IPv6 proxy", "[2001:db8:2::1]:1234", []string{"2001:db8:0:1:abcd::2"}, "2001:db8:0:1::"},
		{"direct IPv6 client same subnet", "[2001:db8:0:1::1]:1234", nil, "2001:db8:0:1::"},
		{"direct IPv6 client other subnet", "[2001:db8:0:2::1]:1234", nil, "2001:db8:0:2::"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.RemoteAddr = test.peer
			for _, header := range test.headers {
				request.Header.Add("X-Forwarded-For", header)
			}
			if got := authClientIP(request, trusted); got != netip.MustParseAddr(test.want) {
				t.Errorf("client IP = %s, want %s", got, test.want)
			}
		})
	}
}
