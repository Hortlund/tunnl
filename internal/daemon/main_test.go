package daemon

import (
	"bytes"
	"flag"
	"net/http"
	"net/http/httptest"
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

func TestAdminReservationRevision(t *testing.T) {
	for _, tc := range []struct {
		name, rows string
		args       []string
		release    bool
	}{
		{"current", `[{"domain":"demo","revision":"current"}]`, []string{"DEMO"}, true},
		{"reviewed", `[{"domain":"demo","revision":"current"}]`, []string{"--revision", "current", "demo"}, true},
		{"changed", `[{"domain":"demo","revision":"other"}]`, []string{"--revision", "current", "demo"}, false},
		{"blank", `[{"domain":"demo","revision":"current"}]`, []string{"--revision=", "demo"}, false},
		{"prefix", `[{"domain":"demo2","revision":"current"}]`, []string{"demo"}, false},
		{"older relay", `[{"domain":"demo"}]`, []string{"--revision", "current", "demo"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deletes := make(chan string, 2)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.RequestURI() == "/api/v1/reservations?prefix=demo" {
					w.Write([]byte(tc.rows))
					return
				}
				deletes <- r.Method + " " + r.URL.RequestURI()
				w.WriteHeader(http.StatusNoContent)
			}))
			defer api.Close()
			t.Setenv("TUNNL_ADMIN_URL", api.URL)
			t.Setenv("TUNNL_ADMIN_TOKEN", "test-token")
			err := runAdmin(append([]string{"reservations", "release"}, tc.args...))
			if (err == nil) != tc.release || (len(deletes) > 0) != tc.release {
				t.Fatalf("release returned %v with %d mutations", err, len(deletes))
			}
			if tc.release && (len(deletes) != 1 || <-deletes != "DELETE /api/v1/reservations/demo?revision=current") {
				t.Fatal("wrong release request")
			}
		})
	}
}

func TestAdminTokenRevision(t *testing.T) {
	requests := make(chan string, 16)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.URL.RequestURI()
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"revision":"current"}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()
	t.Setenv("TUNNL_ADMIN_URL", api.URL)
	t.Setenv("TUNNL_ADMIN_TOKEN", "test-token")
	for _, action := range []string{"rotate", "revoke"} {
		args := []string{"tokens", action, "--id", "demo"}
		for _, flags := range [][]string{{"--revision", ""}, {"--revision="}, {"--revision", " "}} {
			if err := runAdmin(append(args, flags...)); err == nil || !strings.Contains(err.Error(), "revision") {
				t.Errorf("%s %q: expected revision error, got %v", action, flags, err)
			}
		}
	}
	if len(requests) != 0 {
		t.Fatalf("empty revision reached the API: %s", <-requests)
	}
	if err := runAdmin([]string{"tokens", "revoke", "--id", "demo"}); err != nil {
		t.Fatal(err)
	}
	if err := runAdmin([]string{"tokens", "rotate", "--id", "demo", "--revision", "reviewed"}); err != nil {
		t.Fatal(err)
	}
	close(requests)
	var got []string
	for req := range requests {
		got = append(got, req)
	}
	want := []string{"GET /api/v1/tokens/demo/impact", "DELETE /api/v1/tokens/demo?revision=current", "POST /api/v1/tokens/demo/rotate?revision=reviewed"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAdminRevokeChecksReviewedRevision(t *testing.T) {
	for _, tc := range []struct {
		name, impact string
		wantDelete   bool
	}{
		{"older relay", "", false},
		{"missing revision", `{}`, false},
		{"rotated", `{"revision":"new"}`, false},
		{"unchanged", `{"revision":"reviewed"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := make(chan string, 4)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests <- r.Method + " " + r.URL.RequestURI()
				if r.Method == http.MethodGet {
					if tc.impact == "" {
						http.NotFound(w, r)
						return
					}
					w.Write([]byte(tc.impact))
					return
				}
				// Older relays accept DELETE regardless of its query string.
				w.WriteHeader(http.StatusNoContent)
			}))
			defer api.Close()
			t.Setenv("TUNNL_ADMIN_URL", api.URL)
			t.Setenv("TUNNL_ADMIN_TOKEN", "test-token")
			err := runAdmin([]string{"tokens", "revoke", "--id", "demo", "--revision", "reviewed"})
			close(requests)
			var got []string
			for req := range requests {
				got = append(got, req)
			}
			want := []string{"GET /api/v1/tokens/demo/impact"}
			if tc.wantDelete {
				want = append(want, "DELETE /api/v1/tokens/demo?revision=reviewed")
			}
			if (err == nil) != tc.wantDelete || !slices.Equal(got, want) {
				t.Fatalf("got %v with error %v, want %v", got, err, want)
			}
		})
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
