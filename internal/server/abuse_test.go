package server

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
)

func TestAbusePolicy(t *testing.T) {
	var p AbusePolicy
	if err := p.validate(); err != nil || p.Mode != "observe" {
		t.Fatal(p, err)
	}
	for _, invalid := range []AbusePolicy{
		{"bad", 5, 0, time.Minute}, {"block", 0, 10, time.Second}, {"block", 1, -1, time.Minute},
		{"off", 10, 1000001, time.Second}, {"observe", 1000001, 0, time.Minute}, {"block", 1, 0, 0}, {"block", 5, 0, time.Hour + 1},
	} {
		if invalid.validate() == nil {
			t.Errorf("accepted %+v", invalid)
		}
	}
}

func TestVisitorProtection(t *testing.T) {
	for _, mode := range []string{"off", "observe", "block"} {
		t.Run(mode, func(t *testing.T) {
			s := testPortal(t, "open").s
			s.config.Abuse = AbusePolicy{mode, 2, 0, 5 * time.Minute}
			conn := testTunnelConnection{ctx: t.Context()}
			rule, err := parseRule(store.VisitorRule{Deny: "192.0.2.0/24"})
			if err != nil {
				t.Fatal(err)
			}
			for _, domain := range []string{"one", "two"} {
				s.registry.register(&session{conn: conn, domain: domain, access: rule, connectedAt: time.Now()})
			}
			visit := func(domain, peer string, want int) {
				t.Helper()
				r := httptest.NewRequest("GET", "https://"+domain+".relay.test/", nil)
				r.RemoteAddr = peer
				r.Header.Set("X-Forwarded-For", "203.0.113.54")
				w := httptest.NewRecorder()
				s.proxy(w, r)
				if w.Code != want {
					t.Fatalf("got %d want %d", w.Code, want)
				}
				if want == 429 && (w.Header().Get("Retry-After") == "" || w.Header().Get("Cache-Control") != "private, no-store") {
					t.Fatal(w.Header())
				}
			}
			visit("one", "192.0.2.1:8000", 403)
			visit("one", "192.0.2.1:8001", 403)
			want := 403
			if mode == "block" {
				want = 429
			}
			visit("one", "[::ffff:192.0.2.1]:8002", want)
			visit("two", "192.0.2.1:8000", 403)
			visit("one", "192.0.2.9:8000", 403)
			counts := s.Counters()
			if (mode == "off" && counts.AbuseSignals != 0) || (mode != "off" && counts.AbuseSignals != 1) || (mode == "block") != (counts.AbuseBlocked == 1) {
				t.Fatal(counts)
			}
			s.registry.unregister(s.registry.lookup("one"))
			s.registry.register(&session{domain: "one", conn: conn, access: rule, connectedAt: time.Now().Add(time.Minute)})
			visit("one", "192.0.2.1:8000", 403)
		})
	}
}

func TestVisitorVolumeAndCooldown(t *testing.T) {
	s := testPortal(t, "open").s
	s.config.Abuse = AbusePolicy{"block", 20, 2, 5 * time.Second}
	v := &session{domain: "test"}
	now := time.Now()
	attempt := func(d time.Duration, want time.Duration) {
		t.Helper()
		if got := s.visitorDelay(v, "[2001:db8::1]:80", false, now.Add(d)); got != want {
			t.Fatalf("delay %v want %v", got, want)
		}
	}
	attempt(0, 0)
	attempt(time.Second, 0)
	attempt(time.Minute, 0)
	attempt(time.Minute, 0)
	attempt(time.Minute, 5*time.Second)
	attempt(time.Minute+3*time.Second, 2*time.Second)
	attempt(time.Minute+5*time.Second, 0)
	s.abuse.prune(now.Add(3 * time.Minute))
	if len(s.abuse.entries) != 0 || s.Counters().AbuseSignals != 1 {
		t.Fatal("expected expired window and one signal")
	}
}

func TestVisitorBoundAndConcurrentDenials(t *testing.T) {
	s := testPortal(t, "open").s
	s.config.Abuse = AbusePolicy{"observe", 4, 0, time.Minute}
	v := &session{domain: "test"}
	now := time.Now()
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() { s.visitorDelay(v, fmt.Sprintf("192.0.2.1:%d", i), true, now) })
	}
	wg.Wait()
	if s.Counters().AbuseSignals != 1 {
		t.Fatal(s.Counters())
	}
	for i := range visitorLimit - 1 {
		key := visitorKey{addr: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})}
		s.abuse.entries[key] = visitorWindow{until: now.Add(time.Minute)}
	}
	s.visitorDelay(v, "192.0.2.2:3000", true, now)
	if len(s.abuse.entries) != visitorLimit || s.Counters().AbuseOverflow != 1 {
		t.Fatal("visitor memory bound")
	}
}
