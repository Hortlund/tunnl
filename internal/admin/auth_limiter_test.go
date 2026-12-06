package admin

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthLimiterBackoffCapsAndExpires(t *testing.T) {
	t.Parallel()
	limiter := newAuthLimiter()
	now := time.Unix(1000, 0)
	limiter.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.1")
	invalid := func() bool { return false }
	check := func(want time.Duration, verify func() bool) {
		t.Helper()
		if ok, wait := limiter.attempt(ip, verify); ok || wait != want {
			t.Fatalf("attempt returned %t, %s, want failure with %s cooldown", ok, wait, want)
		}
	}
	for range authFailureLimit - 1 {
		check(0, invalid)
	}
	for _, seconds := range []int{2, 4, 8, 16, 32, 60, 60} {
		delay := time.Duration(seconds) * time.Second
		check(delay, invalid)
		now = now.Add(delay - time.Millisecond)
		check(time.Millisecond, func() bool {
			t.Fatal("token was checked during cooldown")
			return false
		})
		now = now.Add(time.Millisecond)
	}
	now = now.Add(authFailureTTL)
	check(0, invalid)
}

func TestAuthLimiterSerializesConcurrentAttempts(t *testing.T) {
	t.Parallel()
	limiter := newAuthLimiter()
	limiter.now = func() time.Time { return time.Unix(1000, 0) }
	ip := netip.MustParseAddr("192.0.2.1")
	var checks atomic.Int32
	var requests sync.WaitGroup
	for range 3 * authFailureLimit {
		requests.Go(func() {
			limiter.attempt(ip, func() bool {
				checks.Add(1)
				return false
			})
		})
	}
	requests.Wait()
	if got := int(checks.Load()); got != authFailureLimit {
		t.Fatalf("checked %d concurrent guesses, want %d", got, authFailureLimit)
	}
}

func TestAuthLimiterIsolatesClientsAtCapacity(t *testing.T) {
	t.Parallel()
	limiter := newAuthLimiter()
	now := time.Unix(1000, 0)
	limiter.now = func() time.Time { return now }
	invalid := func() bool { return false }
	trackedIP := netip.MustParseAddr("192.0.0.0")
	for i := range authMaxTrackedIPs {
		ip := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
		limiter.attempt(ip, invalid)
	}
	for range authFailureLimit - 1 {
		limiter.attempt(trackedIP, invalid)
	}
	newIP := netip.MustParseAddr("192.0.24.1")
	for range authFailureLimit - 1 {
		if _, wait := limiter.attempt(newIP, invalid); wait != 0 {
			t.Fatalf("new address at capacity inherited a cooldown of %s", wait)
		}
	}
	if _, wait := limiter.attempt(newIP, invalid); wait != authInitialDelay {
		t.Fatalf("new address at capacity failed to establish a cooldown, got %s", wait)
	}
	if ok, wait := limiter.attempt(trackedIP, func() bool { return true }); ok || wait != authInitialDelay {
		t.Fatalf("tracked address lost its cooldown at capacity, got %t and %s", ok, wait)
	}
	operatorIP := netip.MustParseAddr("192.0.25.1")
	if ok, wait := limiter.attempt(operatorIP, func() bool { return true }); !ok || wait != 0 {
		t.Fatalf("operator at a fresh address could not authenticate, got %t and %s", ok, wait)
	}
	if limiter.clients[netip.MustParseAddr("192.0.0.1")] != nil {
		t.Fatal("oldest failure history was retained at capacity")
	}
	if len(limiter.clients) != authMaxTrackedIPs {
		t.Fatalf("tracked %d addresses, want %d", len(limiter.clients), authMaxTrackedIPs)
	}
	now = now.Add(authFailureTTL)
	if _, wait := limiter.attempt(newIP, invalid); wait != 0 || len(limiter.clients) != 1 {
		t.Fatalf("expired IPs were retained, cooldown %s, %d addresses", wait, len(limiter.clients))
	}
}
