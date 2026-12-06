package admin

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

const (
	authFailureLimit  = 5
	authFailureTTL    = 15 * time.Minute
	authInitialDelay  = 2 * time.Second
	authMaxDelay      = time.Minute
	authMaxTrackedIPs = 4096
)

type authFailures struct {
	ip           netip.Addr
	count        int
	expiresAt    time.Time
	blockedUntil time.Time
	delay        time.Duration
}

type authLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	clients map[netip.Addr]*list.Element
	recent  list.List // Most recent counted failure first, which also orders expiry.
}

func newAuthLimiter() *authLimiter {
	return &authLimiter{now: time.Now, clients: make(map[netip.Addr]*list.Element)}
}

// Serialize the backoff check and token verification so concurrent guesses share the same limit.
func (l *authLimiter) attempt(ip netip.Addr, verify func() bool) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	for oldest := l.recent.Back(); oldest != nil && !now.Before(oldest.Value.(*authFailures).expiresAt); oldest = l.recent.Back() {
		l.forget(oldest)
	}

	entry := l.clients[ip]
	if entry != nil {
		if wait := entry.Value.(*authFailures).blockedUntil.Sub(now); wait > 0 {
			return false, wait
		}
	}
	if verify() {
		if entry != nil {
			l.forget(entry)
		}
		return true, 0
	}

	if entry == nil {
		if len(l.clients) == authMaxTrackedIPs {
			l.forget(l.recent.Back())
		}
		entry = l.recent.PushFront(&authFailures{ip: ip})
		l.clients[ip] = entry
	} else {
		l.recent.MoveToFront(entry)
	}
	failures := entry.Value.(*authFailures)
	failures.expiresAt = now.Add(authFailureTTL)
	failures.count = min(failures.count+1, authFailureLimit)
	if failures.count == authFailureLimit {
		failures.delay = min(max(authInitialDelay, 2*failures.delay), authMaxDelay)
		failures.blockedUntil = now.Add(failures.delay)
	}
	return false, failures.delay
}

func (l *authLimiter) forget(entry *list.Element) {
	delete(l.clients, entry.Value.(*authFailures).ip)
	l.recent.Remove(entry)
}
