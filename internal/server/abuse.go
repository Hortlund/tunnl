package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// AbusePolicy applies to public visitors, independently of account quotas.
// Never suspend the owner for requests made by a visitor.
type AbusePolicy struct {
	Mode     string
	Failures int
	Requests int
	Cooldown time.Duration
}

func (p *AbusePolicy) validate() error {
	if *p == (AbusePolicy{}) {
		*p = AbusePolicy{Mode: "observe", Failures: 20, Cooldown: 5 * time.Minute}
	}
	switch p.Mode {
	case "off", "observe", "block":
	default:
		return errors.New("abuse mode must be off, observe or block")
	}
	if p.Failures < 1 || p.Failures > 1000000 || p.Requests < 0 || p.Requests > 1000000 {
		return errors.New("abuse failures must be 1–1000000 and requests 0–1000000 per minute")
	}
	if p.Cooldown < time.Second || p.Cooldown > time.Hour {
		return errors.New("abuse cooldown must be between 1s and 1h")
	}
	return nil
}

// Keep a hard global bound across tenant and address churn. A new connection
// using the same domain must never inherit the previous visitor restrictions.
const visitorLimit = 16384

type visitorKey struct {
	addr      netip.Addr
	domain    string
	connected time.Time
}

type visitorWindow struct {
	until              time.Time
	failures, requests int
	triggered          bool
}

type abuseMonitor struct {
	mu      sync.Mutex
	entries map[visitorKey]visitorWindow
}

func (a *abuseMonitor) prune(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, v := range a.entries {
		if !now.Before(v.until) {
			delete(a.entries, key)
		}
	}
}

func (a *abuseMonitor) run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.prune(now)
		}
	}
}

// Call once before authorization, and again with denied=true only for a
// policy rejection. An expired URL or exhausted monthly quota isn't a strike.
func (s *Server) visitorDelay(v *session, remote string, denied bool, now time.Time) time.Duration {
	p := s.config.Abuse
	if p.Mode == "" || p.Mode == "off" || (!denied && p.Mode == "observe" && p.Requests == 0) {
		return 0
	}
	peer, err := netip.ParseAddrPort(remote)
	if err != nil {
		return 0
	}
	key := visitorKey{peer.Addr().Unmap(), v.domain, v.connectedAt}
	m := &s.abuse
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, exists := m.entries[key]
	if !now.Before(entry.until) {
		if !denied && p.Requests == 0 {
			return 0
		}
		if !exists && len(m.entries) >= visitorLimit {
			s.metrics.abuseOverflow.Add(1)
			return 0
		}
		if m.entries == nil {
			m.entries = make(map[visitorKey]visitorWindow)
		}
		entry = visitorWindow{until: now.Add(time.Minute)}
	}
	if entry.triggered {
		if p.Mode == "block" {
			return entry.until.Sub(now)
		}
		return 0
	}
	if denied {
		entry.failures++
	} else {
		entry.requests++
	}
	if entry.failures >= p.Failures || (p.Requests > 0 && entry.requests > p.Requests) {
		s.metrics.abuseSignals.Add(1)
		entry.triggered = true
		if p.Mode == "block" {
			entry.until = now.Add(p.Cooldown)
		}
	}
	m.entries[key] = entry
	if entry.triggered && p.Mode == "block" {
		return p.Cooldown
	}
	return 0
}
