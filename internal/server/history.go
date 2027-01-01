package server

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
)

// Store only fixed-size summaries. A single ring bounds churn across every
// tunnel, including old sessions that still have requests finishing.
type history struct {
	mu   sync.Mutex
	ring [2048]entry
	next int
}
type entry struct {
	domain    string
	connected time.Time
	request   admin.Request
}

// The proxy determines the outcome before upload cleanup can cancel the request.
func (h *history) record(v *session, started time.Time, method string, result admin.Request) {
	result.At = time.Now().UTC()
	result.DurationMS = time.Since(started).Milliseconds()
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		// Avoid retaining a substring of the entire request line.
		result.Method = strings.Clone(method)
	default:
		result.Method = "OTHER"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring[h.next] = entry{v.domain, v.connectedAt, result}
	h.next = (h.next + 1) % len(h.ring)
}

func (s *Server) Requests(_ context.Context, domain string, connected time.Time) ([]admin.Request, error) {
	rows := []admin.Request{}
	v := s.registry.lookup(domain)
	if !connected.IsZero() && (v == nil || !v.connectedAt.Equal(connected)) {
		return nil, admin.ErrStaleTunnel
	}
	if v == nil {
		return rows, nil
	}
	h := &s.history
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := 1; i <= len(h.ring) && len(rows) < 50; i++ {
		item := h.ring[(h.next+len(h.ring)-i)%len(h.ring)]
		if item.domain == v.domain && item.connected.Equal(v.connectedAt) {
			rows = append(rows, item.request)
		}
	}
	return rows, nil
}
