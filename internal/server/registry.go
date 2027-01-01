package server

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/protocol"
)

type session struct {
	domain                string
	tokenHash             string
	remote                string
	connectedAt           time.Time
	conn                  tunnelConnection
	reportsResponseSource bool
	supportsWebSocket     bool
}

type tunnelConnection interface {
	Context() context.Context
	OpenStreamSync(context.Context) (*quic.Stream, error)
	CloseWithError(quic.ApplicationErrorCode, string) error
}

type sessionInfo struct {
	domain      string
	remote      string
	connectedAt time.Time
}

type registry struct {
	mu       sync.RWMutex
	sessions map[string]*session
}

func newRegistry() *registry {
	return &registry{sessions: make(map[string]*session)}
}

func (r *registry) register(value *session) {
	r.mu.Lock()
	previous := r.sessions[value.domain]
	r.sessions[value.domain] = value
	r.mu.Unlock()
	if previous != nil && previous != value {
		_ = previous.conn.CloseWithError(protocol.ReplacedCode, "tunnel replaced by a newer connection")
	}
}

func (r *registry) unregister(value *session) {
	r.mu.Lock()
	if r.sessions[value.domain] == value {
		delete(r.sessions, value.domain)
	}
	r.mu.Unlock()
}

func (r *registry) closeConnections() {
	r.mu.RLock()
	connections := make([]tunnelConnection, 0, len(r.sessions))
	for _, value := range r.sessions {
		connections = append(connections, value.conn)
	}
	r.mu.RUnlock()
	var closing sync.WaitGroup
	for _, conn := range connections {
		closing.Go(func() { _ = conn.CloseWithError(0, "relay shutting down") })
	}
	closing.Wait()
}

func (r *registry) lookup(domain string) *session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if value := r.sessions[domain]; value != nil && value.conn.Context().Err() == nil {
		return value
	}
	return nil
}

var errWebSocketUnsupported = errors.New("WebSockets require an updated tunnl client and relay")

func (s *session) openStream(ctx context.Context, websocket bool) (*quic.Stream, error) {
	if websocket && !s.supportsWebSocket {
		return nil, errWebSocketUnsupported
	}
	return s.conn.OpenStreamSync(ctx)
}

func (r *registry) openStream(ctx context.Context, value *session, websocket bool) (*quic.Stream, *session, error) {
	stream, err := value.openStream(ctx, websocket)
	if err != nil && ctx.Err() == nil {
		// Stream opens can fail before the old connection's context is canceled.
		// Retry before sending any bytes, and keep the request with its original owner.
		if replacement := r.lookup(value.domain); replacement != nil && replacement != value && replacement.tokenHash == value.tokenHash {
			stream, err := replacement.openStream(ctx, websocket)
			return stream, replacement, err
		}
	}
	return stream, value, err
}

func (r *registry) count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}

func (r *registry) connected(domain string) bool {
	return r.lookup(domain) != nil
}

func (r *registry) snapshot() []sessionInfo {
	r.mu.RLock()
	values := make([]sessionInfo, 0, len(r.sessions))
	for _, value := range r.sessions {
		values = append(values, sessionInfo{domain: value.domain, remote: value.remote, connectedAt: value.connectedAt})
	}
	r.mu.RUnlock()
	sort.Slice(values, func(i, j int) bool { return values[i].domain < values[j].domain })
	return values
}

func (r *registry) disconnectToken(tokenHash string) int {
	r.mu.RLock()
	var matches []*session
	for _, value := range r.sessions {
		if value.tokenHash == tokenHash {
			matches = append(matches, value)
		}
	}
	r.mu.RUnlock()
	for _, value := range matches {
		_ = value.conn.CloseWithError(4, "client token revoked")
	}
	return len(matches)
}
