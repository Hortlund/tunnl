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
	access  access
	expires int64

	owner                 string
	usage                 *usage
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
	OpenStreamSync(context.Context) (protocol.Stream, error)
	CloseWithError(quic.ApplicationErrorCode, string) error
}

type sessionInfo struct {
	owner       string
	tokenHash   string
	domain      string
	remote      string
	connectedAt time.Time
}

type registry struct {
	mu        sync.RWMutex
	sessions  map[string]*session
	byAccount map[string]map[string]*session
}

func newRegistry() *registry {
	return &registry{sessions: make(map[string]*session), byAccount: make(map[string]map[string]*session)}
}

func (r *registry) register(value *session) {
	r.mu.Lock()
	previous := r.sessions[value.domain]
	if previous != nil {
		r.removeLocked(previous)
	}
	r.sessions[value.domain] = value
	if accountID(value.owner) != "" {
		if r.byAccount[value.owner] == nil {
			r.byAccount[value.owner] = make(map[string]*session)
		}
		r.byAccount[value.owner][value.domain] = value
	}
	r.mu.Unlock()
	if previous != nil && previous != value {
		_ = previous.conn.CloseWithError(protocol.ReplacedCode, "tunnel replaced by a newer connection")
	}
}

func (r *registry) removeLocked(value *session) {
	delete(r.sessions, value.domain)
	if domains := r.byAccount[value.owner]; domains != nil {
		delete(domains, value.domain)
		if len(domains) == 0 {
			delete(r.byAccount, value.owner)
		}
	}
}

func (r *registry) connectedDomains(owner string) []string {
	r.mu.RLock()
	domains := make([]string, 0, len(r.byAccount[owner]))
	for name, v := range r.byAccount[owner] {
		if v.conn.Context().Err() == nil {
			domains = append(domains, name)
		}
	}
	r.mu.RUnlock()
	sort.Strings(domains)
	return domains
}

func (r *registry) unregister(value *session) {
	r.mu.Lock()
	if r.sessions[value.domain] == value {
		r.removeLocked(value)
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

func (s *session) openStream(ctx context.Context, websocket bool) (protocol.Stream, error) {
	if websocket && !s.supportsWebSocket {
		return nil, errWebSocketUnsupported
	}
	return s.conn.OpenStreamSync(ctx)
}

func (r *registry) openStream(ctx context.Context, value *session, websocket bool) (protocol.Stream, *session, error) {
	stream, err := value.openStream(ctx, websocket)
	if err != nil && ctx.Err() == nil {
		// Stream opens can fail before the old connection's context is canceled.
		// Retry before sending any bytes, and keep the request with its original owner.
		if replacement := r.lookup(value.domain); replacement != nil && replacement != value && replacement.tokenHash == value.tokenHash && replacement.access.rule.Version == value.access.rule.Version && replacement.usage == value.usage {
			stream, err := replacement.openStream(ctx, websocket)
			return stream, replacement, err
		}
	}
	return stream, value, err
}

func (r *registry) activeForOwner(owner, except string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	count := 0
	for _, v := range r.byAccount[owner] {
		if v.domain != except && v.conn.Context().Err() == nil {
			count++
		}
	}
	return count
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
		values = append(values, sessionInfo{owner: value.owner, tokenHash: value.tokenHash, domain: value.domain, remote: value.remote, connectedAt: value.connectedAt})
	}
	r.mu.RUnlock()
	sort.Slice(values, func(i, j int) bool { return values[i].domain < values[j].domain })
	return values
}

func (r *registry) disconnectToken(tokenHash string) int {
	return r.disconnect(func(v *session) bool { return v.tokenHash == tokenHash })
}

func (r *registry) disconnectAccount(owner string) {
	r.mu.Lock()
	domains := r.byAccount[owner]
	matches := make([]*session, 0, len(domains))
	for _, v := range domains {
		r.removeLocked(v)
		matches = append(matches, v)
	}
	r.mu.Unlock()
	closeRevoked(matches)
}

func (r *registry) disconnect(matchesSession func(*session) bool) int {
	matches := r.detach(matchesSession)
	closeRevoked(matches)
	return len(matches)
}

func (r *registry) detach(matchesSession func(*session) bool) []*session {
	r.mu.Lock()
	var matches []*session
	for _, value := range r.sessions {
		if matchesSession(value) {
			r.removeLocked(value)
			matches = append(matches, value)
		}
	}
	r.mu.Unlock()
	return matches
}

func closeRevoked(matches []*session) {
	for _, value := range matches {
		_ = value.conn.CloseWithError(4, "client token revoked")
	}
}
