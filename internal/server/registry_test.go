package server

import (
	"context"
	"errors"
	"testing"

	"github.com/Hortlund/tunnl/internal/protocol"
	quic "github.com/quic-go/quic-go"
)

func TestOpenStreamRetriesOnlyWithTheSameOwner(t *testing.T) {
	firstErr := errors.New("original stream closed")
	retryErr := errors.New("replacement checked")
	for _, test := range []struct {
		name        string
		replacement string
		cancel      bool
		wantRetry   bool
	}{
		{name: "same owner while original connection is still closing", replacement: "original-owner", wantRetry: true},
		{name: "different owner", replacement: "different-owner"},
		{name: "visitor canceled", replacement: "original-owner", cancel: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			registry := newRegistry()
			attempts := 0
			replacement := &session{domain: "app", tokenHash: test.replacement, conn: testTunnelConnection{
				ctx: t.Context(),
				open: func(context.Context) (*quic.Stream, error) {
					attempts++
					return nil, retryErr
				},
			}}
			original := &session{domain: "app", tokenHash: "original-owner", conn: testTunnelConnection{
				ctx: t.Context(),
				open: func(context.Context) (*quic.Stream, error) {
					registry.register(replacement)
					if test.cancel {
						cancel()
					}
					return nil, firstErr
				},
			}}
			registry.register(original)

			_, selected, err := registry.openStream(ctx, original, false)
			if test.wantRetry {
				if selected != replacement || err != retryErr || attempts != 1 {
					t.Fatalf("expected one attempt on the replacement, got %d attempts and error %v", attempts, err)
				}
			} else if selected != original || err != firstErr || attempts != 0 {
				t.Fatalf("expected the original error without a retry, got %d attempts and error %v", attempts, err)
			}
		})
	}
}

type testTunnelConnection struct {
	ctx  context.Context
	open func(context.Context) (*quic.Stream, error)
}

func (c testTunnelConnection) Context() context.Context { return c.ctx }

func (c testTunnelConnection) OpenStreamSync(ctx context.Context) (protocol.Stream, error) {
	return c.open(ctx)
}

// QUIC can release stream-open waiters before its connection context is canceled.
func (c testTunnelConnection) CloseWithError(quic.ApplicationErrorCode, string) error { return nil }

func TestWebSocketRetryChecksReplacementCapability(t *testing.T) {
	registry := newRegistry()
	legacy := &session{domain: "app", tokenHash: "owner", conn: testTunnelConnection{ctx: t.Context()}}
	original := &session{domain: "app", tokenHash: "owner", supportsWebSocket: true, conn: testTunnelConnection{
		ctx: t.Context(),
		open: func(context.Context) (*quic.Stream, error) {
			registry.register(legacy)
			return nil, errors.New("connection replaced")
		},
	}}
	registry.register(original)
	_, selected, err := registry.openStream(t.Context(), original, true)
	if selected != legacy || !errors.Is(err, errWebSocketUnsupported) {
		t.Fatalf("expected unsupported upgrade on replacement, got %v", err)
	}
}

func TestAccountDomainIndex(t *testing.T) {
	r := newRegistry()
	conn := testTunnelConnection{ctx: t.Context()}
	old := &session{owner: "account:a", domain: "demo", conn: conn}
	r.register(old)
	r.register(&session{owner: "account:b", domain: "demo", conn: conn})
	r.unregister(old)
	r.register(&session{owner: "account:b", domain: "app", conn: conn})
	if domains := r.connectedDomains("account:b"); len(domains) != 2 || domains[0] != "app" || domains[1] != "demo" {
		t.Fatal(domains)
	}
	if len(r.connectedDomains(old.owner)) != 0 || r.activeForOwner("account:b", "app") != 1 {
		t.Fatal("incorrect owner index")
	}
	r.register(&session{owner: "account:a", domain: "keep", conn: conn})
	r.register(&session{owner: "classic", domain: "legacy", conn: conn})
	r.disconnectAccount("account:missing")
	r.disconnectAccount("account:b")
	if len(r.byAccount) != 1 || r.byAccount["account:b"] != nil || r.count() != 2 ||
		r.lookup("keep") == nil || r.lookup("legacy") == nil || r.activeForOwner("account:a", "") != 1 {
		t.Fatal("stale account index")
	}
}
