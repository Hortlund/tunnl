package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net/url"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

func TestJoinURLPath(t *testing.T) {
	t.Parallel()
	tests := []struct{ base, request, want string }{
		{"", "/users", "/users"},
		{"/api", "/users", "/api/users"},
		{"/api/", "/users/", "/api/users/"},
	}
	for _, test := range tests {
		if got := joinURLPath(test.base, test.request); got != test.want {
			t.Errorf("joinURLPath(%q, %q) = %q, want %q", test.base, test.request, got, test.want)
		}
	}
}

func TestApplyTargetPreservesEscapingAndQueries(t *testing.T) {
	target, err := url.Parse("https://example.com/prefix%2F?target=1")
	if err != nil {
		t.Fatal(err)
	}
	request, err := url.Parse("/items/a%2Fb?request=2")
	if err != nil {
		t.Fatal(err)
	}
	applyTarget(request, target)
	const want = "https://example.com/prefix%2F/items/a%2Fb?target=1&request=2"
	if request.String() != want {
		t.Fatalf("target URL = %q, want %q", request, want)
	}
}

func TestResponseHeaderTimeoutConfiguration(t *testing.T) {
	t.Parallel()
	target, err := url.Parse("http://127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	withoutTimeout, err := New(Config{Server: "relay.test:443", Token: "secret", Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if withoutTimeout.transport.ResponseHeaderTimeout != 0 {
		t.Fatalf("default timeout = %s, want disabled", withoutTimeout.transport.ResponseHeaderTimeout)
	}
	withTimeout, err := New(Config{Server: "relay.test:443", Token: "secret", Target: target, ResponseHeaderTimeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if withTimeout.transport.ResponseHeaderTimeout != 2*time.Minute {
		t.Fatalf("configured timeout = %s", withTimeout.transport.ResponseHeaderTimeout)
	}
}

func TestClientReportsReplacementBeforeWelcome(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	certificates, err := tlsutil.NewSource(ctx, tlsutil.Options{BaseDomain: "tunnl.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer certificates.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", certificates.TLSConfig(tls.VersionTLS13, protocol.ALPN), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	tunnel, err := New(Config{
		Server: listener.Addr().String(), Token: "test-token", Domain: "test-domain",
		Target: &url.URL{Scheme: "http", Host: "127.0.0.1:3000"}, InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	relayDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			relayDone <- err
			return
		}
		defer conn.CloseWithError(0, "test complete")
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			relayDone <- err
			return
		}
		deadline, _ := ctx.Deadline()
		_ = stream.SetReadDeadline(deadline)
		var hello protocol.Hello
		if err := protocol.NewControlReader(stream).Decode(&hello); err != nil {
			relayDone <- err
			return
		}
		relayDone <- conn.CloseWithError(protocol.ReplacedCode, "tunnel replaced by a newer connection")
	}()
	runErr := tunnel.Run(ctx)
	if err := <-relayDone; err != nil {
		t.Fatalf("test relay: %v", err)
	}
	if !errors.Is(runErr, ErrReplaced) {
		t.Fatalf("Run() = %v, want ErrReplaced", runErr)
	}
}
