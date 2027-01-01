package protocol

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
)

func TestWebSocketRequest(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*http.Request)
		want   bool
	}{
		{"multiple connection headers", func(r *http.Request) {}, true},
		{"other protocol", func(r *http.Request) { r.Header.Set("Upgrade", "h2c") }, false},
		{"multiple protocols", func(r *http.Request) { r.Header.Add("Upgrade", "h2c") }, false},
		{"wrong token", func(r *http.Request) { r.Header.Set("Connection", "no-upgrade") }, false},
		{"wrong method", func(r *http.Request) { r.Method = http.MethodPost }, false},
		{"wrong version", func(r *http.Request) { r.ProtoMajor = 2 }, false},
		{"body", func(r *http.Request) { r.ContentLength = 1 }, false},
		{"chunked", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Add("Connection", "keep-alive")
			r.Header.Add("Connection", "X-Test, uPgRaDe")
			r.Header.Set("Upgrade", "WebSocket")
			test.change(r)
			if got := IsWebSocketRequest(r); got != test.want {
				t.Fatalf("IsWebSocketRequest = %v, want %v", got, test.want)
			}
		})
	}
}

func TestWebSocketResponseOmitsBodyFraming(t *testing.T) {
	header := http.Header{
		"Connection":             {"Upgrade"},
		"Upgrade":                {"websocket"},
		"Content-Length":         {"123"},
		"Sec-Websocket-Protocol": {"vite-hmr"},
	}
	var wire strings.Builder
	if err := WriteWebSocketResponse(&wire, header); err != nil {
		t.Fatal(err)
	}
	if got := wire.String(); !strings.HasPrefix(got, "HTTP/1.1 101 ") || strings.Contains(got, "Content-Length") ||
		strings.Contains(got, "Transfer-Encoding") || !strings.Contains(got, "vite-hmr") || !strings.HasSuffix(got, "\r\n\r\n") {
		t.Fatalf("unexpected handshake: %q", got)
	}
}

// Keep the two QUIC directions independent so tests can deliver STOP_SENDING
// before the peer's final bytes, or FIN while a socket write is blocked.
type testWebSocketStream struct {
	net.Conn
	ctx         context.Context
	stopSending context.CancelFunc
	finalSize   func(int64)
}

func (s *testWebSocketStream) Context() context.Context                  { return s.ctx }
func (s *testWebSocketStream) SetReceiveFinalSizeCallback(f func(int64)) { s.finalSize = f }
func (s *testWebSocketStream) CancelRead(quic.StreamErrorCode)           { _ = s.Conn.Close() }
func (s *testWebSocketStream) Close() error {
	s.stopSending()
	return nil
}
func (s *testWebSocketStream) Write(p []byte) (int, error) {
	if s.ctx.Err() != nil {
		return 0, &quic.StreamError{Remote: true}
	}
	return s.Conn.Write(p)
}

func startTestBridge(t *testing.T, session context.Context) (*testWebSocketStream, net.Conn, net.Conn, <-chan struct{}) {
	t.Helper()
	ctx, stop := context.WithCancel(session)
	t.Cleanup(stop)
	conn, peer := net.Pipe()
	socket, app := net.Pipe()
	t.Cleanup(func() { peer.Close(); app.Close() })
	stream := &testWebSocketStream{Conn: conn, ctx: ctx, stopSending: stop}
	done := make(chan struct{})
	go func() {
		defer close(done)
		BridgeWebSocket(session, stream, stream, socket)
	}()
	synctest.Wait()
	return stream, peer, app, done
}

func TestWebSocketDrainsAfterPeerStopsReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, peer, app, done := startTestBridge(t, t.Context())
		stream.stopSending()
		if _, err := app.Write([]byte("in flight")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		const frames = "\x81\x03bye\x88\x02\x03\xe8"
		if _, err := peer.Write([]byte(frames)); err != nil {
			t.Fatal(err)
		}
		peer.Close()
		got, err := io.ReadAll(app)
		if err != nil || string(got) != frames {
			t.Fatalf("final frames = %x, error = %v", got, err)
		}
		<-done
	})
}

func TestWebSocketHalfCloseBoundsWaitForReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, peer, _, done := startTestBridge(t, t.Context())
		start := time.Now()
		stream.finalSize(0)
		// The EOF can arrive after the FIN signal. It must not restart the
		// drain timeout, even if the socket never sends an acknowledgement.
		time.Sleep(webSocketDrainTimeout / 2)
		peer.Close()
		select {
		case <-done:
			if elapsed := time.Since(start); elapsed != webSocketDrainTimeout {
				t.Fatalf("bridge took %v to stop, want %v", elapsed, webSocketDrainTimeout)
			}
		case <-time.After(webSocketDrainTimeout):
			t.Fatal("bridge exceeded the drain timeout")
		}
	})
}

func TestWebSocketUnblocksStalledReceiver(t *testing.T) {
	for _, event := range []string{"stop sending", "final size", "session shutdown"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				session, cancel := context.WithCancel(t.Context())
				defer cancel()
				stream, peer, _, done := startTestBridge(t, session)
				if _, err := peer.Write([]byte("pending")); err != nil {
					t.Fatal(err)
				}
				// Neither end of the app socket is making progress.
				synctest.Wait()
				start := time.Now()
				want := webSocketDrainTimeout
				switch event {
				case "stop sending":
					stream.stopSending()
				case "final size":
					stream.finalSize(7)
				case "session shutdown":
					cancel()
					want = 0
				}
				select {
				case <-done:
					if elapsed := time.Since(start); elapsed != want {
						t.Fatalf("bridge took %v to stop, want %v", elapsed, want)
					}
				case <-time.After(webSocketDrainTimeout + time.Second):
					t.Fatal("bridge remained blocked")
				}
			})
		})
	}
}

type throttledSocket struct {
	net.Conn
	start time.Time
	delay time.Duration
}

func (s throttledSocket) PacingTime() time.Duration {
	return min(time.Since(s.start), s.delay)
}

func (s throttledSocket) Write(data []byte) (int, error) {
	time.Sleep(time.Until(s.start.Add(s.delay)))
	return s.Conn.Write(data)
}

func TestWebSocketDrainExcludesPacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		conn, peer := net.Pipe()
		defer peer.Close()
		socket, app := net.Pipe()
		defer app.Close()
		stream := &testWebSocketStream{Conn: conn, ctx: ctx, stopSending: stop}
		start := time.Now()
		const delay = 8 * time.Second
		done := make(chan struct{})
		go func() {
			defer close(done)
			BridgeWebSocket(t.Context(), stream, stream, throttledSocket{socket, start, delay})
		}()
		const frames = "\x81\x03bye\x88\x02\x03\xe8"
		if _, err := peer.Write([]byte(frames)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		stream.finalSize(int64(len(frames)))
		peer.Close()
		got, err := io.ReadAll(app)
		if err != nil || string(got) != frames {
			t.Fatalf("truncated paced frames: %x %v", got, err)
		}
		<-done
		if elapsed := time.Since(start); elapsed != delay+webSocketDrainTimeout {
			t.Fatalf("unexpected drain duration: %v", elapsed)
		}
	})
}
