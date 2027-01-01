package protocol

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/http/httpguts"
)

func IsWebSocketRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && r.ProtoMajor == 1 && r.ProtoMinor == 1 &&
		r.ContentLength == 0 && len(r.TransferEncoding) == 0 && IsWebSocketUpgrade(r.Header)
}

func IsWebSocketUpgrade(header http.Header) bool {
	upgrade := header.Values("Upgrade")
	return len(upgrade) == 1 && strings.EqualFold(upgrade[0], "websocket") &&
		httpguts.HeaderValuesContainsToken(header.Values("Connection"), "upgrade")
}

// WriteWebSocketResponse writes just the handshake. The transport's 101 body
// is a live socket, which Response.Write would otherwise read and close.
func WriteWebSocketResponse(w io.Writer, header http.Header) error {
	header.Del("Content-Length")
	response := http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		ProtoMajor: 1, ProtoMinor: 1,
		Header: header,
	}
	return response.Write(w)
}

const webSocketDrainTimeout = 5 * time.Second

type webSocketStream interface {
	io.WriteCloser
	Context() context.Context
	SetReceiveFinalSizeCallback(func(int64))
	SetWriteDeadline(time.Time) error
	CancelRead(quic.StreamErrorCode)
}

// BridgeWebSocket copies opaque frames, including bytes buffered with the
// handshake. The two directions of a QUIC stream can close independently.
func BridgeWebSocket(session context.Context, stream webSocketStream, fromStream io.Reader, socket io.ReadWriteCloser) {
	// STOP_SENDING cancels the write context. A FIN or RESET on the read
	// side can arrive while a socket write is blocked, before Copy sees EOF.
	draining, startDrain := context.WithCancel(stream.Context())
	defer startDrain()
	stream.SetReceiveFinalSizeCallback(func(int64) { startDrain() })
	defer stream.SetReceiveFinalSizeCallback(nil)

	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(stream, socket)
		// Send FIN on socket EOF. A failed write must still allow the peer's
		// queued data and close frame to reach the socket.
		_ = stream.Close()
	}()

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		if _, err := io.Copy(socket, fromStream); err != nil {
			return
		}
		// A clean FIN ends only this direction. Forward it to the socket
		// and let the peer send its close acknowledgement before teardown.
		startDrain()
		if writer, ok := socket.(interface{ CloseWrite() error }); ok {
			_ = writer.CloseWrite()
		}
		<-sent
	}()

	select {
	case <-session.Done():
	case <-finished:
	case <-draining.Done():
		waitForDrain(session, finished, socket)
	}

	// Interrupt blocked copies without resetting bytes already queued for QUIC.
	_ = stream.SetWriteDeadline(time.Now())
	stream.CancelRead(0)
	_ = socket.Close()
	<-sent
	<-finished
}

// Charge the drain budget for I/O and peer acknowledgement, excluding
// deliberate throttling. A blocked socket write still times out normally.
func waitForDrain(ctx context.Context, finished <-chan struct{}, socket io.Writer) {
	paced, ok := socket.(interface{ PacingTime() time.Duration })
	started := time.Now()
	var baseline time.Duration
	if ok {
		baseline = paced.PacingTime()
	}
	remaining := webSocketDrainTimeout
	for remaining > 0 {
		select {
		case <-ctx.Done():
			return
		case <-finished:
			return
		case <-time.After(remaining):
			if !ok {
				return
			}
			remaining = webSocketDrainTimeout + (paced.PacingTime() - baseline) - time.Since(started)
		}
	}
}
