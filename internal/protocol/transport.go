package protocol

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	"github.com/quic-go/quic-go"
)

// TCPALPN isolates the stream multiplexer from HTTP on the same TLS port.
// Never send a token before verifying the negotiated application protocol.
const TCPALPN = "tunnl-yamux/1"

type Stream interface {
	webSocketStream
	io.Reader
	CancelWrite(quic.StreamErrorCode)
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
}

type Connection interface {
	Context() context.Context
	RemoteAddr() net.Addr
	CloseWithError(quic.ApplicationErrorCode, string) error
	OpenStreamSync(context.Context) (Stream, error)
	AcceptStream(context.Context) (Stream, error)
}

type QUIC struct{ *quic.Conn }

func (q QUIC) OpenStreamSync(ctx context.Context) (Stream, error) { return q.Conn.OpenStreamSync(ctx) }
func (q QUIC) AcceptStream(ctx context.Context) (Stream, error)   { return q.Conn.AcceptStream(ctx) }

// Keep application shutdown codes distinct from yamux's built-in GO_AWAY codes.
const codeBase = 256

func RemoteError(err error) (code quic.ApplicationErrorCode, message string) {
	var app *quic.ApplicationError
	if errors.As(err, &app) && app.Remote {
		return app.ErrorCode, app.ErrorMessage
	}
	var away *yamux.GoAwayError
	if errors.As(err, &away) && away.Remote && away.ErrorCode >= codeBase {
		return quic.ApplicationErrorCode(away.ErrorCode - codeBase), "connection rejected"
	}
	return 0, ""
}

type tcpConnection struct {
	session *yamux.Session
	addr    net.Addr
	ctx     context.Context
	client  bool
}

// NewTCP takes ownership of an already authenticated TLS channel on success.
func NewTCP(conn *tls.Conn, client bool) (Connection, error) {
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.NegotiatedProtocol != TCPALPN || state.Version < tls.VersionTLS13 {
		return nil, errors.New("relay did not negotiate the tunnl TCP transport")
	}
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.KeepAliveInterval = HeartbeatInterval
	cfg.MaxStreamWindowSize = 1 << 20
	start := yamux.Client
	if !client {
		start = yamux.Server
		cfg.MaxIncomingStreams = 1 // Only the control stream originates at the client.
	}
	session, err := start(conn, cfg, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-session.CloseChan(); cancel() }()
	return &tcpConnection{session: session, addr: conn.RemoteAddr(), ctx: ctx, client: client}, nil
}

func (c *tcpConnection) Context() context.Context { return c.ctx }
func (c *tcpConnection) RemoteAddr() net.Addr     { return c.addr }
func (c *tcpConnection) CloseWithError(code quic.ApplicationErrorCode, _ string) error {
	if code == 0 {
		return c.session.Close()
	}
	return c.session.CloseWithError(uint32(code) + codeBase)
}
func (c *tcpConnection) OpenStreamSync(ctx context.Context) (Stream, error) {
	s, err := c.session.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	return wrapTCPStream(c.ctx, s, false), nil
}
func (c *tcpConnection) AcceptStream(ctx context.Context) (Stream, error) {
	// Both callers end the session if accepting a stream is interrupted.
	stop := context.AfterFunc(ctx, func() { _ = c.session.Close() })
	defer stop()
	s, err := c.session.AcceptStream()
	if err != nil {
		return nil, err
	}
	return wrapTCPStream(c.ctx, s, c.client), nil
}

type tcpStream struct {
	*yamux.Stream
	ctx     context.Context
	cancel  context.CancelFunc
	reader  *io.PipeReader
	mu      sync.Mutex
	final   bool
	onFinal func(int64)
}

func wrapTCPStream(ctx context.Context, s *yamux.Stream, watch bool) *tcpStream {
	ctx, cancel := context.WithCancel(ctx)
	v := &tcpStream{Stream: s, ctx: ctx, cancel: cancel}
	if watch {
		// A local HTTP server may wait for cancellation without ever writing a
		// response. Keep reading for a remote reset, even after the upload, with
		// pipe backpressure so a stalled target cannot buffer the full request.
		reader, writer := io.Pipe()
		v.reader = reader
		go func() {
			_, err := io.Copy(writer, s)
			if err != nil && !errors.Is(err, io.ErrClosedPipe) {
				cancel()
			}
			v.receivedFinal()
			_ = writer.CloseWithError(err)
		}()
	}
	return v
}
func (s *tcpStream) Context() context.Context { return s.ctx }
func (s *tcpStream) Close() error {
	s.cancel()
	return s.Stream.CloseWrite()
}
func (s *tcpStream) CancelWrite(code quic.StreamErrorCode) {
	s.cancel()
	_ = s.Stream.ResetWithError(uint32(code))
}
func (s *tcpStream) CancelRead(code quic.StreamErrorCode) {
	// On the relay a failed response must reset the stream. A local
	// CloseRead alone would leave the origin writing into a full window.
	if code != 0 && s.reader == nil {
		s.CancelWrite(code)
		return
	}

	if s.reader != nil {
		_ = s.reader.Close()
	}
	_ = s.Stream.CloseRead()
}
func (s *tcpStream) Read(b []byte) (int, error) {
	if s.reader != nil {
		return s.reader.Read(b)
	}
	n, err := s.Stream.Read(b)
	if err != nil {
		s.receivedFinal()
	}
	return n, err
}
func (s *tcpStream) receivedFinal() {
	s.mu.Lock()
	s.final = true
	fn := s.onFinal
	s.mu.Unlock()
	if fn != nil {
		fn(0)
	}
}
func (s *tcpStream) SetReceiveFinalSizeCallback(fn func(int64)) {
	s.mu.Lock()
	s.onFinal = fn
	final := s.final
	s.mu.Unlock()
	if final && fn != nil {
		fn(0)
	}
}

// FinishUpload sends QUIC's independent FIN. For TCP keep the request
// direction open for resets until the visitor has received the response.
// The HTTP request already carries its own body framing.
func FinishUpload(s Stream) {
	if _, tcp := s.(*tcpStream); !tcp {
		_ = s.Close()
	}
}

// StopUpload unblocks the upload without losing TCP reset notifications
// while an origin is producing a response. The stream owner always calls
// CancelRead after forwarding the response, releasing both ends of the pipe.
func StopUpload(s Stream) {
	if tcp, ok := s.(*tcpStream); ok && tcp.reader != nil {
		_ = tcp.reader.Close()
		return
	}
	s.CancelRead(1)
}
