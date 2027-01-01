package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/Hortlund/tunnl/internal/protocol"
)

// Use ALPN on the HTTPS port. HTTP visitors keep HTTP/1.1 + HTTP/2;
// only a tunnl client offering the dedicated protocol reaches this handler.
func (s *Server) enableTCP(ctx context.Context, srv *http.Server) {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	srv.Protocols = protocols
	srv.TLSConfig.NextProtos = append(srv.TLSConfig.NextProtos, protocol.TCPALPN)
	pending := make(chan struct{}, 128)
	srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		protocol.TCPALPN: func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
			select {
			case pending <- struct{}{}:
			default:
				return
			}
			_ = conn.SetDeadline(time.Time{})
			session, err := protocol.NewTCP(conn, false)
			if err != nil {
				<-pending
				return
			}
			stop := context.AfterFunc(ctx, func() { _ = session.CloseWithError(0, "relay stopped") })
			defer stop()
			s.handleTunnel(ctx, session, func() { <-pending })
		},
	}
}
