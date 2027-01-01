package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/quic-go/quic-go"
)

const FallbackDelay = 2500 * time.Millisecond

func ValidateTransport(mode string, tcpPort int) error {
	switch mode {
	case "", "auto", "quic", "tcp":
	default:
		return errors.New("transport must be auto, quic or tcp")
	}
	if tcpPort < 0 || tcpPort > 65535 {
		return errors.New("TCP relay port must be between 1 and 65535, or 0 to use the relay port")
	}
	return nil
}

func dialTCP(ctx context.Context, address string, port int, config *tls.Config) (*tls.Conn, error) {
	if port != 0 {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		address = net.JoinHostPort(host, strconv.Itoa(port))
	}
	cfg := config.Clone()
	cfg.NextProtos = []string{protocol.TCPALPN}
	tc, err := (&tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	conn := tc.(*tls.Conn)
	if conn.ConnectionState().NegotiatedProtocol != protocol.TCPALPN {
		_ = tc.Close()
		return nil, errors.New("relay does not support tunnl over TCP")
	}
	return conn, nil
}

// ProbeTCP checks the certificate and ALPN only. It never authenticates.
func ProbeTCP(ctx context.Context, address, serverName string, port int, roots *x509.CertPool) error {
	conn, err := dialTCP(ctx, address, port, relayTLS(serverName, roots))
	if err != nil {
		return err
	}
	return conn.Close()
}

func (c *Client) dial(ctx context.Context, config *tls.Config) (protocol.Connection, error) {
	mode := c.config.Transport
	var quicErr error
	if mode != "tcp" {
		dialCtx := ctx
		if mode != "quic" {
			var cancel context.CancelFunc
			dialCtx, cancel = context.WithTimeout(ctx, FallbackDelay)
			defer cancel()
		}
		conn, err := quic.DialAddr(dialCtx, c.config.Server, config, &quic.Config{
			HandshakeIdleTimeout: 10 * time.Second,
			MaxIdleTimeout:       protocol.QUICIdleTimeout,
			KeepAlivePeriod:      protocol.QUICKeepAlive,
			MaxIncomingStreams:   1000,
		})
		if err == nil {
			return protocol.QUIC{Conn: conn}, nil
		}
		// Fallback is strictly a transport decision. Never retry a certificate
		// failure or a registration denial on another transport.
		var cert *tls.CertificateVerificationError
		if mode == "quic" || ctx.Err() != nil || errors.As(err, &cert) {
			return nil, err
		}
		quicErr = err
	}
	raw, err := dialTCP(ctx, c.config.Server, c.config.TCPPort, config)
	if err != nil {
		if quicErr != nil {
			return nil, fmt.Errorf("QUIC unavailable (%v), TCP failed: %w", quicErr, err)
		}
		return nil, err
	}
	session, err := protocol.NewTCP(raw, true)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	c.config.Logger.Info("Using TLS over TCP", "relay", raw.RemoteAddr())
	return session, nil
}
