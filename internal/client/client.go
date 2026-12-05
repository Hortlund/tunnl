package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/protocol"
)

type Config struct {
	Server                string
	Token                 string
	Domain                string
	Target                *url.URL
	HostHeader            string
	InsecureSkipVerify    bool
	RootCAs               *x509.CertPool
	DisableState          bool
	ResponseHeaderTimeout time.Duration
	Logger                *slog.Logger
	OnReady               func(protocol.Welcome)
}

type Client struct {
	config    Config
	transport *http.Transport
}

var ErrRejected = errors.New("relay rejected tunnel")

func New(config Config) (*Client, error) {
	if config.Server == "" || config.Token == "" || config.Target == nil {
		return nil, errors.New("server, token, and target are required")
	}
	if (config.Target.Scheme != "http" && config.Target.Scheme != "https") || config.Target.Hostname() == "" {
		return nil, errors.New("target must be a complete http or https URL")
	}
	if config.Target.User != nil || config.Target.Fragment != "" {
		return nil, errors.New("target URL cannot include credentials or a fragment")
	}
	if host, port, err := net.SplitHostPort(config.Server); err != nil || host == "" || port == "" {
		return nil, errors.New("relay address must include a host and port")
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Client{
		config: config,
		transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:    10 * time.Second,
			MaxResponseHeaderBytes: 1 << 20,
			DisableCompression:     true,
			MaxIdleConns:           100,
			MaxIdleConnsPerHost:    100,
			IdleConnTimeout:        90 * time.Second,
			ResponseHeaderTimeout:  config.ResponseHeaderTimeout,
		},
	}, nil
}

func (c *Client) Run(ctx context.Context) error {
	defer c.transport.CloseIdleConnections()
	serverName := c.config.Server
	if host, _, err := net.SplitHostPort(c.config.Server); err == nil {
		serverName = host
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{protocol.ALPN},
		ServerName:         serverName,
		RootCAs:            c.config.RootCAs,
		InsecureSkipVerify: c.config.InsecureSkipVerify, // Explicit development-only option.
	}
	conn, err := quic.DialAddr(ctx, c.config.Server, tlsConfig, &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       45 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
		MaxIncomingStreams:   1_000,
	})
	if err != nil {
		return fmt.Errorf("connect to relay: %w", err)
	}
	defer conn.CloseWithError(0, "client stopped")
	stopOnCancel := context.AfterFunc(ctx, func() { _ = conn.CloseWithError(0, "client stopped") })
	defer stopOnCancel()

	handshake, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	control, err := conn.OpenStreamSync(handshake)
	if err != nil {
		return fmt.Errorf("open control stream: %w", err)
	}
	deadline, _ := handshake.Deadline()
	_ = control.SetDeadline(deadline)
	stateKey := c.config.Server + "|" + c.config.Target.String()
	domain := c.config.Domain
	if domain == "" && !c.config.DisableState {
		domain = loadDomain(stateKey)
	}
	if err := protocol.WriteHello(control, protocol.Hello{
		Version:        protocol.Version,
		Token:          c.config.Token,
		Domain:         domain,
		Mode:           "http",
		ResponseSource: true,
	}); err != nil {
		return fmt.Errorf("send handshake: %w", err)
	}
	var welcome protocol.Welcome
	if err := protocol.NewControlReader(control).Decode(&welcome); err != nil {
		var applicationError *quic.ApplicationError
		if errors.As(err, &applicationError) && applicationError.Remote && applicationError.ErrorCode == protocol.RejectedCode {
			return fmt.Errorf("%w: %s", ErrRejected, applicationError.ErrorMessage)
		}
		return fmt.Errorf("read handshake: %w", err)
	}
	if !welcome.OK {
		return fmt.Errorf("%w: %s", ErrRejected, welcome.Error)
	}
	_ = control.SetDeadline(time.Time{})
	cancel()
	if !c.config.DisableState {
		if err := saveDomain(stateKey, welcome.Domain); err != nil {
			c.config.Logger.Warn("could not persist allocated domain", "error", err)
		}
	}
	if c.config.OnReady != nil {
		c.config.OnReady(welcome)
	}

	heartbeatDone := make(chan error, 1)
	go func() {
		err := c.heartbeat(ctx, control)
		heartbeatDone <- err
		if err != nil {
			_ = conn.CloseWithError(0, "heartbeat failed")
		}
	}()
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			select {
			case heartbeatErr := <-heartbeatDone:
				if heartbeatErr != nil && ctx.Err() == nil {
					return heartbeatErr
				}
			default:
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept tunnel stream: %w", err)
		}
		go c.handleStream(stream, welcome.ResponseSource)
	}
}

func (c *Client) heartbeat(ctx context.Context, control *quic.Stream) error {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	encoder := json.NewEncoder(control)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-control.Context().Done():
			return context.Cause(control.Context())
		case <-ticker.C:
			_ = control.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := encoder.Encode(protocol.Control{Type: "ping"}); err != nil {
				return fmt.Errorf("send heartbeat: %w", err)
			}
		}
	}
}

func (c *Client) handleStream(stream *quic.Stream, reportResponseSource bool) {
	defer stream.Close()
	headerReader := &io.LimitedReader{R: stream, N: protocol.MaxHTTPHeaderBytes}
	request, err := http.ReadRequest(bufio.NewReader(headerReader))
	if err != nil {
		c.config.Logger.Warn("could not read tunneled request", "error", err)
		stream.CancelRead(1)
		return
	}
	headerReader.N = math.MaxInt64
	defer request.Body.Close()
	request = request.WithContext(stream.Context())
	request.RequestURI = ""
	applyTarget(request.URL, c.config.Target)
	if c.config.HostHeader != "" {
		request.Host = c.config.HostHeader
	} else {
		request.Host = c.config.Target.Host
	}
	request.Close = false

	response, err := c.transport.RoundTrip(request)
	if err != nil {
		c.config.Logger.Warn("local service request failed", "target", c.config.Target.Redacted(), "error", err)
	} else {
		defer response.Body.Close()
	}
	if reportResponseSource {
		if writeErr := protocol.WriteResponseSource(stream, err == nil); writeErr != nil {
			c.config.Logger.Debug("tunnel response ended", "error", writeErr)
			return
		}
	}
	if err != nil {
		writeErrorResponse(stream, http.StatusBadGateway, "local service unavailable")
		return
	}
	if err := response.Write(stream); err != nil && !errors.Is(err, io.EOF) {
		c.config.Logger.Debug("tunnel response ended", "error", err)
	}
}

func applyTarget(request, target *url.URL) {
	request.Scheme = target.Scheme
	request.Host = target.Host
	request.RawPath = joinURLPath(target.EscapedPath(), request.EscapedPath())
	request.Path, _ = url.PathUnescape(request.RawPath)
	if target.RawQuery != "" && request.RawQuery != "" {
		request.RawQuery = target.RawQuery + "&" + request.RawQuery
	} else {
		request.RawQuery = target.RawQuery + request.RawQuery
	}
	request.ForceQuery = request.ForceQuery || target.ForceQuery
}

func joinURLPath(base, requestPath string) string {
	baseSlash := strings.HasSuffix(base, "/")
	requestSlash := strings.HasPrefix(requestPath, "/")
	if baseSlash && requestSlash {
		return base + requestPath[1:]
	}
	if !baseSlash && !requestSlash {
		return base + "/" + requestPath
	}
	return base + requestPath
}

func writeErrorResponse(writer io.Writer, status int, message string) {
	response := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(message + "\n")),
		ContentLength: int64(len(message) + 1),
	}
	response.Header.Set("Content-Type", "text/plain; charset=utf-8")
	_ = response.Write(writer)
}
