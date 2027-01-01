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
	"sync/atomic"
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
	LegacyStateScope      string
	ResponseHeaderTimeout time.Duration
	Logger                *slog.Logger
	OnReady               func(protocol.Welcome)
}

type Client struct {
	config           Config
	transport        *http.Transport
	legacyDomain     atomic.Pointer[string]
	lastLocalWarning atomic.Pointer[time.Time]
}

// RequestLog describes the local response at header time, even for long-lived
// streams. Path is the escaped public path before target rewriting.
type RequestLog struct {
	Method, Path string
	Status       int // Zero when canceled before a response.
	Duration     time.Duration
	LocalFailure bool // The client generated the 502.
}

const localWarningInterval = time.Minute

var ErrCapacity = errors.New("account tunnel limit reached")
var ErrRejected = errors.New("relay rejected tunnel")
var ErrReplaced = errors.New("tunnel replaced by a newer connection")

// DisplayTarget hides query parameters such as webhook credentials in CLI output.
// The HTTP transport still uses the complete, validated target URL.
func DisplayTarget(target string) string {
	if base, _, found := strings.Cut(target, "?"); found {
		return base + "?[redacted]"
	}
	return target
}

func ValidateRelayAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return errors.New("relay address must include a host and port")
	}
	if number, err := net.LookupPort("udp", port); err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("invalid UDP relay port %q", port)
	}
	return nil
}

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
	if err := ValidateRelayAddress(config.Server); err != nil {
		return nil, err
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Client{config: config, transport: localTransport(config.ResponseHeaderTimeout)}, nil
}

func localTransport(timeout time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxResponseHeaderBytes: 1 << 20,
		DisableCompression:     true,
		MaxIdleConns:           100,
		MaxIdleConnsPerHost:    100,
		IdleConnTimeout:        90 * time.Second,
		ResponseHeaderTimeout:  timeout,
	}
}

// ProbeTarget checks for an HTTP response without forwarding query credentials
// or following redirects. A 404 or 405 still proves an app is listening.
func ProbeTarget(ctx context.Context, target *url.URL, hostHeader string, responseHeaderTimeout time.Duration) error {
	address := *target
	address.RawQuery, address.ForceQuery = "", false
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, address.String(), nil)
	if err != nil {
		return err
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	// A broken app may send a body after HEAD. If the connection goes idle,
	// net/http can log those bytes to stderr as an unsolicited response.
	req.Close = true
	transport := localTransport(responseHeaderTimeout)
	defer transport.CloseIdleConnections()
	res, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	return nil
}

func relayTLS(serverName string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{protocol.ALPN},
		ServerName: serverName,
		RootCAs:    roots,
	}
}

// ProbeRelay ends immediately after TLS negotiation. Opening a control stream
// and sending Hello would register a tunnel and could replace an active client.
func ProbeRelay(ctx context.Context, address, serverName string, roots *x509.CertPool) error {
	conn, err := quic.DialAddr(ctx, address, relayTLS(serverName, roots), nil)
	if err != nil {
		return err
	}
	return conn.CloseWithError(0, "diagnostic complete")
}

func (c *Client) Run(ctx context.Context) error {
	defer c.transport.CloseIdleConnections()
	serverName, _, _ := net.SplitHostPort(c.config.Server) // Validated by New.
	tlsConfig := relayTLS(serverName, c.config.RootCAs)
	tlsConfig.InsecureSkipVerify = c.config.InsecureSkipVerify // Explicit development-only option.
	conn, err := quic.DialAddr(ctx, c.config.Server, tlsConfig, &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       protocol.QUICIdleTimeout,
		KeepAlivePeriod:      protocol.QUICKeepAlive,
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
	domain := c.config.Domain
	ephemeral := domain == ""
	rememberLegacy := ephemeral && !c.config.DisableState
	var legacyPath, diskDomain string
	migrating := false
	if rememberLegacy {
		legacyPath = c.legacyDomainPath()
		diskDomain = loadLegacyDomain(legacyPath)
		domain = diskDomain
		if remembered := c.legacyDomain.Load(); remembered != nil {
			domain = *remembered
		} else if domain == "" && c.config.LegacyStateScope == "" {
			domain = c.loadPreviousDomain()
			migrating = domain != ""
		}
	}
	if err := protocol.WriteHello(control, protocol.Hello{
		Version:        protocol.Version,
		Token:          c.config.Token,
		Domain:         domain,
		Mode:           "http",
		ResponseSource: true,
		WebSocket:      true,
		EphemeralNames: ephemeral,
	}); err != nil {
		return fmt.Errorf("send handshake: %w", err)
	}
	var welcome protocol.Welcome
	if err := protocol.NewControlReader(control).Decode(&welcome); err != nil {
		var applicationError *quic.ApplicationError
		if errors.As(err, &applicationError) && applicationError.Remote {
			switch applicationError.ErrorCode {
			case protocol.CapacityCode:
				return ErrCapacity
			case protocol.RejectedCode:
				return c.relayRejection(applicationError.ErrorMessage, migrating)
			case protocol.ReplacedCode:
				return ErrReplaced
			}
		}
		return fmt.Errorf("read handshake: %w", err)
	}
	if !welcome.OK {
		return c.relayRejection(welcome.Error, migrating)
	}
	_ = control.SetDeadline(time.Time{})
	cancel()
	if rememberLegacy && !welcome.Temporary && welcome.Domain != "" {
		assigned := welcome.Domain
		c.legacyDomain.Store(&assigned)
		if legacyPath != "" && diskDomain != assigned {
			if err := saveLegacyDomain(legacyPath, assigned); err != nil {
				c.config.Logger.Warn("Could not remember legacy relay name", "error", err)
			}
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
			var applicationError *quic.ApplicationError
			if errors.As(err, &applicationError) && applicationError.Remote && applicationError.ErrorCode == protocol.ReplacedCode {
				return ErrReplaced
			}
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
		go c.handleStream(conn.Context(), stream, welcome)
	}
}

func (c *Client) heartbeat(ctx context.Context, control *quic.Stream) error {
	ticker := time.NewTicker(protocol.HeartbeatInterval)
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

func (c *Client) handleStream(session context.Context, stream *quic.Stream, welcome protocol.Welcome) {
	defer stream.Close()
	defer stream.CancelRead(1)
	headerReader := &io.LimitedReader{R: stream, N: protocol.MaxHTTPHeaderBytes}
	reader := bufio.NewReader(headerReader)
	request, err := http.ReadRequest(reader)
	if err != nil {
		c.config.Logger.Debug("Could not read tunneled request", "error", err)
		return
	}
	headerReader.N = math.MaxInt64
	if request.Body != http.NoBody {
		request.Body = tunnelRequestBody{Reader: request.Body, stream: stream}
	}
	request = request.WithContext(stream.Context())
	request.RequestURI = ""
	if request.Header.Get("Upgrade") != "" && (!welcome.WebSocket || !protocol.IsWebSocketRequest(request)) {
		if welcome.ResponseSource {
			if err := protocol.WriteResponseSource(stream, false); err != nil {
				return
			}
		}
		writeErrorResponse(stream, http.StatusNotImplemented, "unsupported protocol upgrade")
		return
	}
	response, socket, err := c.forward(request)
	if err != nil {
		c.logLocalRequestFailure(request.Context(), err)
	} else {
		defer response.Body.Close()
	}
	if welcome.ResponseSource {
		if writeErr := protocol.WriteResponseSource(stream, err == nil); writeErr != nil {
			c.config.Logger.Debug("Tunnel response ended", "error", writeErr)
			return
		}
	}
	if err != nil {
		writeErrorResponse(stream, http.StatusBadGateway, "local service unavailable")
		return
	}
	if socket != nil {
		if err := protocol.WriteWebSocketResponse(stream, response.Header); err != nil {
			stream.CancelWrite(1)
			return
		}
		protocol.BridgeWebSocket(session, stream, reader, socket)
		return
	}
	if err := response.Write(stream); err != nil {
		stream.CancelWrite(1)
		c.config.Logger.Debug("Tunnel response ended", "error", err)
	}
}

func (c *Client) forward(request *http.Request) (*http.Response, io.ReadWriteCloser, error) {
	path := applyTarget(request.URL, c.config.Target)
	request.Host = c.config.HostHeader
	if request.Host == "" {
		request.Host = c.config.Target.Host
	}
	request.Close = false
	ctx := request.Context()
	logRequest := c.config.Logger.Enabled(ctx, slog.LevelDebug)
	var started time.Time
	if logRequest {
		started = time.Now()
	}
	response, err := c.transport.RoundTrip(request)
	var socket io.ReadWriteCloser
	if err == nil && response.StatusCode == http.StatusSwitchingProtocols {
		socket, _ = response.Body.(io.ReadWriteCloser)
		if socket == nil || !protocol.IsWebSocketRequest(request) || !protocol.IsWebSocketUpgrade(response.Header) {
			response.Body.Close()
			response, socket, err = nil, nil, errors.New("unexpected protocol switch from local service")
		}
	}
	if !logRequest {
		return response, socket, err
	}
	entry := RequestLog{Method: request.Method, Path: path, Duration: time.Since(started)}
	switch {
	case err == nil:
		entry.Status = response.StatusCode
	case !requestCanceled(ctx, err):
		entry.Status = http.StatusBadGateway
		entry.LocalFailure = true
	}
	c.config.Logger.DebugContext(ctx, "HTTP request", "request", entry)
	return response, socket, err
}

func requestCanceled(ctx context.Context, err error) bool {
	var streamErr *quic.StreamError
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.As(err, &streamErr)
}

func (c *Client) logLocalRequestFailure(ctx context.Context, err error) {
	level := slog.LevelDebug
	if !requestCanceled(ctx, err) {
		now := time.Now()
		previous := c.lastLocalWarning.Load()
		if (previous == nil || now.Sub(*previous) >= localWarningInterval) && c.lastLocalWarning.CompareAndSwap(previous, &now) {
			level = slog.LevelWarn
		}
	}
	fields := []any{"target", DisplayTarget(c.config.Target.Redacted()), "error", err}
	if level == slog.LevelWarn {
		fields = append(fields, "next", "Check the app is running and verify its port with tunnl doctor.")
	}
	c.config.Logger.Log(ctx, level, "Local service request failed", fields...)
}

type tunnelRequestBody struct {
	io.Reader
	stream *quic.Stream
}

func (body tunnelRequestBody) Close() error {
	// The HTTP parser drains unread bodies on Close. Stop the upload at the QUIC stream instead.
	body.stream.CancelRead(1)
	return nil
}

// applyTarget returns the original escaped path for request logs.
func applyTarget(request, target *url.URL) string {
	path := request.EscapedPath()
	request.Scheme = target.Scheme
	request.Host = target.Host
	request.RawPath = joinURLPath(target.EscapedPath(), path)
	request.Path, _ = url.PathUnescape(request.RawPath)
	if target.RawQuery != "" && request.RawQuery != "" {
		request.RawQuery = target.RawQuery + "&" + request.RawQuery
	} else {
		request.RawQuery = target.RawQuery + request.RawQuery
	}
	request.ForceQuery = request.ForceQuery || target.ForceQuery
	return path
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
