package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/store"
	"github.com/Hortlund/tunnl/internal/tlsutil"
)

const (
	adminReadTimeout          = 15 * time.Second
	adminWriteTimeout         = 30 * time.Second
	webSocketHandshakeTimeout = 10 * time.Second
)

var (
	errAuthentication  = errors.New("authentication failed")
	errTemporaryDomain = errors.New("temporary tunnel names cannot be reserved")
	errRelayDomain     = errors.New("domain is reserved for the relay")
)

type Config struct {
	Abuse              AbusePolicy
	CustomDomains      bool
	AuditDays          int
	AdminUsers         string
	CheckUpdates       bool
	Portal             PortalConfig
	HTTPAddr           string
	HTTPSAddr          string
	QUICAddr           string
	BaseDomain         string
	PublicPort         int
	PublicQUICHost     string
	PublicQUICPort     int
	Database           string
	AuthTokens         []string
	TrustProxyHeaders  bool
	HeartbeatTimeout   time.Duration
	TLSCert            string
	TLSKey             string
	RequireTLS         bool
	ACMEEnabled        bool
	ACMEEmail          string
	ACMEStorage        string
	ACMEStaging        bool
	AdminAddr          string
	AdminPublic        bool
	AdminToken         string
	AdminAllowRemote   bool
	AdminProxyCIDRs    []netip.Prefix
	CloudflareAPIToken string
	Logger             *slog.Logger
}

type Server struct {
	abuse             abuseMonitor
	latest            atomic.Value
	managed           map[string]*usage // guarded by tokenMu
	history           history
	portal            *portal
	config            Config
	store             *store.Store
	registry          *registry
	metrics           *metrics
	logger            *slog.Logger
	admin             http.Handler
	certificateSource *tlsutil.Source
	tokenMu           sync.Mutex
	dnsMu             sync.Mutex
}

func New(config Config) (*Server, error) {
	return newServer(config, false)
}

func CheckConfig(config Config) error {
	if _, err := newServer(config, true); err != nil {
		return err
	}
	if config.ACMEEnabled {
		return tlsutil.CheckACMEStorage(config.ACMEStorage)
	}
	return nil
}

func newServer(config Config, checkOnly bool) (*Server, error) {
	baseDomain, err := names.BaseDomain(config.BaseDomain)
	if err != nil {
		return nil, err
	}
	config.BaseDomain = baseDomain
	if err := config.Abuse.validate(); err != nil {
		return nil, err
	}
	if config.AuditDays == 0 {
		config.AuditDays = 90
	}
	if config.AuditDays < 1 || config.AuditDays > 3650 {
		return nil, errors.New("audit retention must be 1 to 3650 days")
	}
	if config.CustomDomains && (!config.ACMEEnabled || config.Portal.Mode == "" || config.PublicPort != 443) {
		return nil, errors.New("custom domains require accounts, automatic ACME and external HTTPS port 443")
	}
	if err := config.Portal.validate(config); err != nil {
		return nil, err
	}
	if config.Database == "" {
		return nil, errors.New("database path is required")
	}
	if config.PublicPort < 0 || config.PublicPort > 65535 {
		return nil, errors.New("public port must be between 0 and 65535")
	}
	if config.PublicQUICPort < 0 || config.PublicQUICPort > 65535 {
		return nil, errors.New("public QUIC port must be between 0 and 65535")
	}
	if config.PublicQUICHost != "" {
		// The hostname also appears in copyable shell commands.
		config.PublicQUICHost, err = names.BaseDomain(config.PublicQUICHost)
		if err != nil {
			return nil, fmt.Errorf("invalid public QUIC host: %w", err)
		}
	}
	if config.HTTPAddr == "" && config.HTTPSAddr == "" {
		return nil, errors.New("at least one HTTP listener is required")
	}
	if config.QUICAddr == "" {
		return nil, errors.New("QUIC address is required")
	}
	if config.AdminPublic && config.HTTPSAddr == "" {
		return nil, errors.New("public admin access requires an HTTPS listener")
	}
	if err := validateListeners(config); err != nil {
		return nil, err
	}
	if (config.TLSCert == "") != (config.TLSKey == "") {
		return nil, errors.New("both TLS certificate and key are required")
	}
	if config.RequireTLS && !config.ACMEEnabled && config.TLSCert == "" {
		return nil, errors.New("configure automatic ACME or supply a TLS certificate and key")
	}
	if config.ACMEStaging && !config.ACMEEnabled {
		return nil, errors.New("ACME staging requires automatic ACME")
	}
	if config.ACMEEnabled {
		if config.TLSCert != "" || config.TLSKey != "" {
			return nil, errors.New("automatic ACME and manual TLS certificate files are mutually exclusive")
		}
		if !strings.Contains(config.BaseDomain, ".") {
			return nil, errors.New("automatic ACME requires a fully qualified base domain such as example.com")
		}
		if _, suffix, _ := strings.Cut(config.quicHost(), "."); suffix != config.BaseDomain {
			return nil, fmt.Errorf("public QUIC host %q is outside the automatic ACME wildcard *.%s", config.quicHost(), config.BaseDomain)
		}
		if config.ACMEEmail == "" {
			return nil, errors.New("ACME account email is required when automatic ACME is enabled")
		}
		if config.ACMEStorage == "" {
			return nil, errors.New("ACME storage path is required when automatic ACME is enabled")
		}
		if config.CloudflareAPIToken == "" {
			return nil, errors.New("Cloudflare API token is required for ACME DNS-01")
		}
	}
	if config.TLSCert != "" {
		cert, err := tlsutil.LoadManual(config.TLSCert, config.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("configure TLS certificate: %w", err)
		}
		if config.PublicQUICHost != "" || config.Portal.Mode != "" {
			if err := cert.Leaf.VerifyHostname(config.quicHost()); err != nil {
				return nil, fmt.Errorf("TLS certificate does not cover public QUIC host: %w", err)
			}
		}
		if config.Portal.Mode != "" {
			if err := cert.Leaf.VerifyHostname("www." + config.BaseDomain); err != nil {
				return nil, fmt.Errorf("TLS certificate does not cover account portal: %w", err)
			}
		}
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	if config.HeartbeatTimeout <= 0 {
		config.HeartbeatTimeout = 40 * time.Second
	}
	var database *store.Store
	var managedTokens int
	if checkOnly {
		managedTokens, err = store.Check(config.Database)
		if err != nil {
			return nil, err
		}
	} else {
		database, err = store.Open(config.Database)
		if err != nil {
			return nil, err
		}
		managedTokens, err = database.CountClientTokens(context.Background())
		if err != nil {
			database.Close()
			return nil, fmt.Errorf("count client tokens: %w", err)
		}
	}
	service, err := configureServer(config, database, managedTokens)
	if err != nil && database != nil {
		database.Close()
	}
	return service, err
}

func configureServer(config Config, database *store.Store, managedTokens int) (*Server, error) {
	if len(config.AuthTokens) == 0 && managedTokens == 0 && config.AdminAddr == "" && !config.AdminPublic {
		return nil, errors.New("at least one client token or an enabled admin listener is required")
	}
	service := &Server{config: config, store: database, registry: newRegistry(), metrics: newMetrics(), logger: config.Logger}
	var business http.Handler
	if config.Portal.Mode != "" {
		service.portal = newPortal(service)
		business = service.portal.billing.Admin
	}
	if config.AdminAddr != "" || config.AdminPublic {
		handler, err := admin.NewHandler(config.AdminToken, service, config.Logger, config.AdminProxyCIDRs...)
		if err != nil {
			return nil, fmt.Errorf("configure admin listener: %w", err)
		}
		if err = handler.ConfigureOperators(config.AdminUsers, business); err != nil {
			return nil, err
		}
		service.admin = handler.Routes()
	}

	return service, nil
}

func validateListeners(config Config) error {
	for _, listener := range []struct{ name, network, address string }{
		{"HTTP", "tcp", config.HTTPAddr},
		{"HTTPS", "tcp", config.HTTPSAddr},
		{"QUIC", "udp", config.QUICAddr},
		{"admin", "tcp", config.AdminAddr},
	} {
		if listener.address == "" {
			continue
		}
		host, port, err := net.SplitHostPort(listener.address)
		if err != nil {
			return fmt.Errorf("invalid %s listen address: %w", listener.name, err)
		}
		if !names.ValidListenHost(host) {
			return fmt.Errorf("invalid %s listen host %q", listener.name, host)
		}
		if _, err := net.LookupPort(listener.network, port); err != nil {
			return fmt.Errorf("invalid %s listen port: %w", listener.name, err)
		}
		if listener.name == "admin" && !config.AdminAllowRemote && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
			return errors.New("admin listener must bind to loopback unless --admin-allow-remote is set")
		}
	}
	return nil
}

func (s *Server) Close() error { return s.store.Close() }

func (s *Server) Run(ctx context.Context) error {
	return s.RunWithListeners(ctx, nil)
}

// Addresses holds the actual local endpoints, including ephemeral ports.
type Addresses struct{ HTTP, HTTPS, QUIC, Admin string }

// RunWithListeners calls listening once all requested sockets have bound.
// The callback must return promptly. Use the readiness probe for health.
func (s *Server) RunWithListeners(ctx context.Context, listening func(Addresses)) error {
	certificateSource, err := tlsutil.NewSource(ctx, tlsutil.Options{
		CertPath:           s.config.TLSCert,
		KeyPath:            s.config.TLSKey,
		BaseDomain:         s.config.BaseDomain,
		ACMEEnabled:        s.config.ACMEEnabled,
		ACMEEmail:          s.config.ACMEEmail,
		ACMEStorage:        s.config.ACMEStorage,
		ACMEStaging:        s.config.ACMEStaging,
		CloudflareAPIToken: s.config.CloudflareAPIToken,
	})
	if err != nil {
		return fmt.Errorf("configure TLS certificate: %w", err)
	}
	defer certificateSource.Close()
	s.certificateSource = certificateSource
	metricsCtx, stopMetrics := context.WithCancel(ctx)
	defer stopMetrics()
	s.metrics.sample(s.registry.count())
	go s.sampleMetrics(metricsCtx)
	go s.housekeeping(metricsCtx)
	if s.config.Abuse.Mode != "off" {
		go s.abuse.run(metricsCtx)
	}
	if s.portal != nil {
		go s.portal.run(metricsCtx)
	}
	if certificateSource.Generated() {
		s.logger.Warn("using an ephemeral self-signed development certificate")
	}
	if certificateSource.Managed() {
		s.logger.Info("automatic Let's Encrypt wildcard certificate management enabled", "domain", "*."+s.config.BaseDomain, "staging", s.config.ACMEStaging)
	}
	quicTLS := certificateSource.TLSConfig(tls.VersionTLS13, protocol.ALPN)
	listener, err := quic.ListenAddr(s.config.QUICAddr, quicTLS, &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       protocol.QUICIdleTimeout,
		KeepAlivePeriod:      protocol.QUICKeepAlive,
		MaxIncomingStreams:   10,
	})
	if err != nil {
		return fmt.Errorf("listen for QUIC tunnels: %w", err)
	}
	defer listener.Close()

	handler := s.routes()
	bound := Addresses{QUIC: listener.Addr().String()}
	var servers []*http.Server
	var targets []*string
	addServer := func(target *string, srv *http.Server) {
		targets = append(targets, target)
		servers = append(servers, srv)
	}
	if s.config.HTTPAddr != "" {
		addServer(&bound.HTTP, &http.Server{Addr: s.config.HTTPAddr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second})
	}
	if s.config.HTTPSAddr != "" {
		addServer(&bound.HTTPS, &http.Server{Addr: s.config.HTTPSAddr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, TLSConfig: certificateSource.TLSConfig(tls.VersionTLS12)})
	}
	if s.config.AdminAddr != "" {
		addServer(&bound.Admin, &http.Server{Addr: s.config.AdminAddr, Handler: s.admin, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: adminReadTimeout, WriteTimeout: adminWriteTimeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10})
	}
	listeners := make([]net.Listener, 0, len(servers))
	for i, httpServer := range servers {
		tcpListener, err := net.Listen("tcp", httpServer.Addr)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", httpServer.Addr, err)
		}
		defer tcpListener.Close()
		*targets[i] = tcpListener.Addr().String()
		listeners = append(listeners, tcpListener)
	}

	errorsChannel := make(chan error, len(servers)+1)
	acceptCtx, stopAccepting := context.WithCancel(ctx)
	defer stopAccepting()
	go func() { errorsChannel <- s.acceptTunnels(acceptCtx, listener) }()
	for index, httpServer := range servers {
		tcpListener := listeners[index]
		if httpServer.TLSConfig != nil {
			s.enableTCP(acceptCtx, httpServer)
			if s.config.CustomDomains {
				s.enableAliases(httpServer.TLSConfig)
				go s.renewAliases(acceptCtx)
			}
		}
		go func() {
			if httpServer.TLSConfig != nil {
				errorsChannel <- httpServer.ServeTLS(tcpListener, "", "")
			} else {
				errorsChannel <- httpServer.Serve(tcpListener)
			}
		}()
	}

	if listening != nil {
		listening(bound)
	}
	s.logger.Info("tunnl server started", "http", bound.HTTP, "https", bound.HTTPS, "quic", bound.QUIC, "admin", bound.Admin, "base_domain", s.config.BaseDomain)
	shutdown := func() {
		stopAccepting()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var group sync.WaitGroup
		for _, httpServer := range servers {
			group.Add(1)
			go func(server *http.Server) {
				defer group.Done()
				if err := server.Shutdown(shutdownCtx); err != nil {
					_ = server.Close()
				}
			}(httpServer)
		}
		group.Wait()
		// Notify existing tunnels while the UDP socket is still open, after HTTP has drained.
		s.tokenMu.Lock()
		s.registry.closeConnections()
		s.tokenMu.Unlock()
		_ = listener.Close()
	}
	select {
	case <-ctx.Done():
		shutdown()
		return nil
	case runErr := <-errorsChannel:
		shutdown()
		if errors.Is(runErr, http.ErrServerClosed) || ctx.Err() != nil {
			return nil
		}
		return runErr
	}
}

func (s *Server) sampleMetrics(ctx context.Context) {
	ticker := time.NewTicker(metricSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.metrics.sample(s.registry.count())
		}
	}
}

func (s *Server) acceptTunnels(ctx context.Context, listener *quic.Listener) error {
	pending := make(chan struct{}, 128)
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case pending <- struct{}{}:
			go s.handleTunnel(ctx, protocol.QUIC{Conn: conn}, func() { <-pending })
		default:
			_ = conn.CloseWithError(5, "relay is busy, retry shortly")
		}
	}
}

func (c Config) quicHost() string {
	if c.PublicQUICHost != "" {
		return c.PublicQUICHost
	}
	return "relay." + c.BaseDomain
}

func (s *Server) isRelayDomain(domain string) bool {
	// A nested DNS record can suppress wildcard resolution at its parent.
	host := s.config.quicHost()
	tunnel := domain + "." + s.config.BaseDomain
	return host == tunnel || strings.HasSuffix(host, "."+tunnel)
}

func (s *Server) publicQUIC() string {
	port := s.config.PublicQUICPort
	if port == 0 {
		port = s.config.PublicPort
	}
	if port == 0 {
		port = 443
	}
	return fmt.Sprintf("%s:%d", s.config.quicHost(), port)
}

func (s *Server) publicURL(domain string) string {
	url := "https://" + domain + "." + s.config.BaseDomain
	if s.config.PublicPort != 0 && s.config.PublicPort != 443 {
		url += fmt.Sprintf(":%d", s.config.PublicPort)
	}
	return url
}

func (s *Server) handleTunnel(ctx context.Context, conn protocol.Connection, handshakeDone func()) {
	var release sync.Once
	defer release.Do(handshakeDone)
	defer conn.CloseWithError(0, "tunnel session ended")
	handshake, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	control, err := conn.AcceptStream(handshake)
	if err != nil {
		_ = conn.CloseWithError(1, "control stream required")
		return
	}
	decoder := protocol.NewControlReader(control)
	encoder := json.NewEncoder(control)
	deadline, _ := handshake.Deadline()
	_ = control.SetDeadline(deadline)
	var hello protocol.Hello
	if err := decoder.Decode(&hello); err != nil {
		_ = conn.CloseWithError(1, "invalid handshake")
		return
	}
	reject := func(message string) {
		_ = encoder.Encode(protocol.Welcome{Error: message})
		_ = conn.CloseWithError(protocol.RejectedCode, message)
	}
	if hello.Version != protocol.Version {
		reject("incompatible protocol version")
		return
	}
	if hello.Mode != "http" {
		reject("unsupported tunnel mode")
		return
	}
	if hello.EphemeralNames {
		hello.Domain = ""
	} else if hello.Domain != "" {
		hello.Domain, err = names.Normalize(hello.Domain)
		if err != nil {
			reject(err.Error())
			return
		}
	}

	value, err := s.registerTunnel(handshake, conn, hello)
	if err != nil {
		if errors.Is(err, errCapacity) {
			// A previous connection may still be waiting for its heartbeat timeout.
			// Signal capacity separately from permanent handshake rejections.
			_ = conn.CloseWithError(protocol.CapacityCode, err.Error())
		} else if errors.Is(err, errExpired) || errors.Is(err, errAuthentication) || errors.Is(err, store.ErrDomainTaken) || errors.Is(err, errTemporaryDomain) || errors.Is(err, errRelayDomain) || errors.Is(err, errLimit) {
			reject(err.Error())
		} else {
			s.logger.Warn("register tunnel", "error", err)
			_ = conn.CloseWithError(5, "relay could not register the tunnel")
		}
		return
	}
	domain := value.domain
	s.metrics.totalConnections.Add(1)
	defer s.registry.unregister(value)
	if value.expires > 0 {
		timer := time.AfterFunc(time.Until(time.Unix(value.expires, 0)), func() { s.registry.disconnect(func(v *session) bool { return v == value }) })
		defer timer.Stop()
	}
	reportedDomain := domain
	if hello.Domain == "" && !hello.EphemeralNames {
		// Older clients would persist Domain and request a durable reservation on reconnect.
		reportedDomain = ""
	}
	if err := encoder.Encode(protocol.Welcome{
		OK: true, Domain: reportedDomain, URL: s.publicURL(domain), ResponseSource: value.reportsResponseSource,
		Temporary: hello.Domain == "", WebSocket: value.supportsWebSocket,
	}); err != nil {
		return
	}
	cancel()
	release.Do(handshakeDone)
	s.logger.Info("tunnel connected", "domain", domain, "remote", conn.RemoteAddr())
	defer s.logger.Info("tunnel disconnected", "domain", domain)

	for {
		_ = control.SetReadDeadline(time.Now().Add(s.config.HeartbeatTimeout))
		var message protocol.Control
		if err := decoder.Decode(&message); err != nil {
			return
		}
		if message.Type != "ping" {
			_ = conn.CloseWithError(1, "invalid control message")
			return
		}
	}
}

func (s *Server) registerTunnel(ctx context.Context, conn protocol.Connection, hello protocol.Hello) (*session, error) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	settings, err := s.store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if settings.PauseTunnels {
		return nil, fmt.Errorf("new tunnels paused: %w", errCapacity)
	}
	domain := hello.Domain
	if s.isRelayDomain(domain) {
		return nil, errRelayDomain
	}
	tokenHash := hashToken(hello.Token)
	owner := tokenHash
	var usage *usage
	var expires int64
	valid, err := s.authenticate(ctx, hello.Token)
	if err != nil {
		return nil, err
	}
	if !valid {
		if s.portal == nil {
			return nil, errAuthentication
		}
		owner, usage, err = s.portal.authorize(ctx, tokenHash, domain, &expires)
		if err != nil {
			return nil, err
		}
	}
	if valid {
		usage, expires, err = s.managedUsage(ctx, tokenHash, domain)
		if err != nil {
			return nil, err
		}
	}
	if domain == "" {
		domain, err = s.allocateDomain(ctx)
	} else {
		if names.IsTemporary(domain) {
			// Existing named reservations retain ownership if they predate this namespace.
			reserved, err := s.store.HasReservation(ctx, domain)
			if err != nil {
				return nil, err
			}
			if !reserved {
				return nil, errTemporaryDomain
			}
		}
		err = s.store.Reserve(ctx, domain, owner)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rule, err := s.store.Rule(ctx, domain)
	if err != nil {
		return nil, err
	}
	access, err := parseRule(rule)
	if err != nil {
		return nil, err
	}
	expires = deadline(expires, rule.Expires)
	if expires > 0 && expires <= time.Now().Unix() {
		return nil, errExpired
	}
	value := &session{
		access: access, expires: expires,
		domain: domain, tokenHash: tokenHash, owner: owner, usage: usage, remote: conn.RemoteAddr().String(),
		connectedAt: time.Now().UTC(), conn: conn, reportsResponseSource: hello.ResponseSource,
		supportsWebSocket: hello.WebSocket,
	}
	s.registry.register(value)
	return value, nil
}

// Registration holds tokenMu across name selection and insertion into the registry.
func (s *Server) allocateDomain(ctx context.Context) (string, error) {
	for range 32 {
		domain := names.RandomTemporary()
		if s.isRelayDomain(domain) || s.registry.connected(domain) {
			continue
		}
		reserved, err := s.store.HasReservation(ctx, domain)
		if err != nil {
			return "", err
		}
		if !reserved {
			return domain, nil
		}
	}
	return "", errors.New("could not allocate an available domain")
}

func (s *Server) authenticate(ctx context.Context, token string) (bool, error) {
	valid := 0
	for _, candidate := range s.config.AuthTokens {
		if constantTimeEqual(token, candidate) {
			valid = 1
		}
	}
	if valid == 1 {
		return true, nil
	}
	return s.store.AuthenticateClientToken(ctx, hashToken(token))
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_tunnl/health", s.health)
	mux.HandleFunc("GET /_tunnl/ready", s.ready)
	mux.HandleFunc("/", s.proxy)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if s.portal != nil && hostWithoutPort(request.Host) == "www."+s.config.BaseDomain {
			if request.TLS == nil || !strings.EqualFold("https://"+request.Host, s.portal.origin) {
				http.NotFound(writer, request)
				return
			}
			controller := http.NewResponseController(writer)
			_ = controller.SetReadDeadline(time.Now().Add(adminReadTimeout))
			_ = controller.SetWriteDeadline(time.Now().Add(adminWriteTimeout))
			s.portal.ServeHTTP(writer, request)
			return
		}
		if strings.EqualFold(hostWithoutPort(request.Host), "admin."+s.config.BaseDomain) {
			if request.TLS == nil || !s.config.AdminPublic {
				http.NotFound(writer, request)
				return
			}
			// Public tunnels can stream indefinitely. Apply deadlines only to admin requests.
			controller := http.NewResponseController(writer)
			now := time.Now()
			_ = controller.SetReadDeadline(now.Add(adminReadTimeout))
			_ = controller.SetWriteDeadline(now.Add(adminWriteTimeout))
			s.admin.ServeHTTP(writer, request)
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

func (s *Server) health(writer http.ResponseWriter, request *http.Request) {
	if !s.statusHost(request.Host) {
		s.proxy(writer, request)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(writer, `{"status":"ok","tunnels":%d}`+"\n", s.registry.count())
}

func (s *Server) ready(writer http.ResponseWriter, request *http.Request) {
	if !s.statusHost(request.Host) {
		s.proxy(writer, request)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		http.Error(writer, "database is unavailable", http.StatusServiceUnavailable)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(writer, "{\"status\":\"ready\"}\n")
}

func (s *Server) statusHost(host string) bool {
	host = hostWithoutPort(host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "status."+s.config.BaseDomain
}

func (s *Server) proxy(writer http.ResponseWriter, request *http.Request) {
	s.metrics.totalRequests.Add(1)
	host := hostWithoutPort(request.Host)
	suffix := "." + s.config.BaseDomain
	domain := strings.TrimSuffix(strings.ToLower(host), suffix)
	var alias store.Alias
	if !strings.HasSuffix(strings.ToLower(host), suffix) {
		var err error
		if request.TLS == nil || !strings.EqualFold(request.TLS.ServerName, host) {
			err = errAuthentication
		} else {
			alias, err = s.checkAlias(request.Context(), strings.ToLower(host))
		}
		if err != nil {
			s.metrics.otherResponses.Add(1)
			http.Error(writer, "unknown tunnl host", http.StatusNotFound)
			return
		}
		domain = alias.Domain
	}
	if strings.Contains(domain, ".") {
		s.metrics.otherResponses.Add(1)
		http.Error(writer, "invalid tunnl host", http.StatusNotFound)
		return
	}
	value := s.registry.lookup(domain)
	if value == nil || alias.Host != "" && alias.Owner != value.owner {
		s.metrics.otherResponses.Add(1)
		writer.Header().Set("Cache-Control", "no-store")
		http.NotFound(writer, request)
		return
	}
	started := time.Now()
	result := inspectRequest(request)
	defer func() { s.history.record(value, started, request.Method, result) }()
	// A visitor can disconnect before we attempt any response.
	reject := func(message string, status int) {
		result.Status = status
		http.Error(writer, message, status)
	}
	if wait := s.visitorDelay(value, request.RemoteAddr, false, started); wait > 0 {
		writer.Header().Set("Cache-Control", "private, no-store")
		writer.Header().Set("Retry-After", fmt.Sprint((wait+time.Second-1)/time.Second))
		s.metrics.abuseBlocked.Add(1)
		s.metrics.otherResponses.Add(1)
		result.Outcome = "blocked"
		reject("visitor temporarily limited", http.StatusTooManyRequests)
		return
	}
	if code := value.access.authorize(writer, request); code != 0 {
		if code != http.StatusGone {
			s.visitorDelay(value, request.RemoteAddr, true, time.Now())
		}
		writer.Header().Set("Cache-Control", "private, no-store")
		result.Outcome = "denied"
		s.metrics.otherResponses.Add(1)
		reject(http.StatusText(code), code)
		return
	}
	if u := value.usage; u != nil {
		if !u.acquire() {
			s.visitorDelay(value, request.RemoteAddr, true, time.Now())
			s.metrics.otherResponses.Add(1)
			s.metrics.limitedRequests.Add(1)
			result.Outcome = "limited"
			writer.Header().Set("Retry-After", "1")
			reject("account request limit reached", http.StatusTooManyRequests)
			return
		}
		defer u.release()
		if err := u.meter(request.Context(), 0, 1); err != nil {
			result.Outcome = "limited"
			s.metrics.limitedRequests.Add(1)
			if errors.Is(err, store.ErrQuota) {
				reject("monthly outbound quota reached", 429)
			} else {
				reject("usage service unavailable", 503)
			}
			return
		}
	}
	websocket := protocol.IsWebSocketRequest(request)
	if len(request.Header.Values("Upgrade")) > 0 && !websocket {
		s.metrics.otherResponses.Add(1)
		reject("expected an HTTP/1.1 WebSocket upgrade without a request body", http.StatusNotImplemented)
		return
	}
	streamCtx, cancel := context.WithTimeout(request.Context(), 15*time.Second)
	stream, value, err := s.registry.openStream(streamCtx, value, websocket)
	cancel()
	if err != nil {
		if request.Context().Err() != nil {
			result.Outcome = "canceled"
			return
		}
		if errors.Is(err, errWebSocketUnsupported) {
			s.metrics.otherResponses.Add(1)
			reject(err.Error(), http.StatusNotImplemented)
			return
		}
		s.metrics.failedRequests.Add(1)
		if value.conn.Context().Err() != nil {
			writer.Header().Set("Cache-Control", "no-store")
			result.Status = 404
			http.NotFound(writer, request)
		} else {
			reject("could not open tunnel stream", http.StatusBadGateway)
		}
		return
	}
	controller := http.NewResponseController(writer)
	_ = controller.EnableFullDuplex()
	stopOnCancel := context.AfterFunc(request.Context(), func() {
		stream.CancelRead(3)
		stream.CancelWrite(3)
	})
	defer stopOnCancel()

	defer stream.Close()
	defer stream.CancelRead(0)
	outgoing := request.Clone(request.Context())
	outgoing.RequestURI = ""
	removeHopByHopHeaders(outgoing.Header)
	addForwardingHeaders(outgoing, s.config.TrustProxyHeaders)

	if websocket {
		// Keep the request side open for frames after a successful handshake.
		outgoing.Close = false
		setWebSocketHeaders(outgoing.Header)
		if err := outgoing.Write(stream); err != nil {
			if request.Context().Err() == nil {
				s.metrics.failedRequests.Add(1)
				reject("tunnel request failed", http.StatusBadGateway)
			} else {
				result.Outcome = "canceled"
			}
			return
		}
	} else {
		requestWrite := make(chan struct{})
		go func() {
			defer close(requestWrite)
			if err := outgoing.Write(stream); err != nil {
				stream.CancelWrite(3)
				return
			}
			protocol.FinishUpload(stream)
		}()
		defer finishRequestWrite(controller, request, stream, requestWrite)
	}
	response, originResponse, err := readTunnelResponse(stream, outgoing, value.reportsResponseSource)
	if err != nil {
		stream.CancelRead(3)
		if request.Context().Err() != nil {
			result.Outcome = "canceled"
			return
		}
		s.metrics.failedRequests.Add(1)
		s.logger.Debug("tunnel response failed", "domain", domain, "error", err)
		reject("tunnel response failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusSwitchingProtocols && (!websocket || !originResponse || !protocol.IsWebSocketUpgrade(response.Header)) {
		stream.CancelRead(3)
		s.metrics.failedRequests.Add(1)
		reject("unexpected protocol switch", http.StatusBadGateway)
		return
	}
	// The relay controls indexing for public tunnel URLs.
	response.Header.Del("X-Robots-Tag")
	copyHeaders(writer.Header(), response.Header)
	if rule := value.access.rule; rule.Password != "" || rule.Allow != "" || rule.Deny != "" || rule.Expires != 0 {
		writer.Header().Set("Cache-Control", "private, no-store")
	}
	writer.Header().Set("Via", "tunnl")
	if response.StatusCode == http.StatusSwitchingProtocols {
		// After hijacking, the socket signals disconnects directly to the bridge.
		stopOnCancel()
		s.serveWebSocket(writer, value, stream, response.Body, &result)
		return
	}
	result.Status = response.StatusCode
	writer.WriteHeader(response.StatusCode)
	destination := &publicResponseWriter{Writer: writer, usage: value.usage, ctx: request.Context()}
	mediaType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	if strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream") {
		if err := controller.Flush(); err != nil {
			stream.CancelRead(3)
			result.Outcome = "canceled"
			return
		}
		destination.flush = controller.Flush
	}
	written, err := io.Copy(destination, response.Body)
	result.Bytes = written
	s.metrics.responseBytes.Add(uint64(written))
	if err != nil {
		stream.CancelRead(3)
		if destination.err != nil && request.Context().Err() == nil && value.usage != nil {
			result.Outcome = "interrupted"
			panic(http.ErrAbortHandler)
		}
		if destination.err != nil || request.Context().Err() != nil {
			result.Outcome = "canceled"
			return
		}
		s.metrics.failedRequests.Add(1)
		s.logger.Debug("tunnel response ended early", "domain", domain, "error", err)
		// The status has already been sent. Abort so the visitor detects the truncated response.
		panic(http.ErrAbortHandler)
	}
	switch {
	case !value.reportsResponseSource:
		result.Outcome = "unknown"
	case originResponse:
		result.Outcome = "upstream"
	default:
		result.Outcome = "client"
	}
	if originResponse {
		if value.reportsResponseSource && result.Status >= 200 && result.Status < 400 {
			value.usage.markShared(request.Context())
		}
		s.metrics.originResponses.Add(1)
	} else {
		s.metrics.otherResponses.Add(1)
	}
}

func (s *Server) serveWebSocket(writer http.ResponseWriter, value *session, stream protocol.Stream, frames io.Reader, result *admin.Request) {
	session := value.conn.Context()
	header := writer.Header()
	conn, buffered, err := http.NewResponseController(writer).Hijack()
	if err != nil {
		s.metrics.failedRequests.Add(1)
		result.Status = http.StatusBadGateway
		http.Error(writer, "could not upgrade connection", result.Status)
		return
	}
	defer conn.Close()
	if err := writeWebSocketHandshake(session, conn, buffered.Writer, header, result); err != nil {
		if result.Outcome == "relay" {
			s.metrics.failedRequests.Add(1)
		}
		return
	}
	s.metrics.originResponses.Add(1)
	result.Outcome = "upstream"
	if value.reportsResponseSource {
		value.usage.markShared(session)
	}
	ctx, cancel := context.WithCancel(session)
	defer cancel()
	socket := &publicWebSocket{ctx: ctx, cancel: cancel, usage: value.usage, Reader: buffered.Reader, WriteCloser: conn, metrics: s.metrics}
	protocol.BridgeWebSocket(session, stream, frames, socket)
	result.Bytes = socket.written
}

func writeWebSocketHandshake(session context.Context, conn net.Conn, writer *bufio.Writer, header http.Header, result *admin.Request) error {
	// Hijacked connections are no longer covered by http.Server.Shutdown.
	stop := context.AfterFunc(session, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetWriteDeadline(time.Now().Add(webSocketHandshakeTimeout)); err != nil {
		return err
	}
	setWebSocketHeaders(header)
	result.Status = http.StatusSwitchingProtocols
	err := protocol.WriteWebSocketResponse(writer, header)
	if err == nil {
		err = writer.Flush()
	}
	if err != nil {
		// A stopped tunnel also closes the socket to interrupt a blocked write.
		if session.Err() == nil {
			result.Outcome = "canceled"
		}
		return err
	}
	return conn.SetWriteDeadline(time.Time{})
}

type publicWebSocket struct {
	pacingMu    sync.Mutex
	pacingStart time.Time
	paced       time.Duration
	ctx         context.Context
	cancel      context.CancelFunc
	usage       *usage
	written     int64
	io.Reader
	io.WriteCloser
	metrics *metrics
}

func (socket *publicWebSocket) Close() error {
	socket.cancel()
	return socket.WriteCloser.Close()
}

// PacingTime includes an in-progress wait when a QUIC FIN arrives.
func (socket *publicWebSocket) PacingTime() time.Duration {
	socket.pacingMu.Lock()
	defer socket.pacingMu.Unlock()
	if socket.pacingStart.IsZero() {
		return socket.paced
	}
	return socket.paced + time.Since(socket.pacingStart)
}

func (socket *publicWebSocket) Write(data []byte) (int, error) {
	if socket.usage != nil {
		socket.pacingMu.Lock()
		socket.pacingStart = time.Now()
		socket.pacingMu.Unlock()
		err := socket.usage.pace(socket.ctx, len(data))

		socket.pacingMu.Lock()
		socket.paced += time.Since(socket.pacingStart)
		socket.pacingStart = time.Time{}
		socket.pacingMu.Unlock()
		if err != nil {
			return 0, err
		}
	}
	size, limitErr := socket.usage.charge(socket.ctx, len(data))
	if size == 0 && limitErr != nil {
		return 0, limitErr
	}
	n, err := socket.WriteCloser.Write(data[:size])
	if err == nil {
		err = limitErr
	}
	socket.written += int64(n)
	socket.metrics.responseBytes.Add(uint64(n))
	return n, err
}

func (socket *publicWebSocket) CloseWrite() error {
	if writer, ok := socket.WriteCloser.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}

func readTunnelResponse(stream io.Reader, request *http.Request, reportsResponseSource bool) (*http.Response, bool, error) {
	var fromOrigin bool
	if reportsResponseSource {
		var err error
		fromOrigin, err = protocol.ReadResponseSource(stream)
		if err != nil {
			return nil, false, err
		}
	}
	headerReader := &io.LimitedReader{R: stream, N: protocol.MaxHTTPHeaderBytes}
	reader := bufio.NewReader(headerReader)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, false, err
	}
	headerReader.N = math.MaxInt64
	if response.StatusCode == http.StatusSwitchingProtocols {
		// ReadResponse assigns NoBody to 101, but may have read ahead into frames.
		response.Body = io.NopCloser(reader)
	}
	if !reportsResponseSource {
		// A legacy client can generate a 502 when its local app cannot respond.
		fromOrigin = response.StatusCode != http.StatusBadGateway
	}
	return response, fromOrigin, nil
}

type publicResponseWriter struct {
	ctx   context.Context
	usage *usage
	io.Writer
	flush func() error
	err   error
}

func (w *publicResponseWriter) Write(data []byte) (int, error) {
	if err := w.usage.pace(w.ctx, len(data)); err != nil {
		w.err = err
		return 0, err
	}
	size, limitErr := w.usage.charge(w.ctx, len(data))
	if size == 0 && limitErr != nil {
		w.err = limitErr
		return 0, limitErr
	}
	n, err := w.Writer.Write(data[:size])
	if err == nil {
		err = limitErr
	}
	if err == nil && w.flush != nil {
		err = w.flush()
	}
	w.err = err
	return n, err
}

func finishRequestWrite(controller *http.ResponseController, request *http.Request, stream protocol.Stream, writeDone <-chan struct{}) {
	select {
	case <-writeDone:
		return
	default:
	}
	stream.CancelWrite(3)
	// An early response can leave the upload goroutine blocked reading from the visitor.
	_ = controller.SetReadDeadline(time.Now())
	_ = request.Body.Close()
	<-writeDone
	_ = controller.SetReadDeadline(time.Time{})
}

func hostWithoutPort(value string) string {
	host := strings.ToLower(value)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.TrimSuffix(host, ".")
}

func addForwardingHeaders(request *http.Request, trustIncoming bool) {
	clientIP, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		if existing := request.Header.Get("X-Forwarded-For"); trustIncoming && existing != "" {
			request.Header.Set("X-Forwarded-For", existing+", "+clientIP)
		} else {
			request.Header.Set("X-Forwarded-For", clientIP)
		}
	}
	if !trustIncoming {
		request.Header.Del("Forwarded")
		request.Header.Del("X-Real-IP")
	}
	request.Header.Set("X-Forwarded-Host", request.Host)
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	if trustIncoming {
		if forwarded := request.Header.Get("X-Forwarded-Proto"); forwarded == "http" || forwarded == "https" {
			scheme = forwarded
		}
	}
	request.Header.Set("X-Forwarded-Proto", scheme)
}

func setWebSocketHeaders(header http.Header) {
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
}

func copyHeaders(destination, source http.Header) {
	cleaned := source.Clone()
	removeHopByHopHeaders(cleaned)
	for key, values := range cleaned {
		for _, value := range values {
			destination.Add(key, value)
		}
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"TE",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(headers http.Header) {
	for _, connection := range headers.Values("Connection") {
		for _, name := range strings.Split(connection, ",") {
			if name = strings.TrimSpace(name); name != "" {
				headers.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		headers.Del(name)
	}
}

func constantTimeEqual(left, right string) bool {
	leftHash := sha256.Sum256([]byte(left))
	rightHash := sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(leftHash[:], rightHash[:]) == 1
}

func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
