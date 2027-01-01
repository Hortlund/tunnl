package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
)

type relayFlags struct {
	transport                  string
	tcpPort                    int
	lifetime                   time.Duration
	server, token, caFile      string
	insecure, noState, verbose bool
	responseHeaderTimeout      time.Duration
}

func (r *relayFlags) bindConnection(flags *flag.FlagSet) {
	flags.StringVar(&r.transport, "transport", envOr("TUNNL_TRANSPORT", "auto"), "relay transport (auto, quic or tcp)")
	flags.IntVar(&r.tcpPort, "tcp-port", 0, "TCP fallback port on the same host (default: relay port)")
	flags.StringVar(&r.server, "server", envOr("TUNNL_SERVER", defaultRelay), "tunnl relay address")
	flags.StringVar(&r.token, "token", "", "authentication token (or TUNNL_TOKEN)")
	flags.StringVar(&r.caFile, "ca-cert", os.Getenv("TUNNL_CA_CERT"), "PEM file containing trusted relay CA certificates for staging or private PKI")
	flags.DurationVar(&r.responseHeaderTimeout, "response-header-timeout", envDuration("TUNNL_RESPONSE_HEADER_TIMEOUT", 0), "maximum wait for local response headers (0 disables)")
}

func (r *relayFlags) bind(flags *flag.FlagSet) {
	r.bindConnection(flags)
	flags.DurationVar(&r.lifetime, "lifetime", 0, "stop sharing after this duration, including time reconnecting (0 disables)")
	flags.BoolVar(&r.insecure, "insecure", false, "allow an untrusted relay certificate (development only)")
	flags.BoolVar(&r.noState, "no-state", false, "skip remembering names assigned by older relays")
	flags.BoolVar(&r.verbose, "verbose", false, "log HTTP methods, paths (without queries), status, time to response headers (including upload delays) and retry details")
}

type tunnelConfig struct {
	lifetime time.Duration
	client.Config
	readyLogger *slog.Logger
}

func (r relayFlags) effective(saved settings, explicit map[string]bool) relayFlags {
	if !explicit["server"] && saved.Server != "" {
		r.server = envOr("TUNNL_SERVER", saved.Server)
	}
	if !explicit["token"] {
		r.token = envOr("TUNNL_TOKEN", saved.tokenForRelay(r.server))
	}
	return r
}

func (r relayFlags) roots() (*x509.CertPool, error) {
	var roots *x509.CertPool
	if r.caFile != "" {
		if r.insecure {
			return nil, errors.New("--ca-cert and --insecure cannot be used together")
		}
		bundle, err := os.ReadFile(r.caFile)
		if err != nil {
			return nil, fmt.Errorf("read relay CA certificates: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(bundle) {
			return nil, errors.New("relay CA file contains no valid PEM certificates")
		}
	}
	return roots, nil
}

func (r relayFlags) config(saved settings, explicit map[string]bool, tunnels int) (tunnelConfig, func(), error) {
	r = r.effective(saved, explicit)
	if r.lifetime < 0 {
		return tunnelConfig{}, nil, errors.New("lifetime cannot be negative")
	}
	if err := client.ValidateTransport(r.transport, r.tcpPort); err != nil {
		return tunnelConfig{}, nil, err
	}
	roots, err := r.roots()
	if err != nil {
		return tunnelConfig{}, nil, err
	}
	if r.token == "" {
		return tunnelConfig{}, nil, fmt.Errorf("a client token is required for %s; run tunnl configure, set TUNNL_TOKEN, or use --token", r.server)
	}
	level := slog.LevelInfo
	if r.verbose {
		// A disconnected log reader must yield EPIPE, not terminate the tunnel.
		// Keep this in effect through the final stderr writes at process exit.
		signal.Ignore(syscall.SIGPIPE)
		level = slog.LevelDebug
	}
	// stdout can share a full pipe with stderr. Neither writer may block OnReady.
	logger, diagnostics := newEventHandler(os.Stderr, level).tunnelLogger(tunnels)
	ready, announcements := newEventHandler(os.Stdout, level).tunnelLogger(tunnels)
	config := client.Config{
		Server: r.server, Transport: r.transport, TCPPort: r.tcpPort, Token: r.token, RootCAs: roots,
		InsecureSkipVerify: r.insecure, DisableState: r.noState, ResponseHeaderTimeout: r.responseHeaderTimeout,
		Logger: logger,
	}
	return tunnelConfig{Config: config, readyLogger: ready, lifetime: r.lifetime}, func() {
		stopEventQueues(diagnostics, announcements)
	}, nil
}

func contextForTunnel() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func prepareTunnel(config tunnelConfig, label string) (func(context.Context) error, error) {
	const (
		initialDelay = 250 * time.Millisecond
		maxDelay     = 15 * time.Second
		quietPeriod  = 5 * time.Second
		stablePeriod = 30 * time.Second
	)
	readyLogger := config.readyLogger
	if label == "" {
		label = config.Domain
	}
	if label != "" {
		config.Logger = config.Logger.With("tunnel", label)
		readyLogger = readyLogger.With("tunnel", label)
	}
	var lastURL string
	var connectedAt time.Time
	var reportedOutage bool
	var waitingForCapacity bool
	var statusMu sync.Mutex
	var notice *time.Timer
	stopNoticeLocked := func() {
		if notice != nil {
			notice.Stop()
			notice = nil
		}
	}
	scheduleNotice := func(ctx context.Context) {
		statusMu.Lock()
		defer statusMu.Unlock()
		if notice != nil {
			return
		}
		var pending *time.Timer
		pending = time.AfterFunc(quietPeriod, func() {
			statusMu.Lock()
			defer statusMu.Unlock()
			if notice != pending || ctx.Err() != nil {
				return
			}
			status := "Waiting for relay"
			if lastURL != "" {
				status = "Reconnecting"
			}
			config.Logger.WarnContext(ctx, status, "next", "Run tunnl doctor with the same relay settings to check DNS and relay connectivity.")
			reportedOutage = true
		})
		notice = pending
	}
	config.OnReady = func(welcome protocol.Welcome) {
		connectedAt = time.Now()
		statusMu.Lock()
		defer statusMu.Unlock()
		stopNoticeLocked()
		status := "Connected"
		if lastURL != "" {
			status = "Reconnected"
		}
		if lastURL != welcome.URL {
			fields := []any{"public", welcome.URL, "target", client.DisplayTarget(config.Target.Redacted())}
			if welcome.Temporary {
				fields = append(fields, "access", "Anyone with the URL can visit until this tunnel disconnects.")
			}
			readyLogger.Log(context.Background(), levelReady, status, fields...)
		} else if reportedOutage {
			config.Logger.Log(context.Background(), levelReady, status)
		}
		lastURL, reportedOutage, waitingForCapacity = welcome.URL, false, false
	}
	tunnel, err := client.New(config.Config)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		if config.lifetime > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, config.lifetime)
			defer cancel()
		}
		scheduleNotice(ctx)
		defer func() {
			statusMu.Lock()
			stopNoticeLocked()
			showStop := lastURL != "" || reportedOutage
			statusMu.Unlock()
			if ctx.Err() != nil && showStop {
				config.Logger.Info("Stopped")
			}
		}()
		delay := initialDelay
		for {
			connectedAt = time.Time{}
			err := tunnel.Run(ctx)
			if ctx.Err() != nil || err == nil {
				return nil
			}
			if errors.Is(err, client.ErrRejected) {
				return fmt.Errorf("%w\nCheck the client token for this relay and whether the requested name is available.", err)
			}
			if errors.Is(err, client.ErrReplaced) {
				return err
			}
			if !connectedAt.IsZero() && time.Since(connectedAt) >= stablePeriod {
				delay = initialDelay
			}
			if errors.Is(err, client.ErrCapacity) {
				statusMu.Lock()
				stopNoticeLocked()
				if lastURL == "" {
					statusMu.Unlock()
					return fmt.Errorf("%w. Stop another tunnel on this account before starting a new one", err)
				}
				if !waitingForCapacity {
					config.Logger.WarnContext(ctx, "Account tunnel limit reached", "next", "Retrying while the previous connection expires. Stop another tunnel if the account is full.")
					waitingForCapacity, reportedOutage = true, true
				}
				statusMu.Unlock()
			} else {
				scheduleNotice(ctx)
			}
			retryIn := delay - rand.N(delay/3)
			config.Logger.DebugContext(ctx, "Retrying relay connection", "retry_in", retryIn.Round(time.Millisecond), "error", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(retryIn):
			}
			delay = min(2*delay, maxDelay)
		}
	}, nil
}
