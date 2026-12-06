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
	"syscall"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
)

type relayFlags struct {
	server, token, caFile string
	insecure, noState     bool
	responseHeaderTimeout time.Duration
}

func (r *relayFlags) bind(flags *flag.FlagSet) {
	flags.StringVar(&r.server, "server", envOr("TUNNL_SERVER", defaultRelay), "tunnl relay address")
	flags.StringVar(&r.token, "token", "", "authentication token (or TUNNL_TOKEN)")
	flags.BoolVar(&r.insecure, "insecure", false, "allow an untrusted relay certificate (development only)")
	flags.StringVar(&r.caFile, "ca-cert", os.Getenv("TUNNL_CA_CERT"), "PEM file containing trusted relay CA certificates for staging or private PKI")
	flags.BoolVar(&r.noState, "no-state", false, "skip remembering names assigned by older relays")
	flags.DurationVar(&r.responseHeaderTimeout, "response-header-timeout", envDuration("TUNNL_RESPONSE_HEADER_TIMEOUT", 0), "maximum wait for local response headers (0 disables)")
}

func (r relayFlags) config(saved settings, explicit map[string]bool) (client.Config, error) {
	if !explicit["server"] && saved.Server != "" {
		r.server = envOr("TUNNL_SERVER", saved.Server)
	}
	if !explicit["token"] {
		r.token = envOr("TUNNL_TOKEN", saved.tokenForRelay(r.server))
	}
	var roots *x509.CertPool
	if r.caFile != "" {
		if r.insecure {
			return client.Config{}, errors.New("--ca-cert and --insecure cannot be used together")
		}
		bundle, err := os.ReadFile(r.caFile)
		if err != nil {
			return client.Config{}, fmt.Errorf("read relay CA certificates: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(bundle) {
			return client.Config{}, errors.New("relay CA file contains no valid PEM certificates")
		}
	}
	if r.token == "" {
		return client.Config{}, fmt.Errorf("a client token is required for %s; run tunnl configure, set TUNNL_TOKEN, or use --token", r.server)
	}
	return client.Config{
		Server: r.server, Token: r.token, RootCAs: roots,
		InsecureSkipVerify: r.insecure, DisableState: r.noState, ResponseHeaderTimeout: r.responseHeaderTimeout,
		Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}, nil
}

func contextForTunnel() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func prepareTunnel(config client.Config, label string) (func(context.Context) error, error) {
	delay := time.Second
	heading := "tunnl connected"
	if label != "" {
		heading += " (" + label + ")"
		config.Logger = config.Logger.With("tunnel", label)
	}
	config.OnReady = func(welcome protocol.Welcome) {
		delay = time.Second
		fmt.Printf("\n  %s\n  public: %s\n  target: %s\n", heading, welcome.URL, config.Target.Redacted())
	}
	tunnel, err := client.New(config)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		for {
			err := tunnel.Run(ctx)
			if ctx.Err() != nil || err == nil {
				return nil
			}
			if errors.Is(err, client.ErrRejected) || (label != "" && errors.Is(err, client.ErrReplaced)) {
				return err
			}
			jitter := time.Duration(rand.IntN(500)) * time.Millisecond
			config.Logger.Warn("tunnel disconnected; reconnecting", "error", err, "in", delay+jitter)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(delay + jitter):
			}
			delay = min(2*delay, 30*time.Second)
		}
	}, nil
}
