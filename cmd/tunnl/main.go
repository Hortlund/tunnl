package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/version"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "tunnl:", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "http":
			args = args[1:]
		case "configure":
			return configure(args[1:])
		case "names":
			return suggestNames(args[1:])
		}
	}
	flags := flag.NewFlagSet("tunnl", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tunnl [http] [flags] | tunnl configure [flags] | tunnl names [--count N]")
		flags.PrintDefaults()
	}
	port := flags.Int("port", 0, "local HTTP port to expose")
	targetValue := flags.String("to", "", "local HTTP URL to forward to")
	domain := flags.String("domain", "", "requested tunnl subdomain")
	server := flags.String("server", envOr("TUNNL_SERVER", defaultRelay), "tunnl relay address")
	token := flags.String("token", "", "authentication token (or TUNNL_TOKEN)")
	hostHeader := flags.String("host-header", "", "Host header sent to the local service")
	insecure := flags.Bool("insecure", false, "allow an untrusted relay certificate (development only)")
	caFile := flags.String("ca-cert", os.Getenv("TUNNL_CA_CERT"), "PEM file containing trusted relay CA certificates for staging or private PKI")
	noState := flags.Bool("no-state", false, "skip remembering names assigned by older relays")
	responseHeaderTimeout := flags.Duration("response-header-timeout", envDuration("TUNNL_RESPONSE_HEADER_TIMEOUT", 0), "maximum wait for local response headers (0 disables)")
	showVersion := flags.Bool("version", false, "print version information")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("tunnl %s (%s, %s)\n", version.Version, version.Commit, version.Date)
		return nil
	}
	settings, err := loadSettings()
	if err != nil {
		return err
	}
	explicit := explicitFlags(flags)
	if !explicit["server"] && settings.Server != "" {
		*server = envOr("TUNNL_SERVER", settings.Server)
	}
	if !explicit["token"] {
		*token = envOr("TUNNL_TOKEN", settings.tokenForRelay(*server))
	}
	if !explicit["port"] && !explicit["to"] {
		*port, *targetValue = settings.Port, settings.Target
	}
	if !explicit["domain"] {
		*domain = settings.Domain
	}
	var roots *x509.CertPool
	if *caFile != "" {
		if *insecure {
			return errors.New("--ca-cert and --insecure cannot be used together")
		}
		bundle, err := os.ReadFile(*caFile)
		if err != nil {
			return fmt.Errorf("read relay CA certificates: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(bundle) {
			return errors.New("relay CA file contains no valid PEM certificates")
		}
	}
	if *token == "" {
		return fmt.Errorf("a client token is required for %s; run tunnl configure, set TUNNL_TOKEN, or use --token", *server)
	}
	target, err := targetURL(*port, *targetValue)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	delay := time.Second
	config := client.Config{
		Server:                *server,
		Token:                 *token,
		Domain:                *domain,
		Target:                target,
		HostHeader:            *hostHeader,
		InsecureSkipVerify:    *insecure,
		DisableState:          *noState,
		RootCAs:               roots,
		ResponseHeaderTimeout: *responseHeaderTimeout,
		Logger:                logger,
		OnReady: func(welcome protocol.Welcome) {
			delay = time.Second
			fmt.Printf("\n  tunnl connected\n  public: %s\n  target: %s\n\n", welcome.URL, target.Redacted())
		},
	}

	tunnel, err := client.New(config)
	if err != nil {
		return err
	}
	for {
		err = tunnel.Run(ctx)
		if ctx.Err() != nil || err == nil {
			return nil
		}
		if errors.Is(err, client.ErrRejected) {
			return err
		}
		jitter := time.Duration(rand.IntN(500)) * time.Millisecond
		logger.Warn("tunnel disconnected; reconnecting", "error", err, "in", delay+jitter)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay + jitter):
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
}

func targetURL(port int, value string) (*url.URL, error) {
	if value == "" {
		if port < 1 || port > 65535 {
			return nil, errors.New("use --port with a valid local port, or provide --to")
		}
		value = "http://127.0.0.1:" + strconv.Itoa(port)
	} else if port != 0 {
		return nil, errors.New("--port and --to cannot be used together")
	}
	target, err := url.Parse(value)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" {
		return nil, errors.New("--to must be a complete HTTP or HTTPS URL")
	}
	if target.User != nil || target.Fragment != "" {
		return nil, errors.New("target URL cannot include credentials or a fragment")
	}
	return target, nil
}

func suggestNames(args []string) error {
	flags := flag.NewFlagSet("tunnl names", flag.ContinueOnError)
	count := flags.Int("count", 10, "number of names to suggest (1–100)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *count < 1 || *count > 100 {
		return errors.New("usage: tunnl names [--count N], where N is between 1 and 100")
	}
	seen := make(map[string]bool, *count)
	for len(seen) < *count {
		name := names.Random()
		if !seen[name] {
			seen[name] = true
			fmt.Println(name)
		}
	}
	return nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil {
			return parsed
		}
	}
	return fallback
}
