package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/version"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		var reported reportedError
		if !errors.As(err, &reported) {
			newEventLogger(os.Stderr, slog.LevelInfo).Error("Command failed", "error", err)
		}
		os.Exit(1)
	}
}

type reportedError struct{ error }

func (e reportedError) Unwrap() error { return e.error }

func run() error {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "http":
			args = args[1:]
		case "setup":
			return setup(args[1:])
		case "configure":
			return configure(args[1:])
		case "doctor":
			ctx, stop := contextForTunnel()
			defer stop()
			return runDoctor(ctx, args[1:], os.Stdout)
		case "names":
			return suggestNames(args[1:])
		case "service":
			return serviceCommand(args[1:])
		case "project":
			ctx, stop := contextForTunnel()
			defer stop()
			return projectCommand(ctx, args[1:])
		case "profile":
			return profileCommand(args[1:])
		case "update":
			return updateCommand(args[1:])
		}
	}
	flags := flag.NewFlagSet("tunnl", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tunnl [http] [flags] | tunnl setup [flags] | tunnl configure [flags] | tunnl doctor [flags] | tunnl names [--count N] | tunnl profile <command> | tunnl project <check|run> FILE | tunnl service render PROFILE | tunnl update [--version TAG]")
		flags.PrintDefaults()
	}
	port := flags.Int("port", 0, "local HTTP port to expose")
	targetValue := flags.String("to", "", "local HTTP URL to forward to")
	domain := flags.String("domain", "", "requested tunnl subdomain")
	hostHeader := flags.String("host-header", "", "Host header sent to the local service")
	var relay relayFlags
	relay.bind(flags)
	showVersion := flags.Bool("version", false, "print version information")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected argument to tunnl. Use --port PORT or --to URL, or run tunnl --help")
	}
	if *showVersion {
		fmt.Printf("tunnl %s (%s, %s)\n", version.Version, version.Commit, version.Date)
		return nil
	}
	saved, err := loadSettings()
	if err != nil {
		return err
	}
	if len(os.Args) == 1 && saved == (settings{}) && os.Getenv("TUNNL_TOKEN") == "" && setupTerminal() {
		return setup(nil)
	}
	explicit := explicitFlags(flags)
	if explicit["port"] && explicit["to"] {
		return errors.New("--port and --to cannot be used together")
	}
	config, stopLogging, err := relay.config(saved, explicit, 1)
	if err != nil {
		return err
	}
	defer stopLogging()
	if !explicit["domain"] {
		*domain = saved.Domain
	}
	config.Target, err = effectiveTarget(saved, explicit, *port, *targetValue)
	if err != nil {
		return err
	}
	config.Domain, config.HostHeader = *domain, *hostHeader
	ctx, stop := contextForTunnel()
	defer stop()
	return runSingleTunnel(ctx, config)
}

func runSingleTunnel(ctx context.Context, config tunnelConfig) error {
	start, err := prepareTunnel(config, "")
	if err != nil {
		return err
	}
	if err := start(ctx); err != nil {
		// Report through the tunnel's queue before shutdown. A synchronous
		// write from main could hang on an already full stderr pipe.
		config.Logger.Error("Command failed", "error", err)
		return reportedError{err}
	}
	return nil
}

func effectiveTarget(saved settings, explicit map[string]bool, port int, value string) (*url.URL, error) {
	if !explicit["port"] && !explicit["to"] {
		return targetURL(saved.Port, saved.Target)
	}
	return targetURL(port, value)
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
