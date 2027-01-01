package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"strings"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/names"
	"golang.org/x/net/http/httpguts"
)

const profileUsage = `Usage:
  tunnl profile set <profile> <tunnel> (--port PORT | --to URL) [--domain NAME] [--host-header HOST]
  tunnl profile list
  tunnl profile show <profile>
  tunnl profile run <profile> [<tunnel>] [relay flags]
  tunnl profile remove <profile> [<tunnel>]`

var profileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func profileCommand(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(profileUsage)
		return nil
	}
	switch args[0] {
	case "set":
		return setProfileTunnel(args[1:])
	case "list":
		if len(args) == 1 {
			return listProfiles()
		}
	case "show":
		if len(args) == 2 {
			return showProfile(args[1])
		}
	case "run":
		ctx, stop := contextForTunnel()
		defer stop()
		return runProfile(ctx, args[1:])
	case "remove":
		if len(args) == 2 || len(args) == 3 {
			return removeProfile(args[1:])
		}
	}
	return errors.New(profileUsage)
}

func setProfileTunnel(args []string) error {
	flags := flag.NewFlagSet("tunnl profile set", flag.ContinueOnError)
	port := flags.Int("port", 0, "local HTTP port to expose")
	targetValue := flags.String("to", "", "local HTTP URL to forward to")
	domain := flags.String("domain", "", "requested tunnl subdomain (empty for a random name)")
	hostHeader := flags.String("host-header", "", "Host header sent to the local service")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tunnl profile set <profile> <tunnel> [flags]")
		flags.PrintDefaults()
	}
	if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
		flags.Usage()
		return nil
	}
	if len(args) < 2 {
		return errors.New("usage: tunnl profile set <profile> <tunnel> (--port PORT | --to URL) [--domain NAME] [--host-header HOST]")
	}
	profile, tunnel := args[0], args[1]
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	explicit := explicitFlags(flags)
	if explicit["port"] && explicit["to"] {
		return errors.New("--port and --to cannot be used together")
	}
	target, err := targetURL(*port, *targetValue)
	if err != nil {
		return err
	}
	saved := profileTunnel{Target: target.String(), Domain: *domain, HostHeader: *hostHeader}
	if err := saved.validate(); err != nil {
		return err
	}
	path, err := profileTunnelPath(profile, tunnel)
	if err != nil {
		return err
	}
	if err := writeConfig(path, saved); err != nil {
		return fmt.Errorf("save tunnel %q in profile %q: %w", tunnel, profile, err)
	}
	fmt.Printf("Saved %s/%s\n", profile, tunnel)
	return nil
}

func showProfile(profile string) error {
	tunnels, err := loadProfile(profile, "")
	if err != nil {
		return err
	}
	printProfile(tunnels)
	return nil
}

func printProfile(tunnels []profileTunnel) {
	for _, tunnel := range tunnels {
		domain := tunnel.Domain
		if domain == "" {
			domain = "(random)"
		}
		fmt.Printf("%s\t%s\t%s", tunnel.name, client.DisplayTarget(tunnel.Target), domain)
		if tunnel.HostHeader != "" {
			fmt.Printf("\tHost: %s", tunnel.HostHeader)
		}
		fmt.Println()
	}
}

func runProfile(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("tunnl profile run", flag.ContinueOnError)
	var relay relayFlags
	relay.bind(flags)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tunnl profile run <profile> [<tunnel>] [relay flags]")
		flags.PrintDefaults()
	}
	if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
		flags.Usage()
		return nil
	}
	if len(args) == 0 {
		return errors.New("usage: tunnl profile run <profile> [<tunnel>] [relay flags]")
	}
	name, only := args[0], ""
	args = args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		if args[0] == "" {
			return errors.New("tunnel name cannot be empty")
		}
		only, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	tunnels, err := loadProfile(name, only)
	if err != nil {
		return err
	}
	saved, err := loadSettings()
	if err != nil {
		return err
	}
	config, stopLogging, err := relay.config(saved, explicitFlags(flags), len(tunnels))
	if err != nil {
		return err
	}
	defer stopLogging()
	return startProfile(ctx, config, name, tunnels)
}

func validateProfileDomains(profile string, tunnels []profileTunnel) error {
	domains := make(map[string]string)
	for _, tunnel := range tunnels {
		label := profile + "/" + tunnel.name
		if tunnel.Domain != "" {
			if previous, exists := domains[tunnel.Domain]; exists {
				return fmt.Errorf("%s and %s both request subdomain %q", previous, label, tunnel.Domain)
			}
			domains[tunnel.Domain] = label
		}
	}
	return nil
}

func startProfile(ctx context.Context, config tunnelConfig, profile string, tunnels []profileTunnel) error {
	if err := validateProfileDomains(profile, tunnels); err != nil {
		return err
	}
	starters := make(map[string]func(context.Context) error, len(tunnels))
	for _, tunnel := range tunnels {
		label := profile + "/" + tunnel.name
		single := config
		var err error
		single.Target, err = targetURL(0, tunnel.Target)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		single.Domain, single.HostHeader, single.LegacyStateScope = tunnel.Domain, tunnel.HostHeader, label
		start, err := prepareTunnel(single, label)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		starters[label] = start
	}

	results := make(chan error, len(starters))
	for label, start := range starters {
		go func() {
			err := start(ctx)
			if err != nil {
				config.Logger.With("tunnel", label).Error("Tunnel stopped", "error", err)
				err = fmt.Errorf("%s: %w", label, err)
			}
			results <- err
		}()
	}
	var failures []error
	for range starters {
		if err := <-results; err != nil {
			failures = append(failures, err)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return reportedError{err}
	}
	return nil
}

type profileTunnel struct {
	name       string
	Target     string `json:"target"`
	Domain     string `json:"domain,omitempty"`
	HostHeader string `json:"host_header,omitempty"`
}

func (t *profileTunnel) validate() error {
	if t.HostHeader != "" && !httpguts.ValidHostHeader(t.HostHeader) {
		return errors.New("invalid Host header")
	}
	if _, err := targetURL(0, t.Target); err != nil {
		return err
	}
	if t.Domain != "" {
		domain, err := names.Normalize(t.Domain)
		if err != nil {
			return err
		}
		if names.IsTemporary(domain) {
			return errors.New("temporary subdomains cannot be requested by name")
		}
		t.Domain = domain
	}
	return nil
}
