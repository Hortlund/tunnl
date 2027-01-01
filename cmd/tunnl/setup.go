package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/Hortlund/tunnl/internal/names"
	"golang.org/x/term"
)

const setupHelp = `Usage: tunnl setup [--server HOST:PORT] [--port PORT] [--domain NAME]

Set up a local HTTP app in a terminal. Enter your client token at the hidden
prompt. Review the settings before saving. Setup checks the app and relay
without sending your token, then offers to start sharing.

For scripts, use tunnl configure --server HOST:PORT --port PORT --token-stdin.`

func setupTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}

type wizard struct {
	in     *bufio.Reader
	out    io.Writer
	secret func(bool) (string, error)
}

func setup(args []string) error {
	flags := flag.NewFlagSet("tunnl setup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var defaults settings
	flags.StringVar(&defaults.Server, "server", "", "")
	flags.IntVar(&defaults.Port, "port", 0, "")
	flags.StringVar(&defaults.Domain, "domain", "", "")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(setupHelp)
		return nil
	} else if err != nil || flags.NArg() != 0 {
		return errors.New("invalid setup options. Run tunnl setup --help and enter the token only at the hidden prompt")
	}
	if !setupTerminal() {
		return errors.New("tunnl setup needs an interactive terminal. For scripts, pipe a token to tunnl configure --server HOST:PORT --port PORT --token-stdin")
	}
	saved, err := loadSettings()
	if err != nil {
		return err
	}
	w := wizard{in: bufio.NewReader(os.Stdin), out: os.Stderr, secret: func(keep bool) (string, error) { return readToken(false, keep) }}
	return w.run(saved, defaults, explicitFlags(flags))
}

func (w wizard) ask(question string) (string, error) {
	fmt.Fprint(w.out, question)
	line, err := w.in.ReadString('\n')
	if err != nil {
		return "", errors.New("setup interrupted")
	}
	return strings.TrimSpace(line), nil
}

func (w wizard) yes(question string) (bool, error) {
	for {
		v, err := w.ask(question + " [y/N] ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(v) {
		case "y", "yes":
			return true, nil
		case "", "n", "no":
			return false, nil
		}
		fmt.Fprintln(w.out, "Enter y or n.")
	}
}

func validRelay(s string) bool {
	host, port, err := net.SplitHostPort(s)
	n, e := strconv.ParseUint(port, 10, 16)
	return err == nil && host != "" && names.ValidListenHost(host) && e == nil && n > 0
}

func (w wizard) collect(saved, c settings, flags map[string]bool) (settings, error) {
	fmt.Fprintln(w.out, "Set up tunnl\nStart your local HTTP app first. You can cancel with Ctrl+C.")
	defaultServer := envOr("TUNNL_SERVER", saved.Server)
	if defaultServer == "" {
		defaultServer = defaultRelay
	}
	if !flags["server"] && !validRelay(defaultServer) {
		return c, errors.New("invalid relay setting. Check TUNNL_SERVER and the server in tunnl/config.json")
	}
	for {
		if !flags["server"] {
			value, err := w.ask("Relay host and port [" + defaultServer + "]: ")
			if err != nil {
				return c, err
			}
			c.Server = defaultServer
			if value != "" {
				c.Server = value
			}
		}
		if validRelay(c.Server) {
			break
		}
		err := errors.New("use a hostname and numeric port, for example relay.example.org:443")
		if flags["server"] {
			return c, err
		}
		fmt.Fprintln(w.out, err)
	}
	if saved.Target != "" {
		fmt.Fprintln(w.out, "Saving will replace your custom target URL with a localhost port. Use tunnl configure to keep the URL.")
	}
	port := saved.Port
	if port < 1 || port > 65535 {
		port = 3001
	}
	for {
		if !flags["port"] {
			value, err := w.ask(fmt.Sprintf("Local HTTP port [%d]: ", port))
			if err != nil {
				return c, err
			}
			c.Port = port
			if value != "" {
				c.Port, _ = strconv.Atoi(value)
			}
		}
		if c.Port > 0 && c.Port <= 65535 {
			break
		}
		err := errors.New("enter the port your app listens on, from 1 to 65535")
		if flags["port"] {
			return c, err
		}
		fmt.Fprintln(w.out, err)
	}
	for {
		if !flags["domain"] {
			label := "Tunnel name [Enter for a temporary URL]: "
			if saved.Domain != "" {
				label = "Tunnel name [Enter to keep " + eventText(saved.Domain) + ", - for temporary]: "
			}
			value, err := w.ask(label)
			if err != nil {
				return c, err
			}
			c.Domain = value
			if value == "" {
				c.Domain = saved.Domain
			}
			if value == "-" {
				c.Domain = ""
			}
		}
		if c.Domain == "" {
			break
		}
		d, err := names.Normalize(c.Domain)
		if err == nil && !names.IsTemporary(d) {
			c.Domain = d
			break
		}
		err = errors.New("choose an available name with 3–63 letters, digits or interior hyphens, or use a temporary URL")
		if flags["domain"] {
			return c, err
		}
		fmt.Fprintln(w.out, err)
	}
	if v := os.Getenv("TUNNL_SERVER"); v != "" && v != c.Server {
		return c, errors.New("TUNNL_SERVER would override this relay. Clear it and run tunnl setup again")
	}
	c.Token = saved.tokenForRelay(c.Server)
	fmt.Fprintf(w.out, "Use a client token for %s from your account or the relay operator.\n", c.Server)
	for {
		value, err := w.secret(c.Token != "")
		if err != nil {
			return c, errors.New("could not read the client token. Retry in an interactive terminal")
		}
		if strings.TrimSpace(value) != "" {
			c.Token = strings.TrimSpace(value)
		}
		if c.Token != "" {
			break
		}
		fmt.Fprintln(w.out, "A client token is required for this relay.")
	}
	if token := os.Getenv("TUNNL_TOKEN"); token != "" && token != c.Token {
		return c, errors.New("TUNNL_TOKEN would override this token. Clear it and run tunnl setup again")
	}
	return c, nil
}

func (w wizard) run(saved, defaults settings, flags map[string]bool) error {
	c, err := w.collect(saved, defaults, flags)
	if err != nil {
		return err
	}
	name := c.Domain
	if name == "" {
		name = "temporary URL (random name)"
	}
	fmt.Fprintf(w.out, "\nRelay   %s\nApp     http://127.0.0.1:%d\nName    %s\n", c.Server, c.Port, name)
	save, err := w.yes("Save these defaults and the token to your user configuration?")
	if err != nil {
		return err
	}
	if !save {
		fmt.Fprintln(w.out, "No changes saved.")
		return nil
	}
	path, err := settingsPath()
	if err != nil {
		return err
	}
	if err := writeConfig(path, c); err != nil {
		return fmt.Errorf("save settings: %w. Check write access to your user configuration directory", err)
	}
	fmt.Fprintln(w.out, "Saved. Checking connectivity without sharing your app.")
	if err := setupCheck(w.out); err != nil {
		return err
	}
	fmt.Fprintln(w.out, "Sharing makes your app reachable over the internet. Check access rules before sharing sensitive data.")
	share, err := w.yes("Start sharing now?")
	if err != nil {
		return err
	}
	if !share {
		fmt.Fprintln(w.out, "No tunnel started. Run tunnl when ready.")
		return nil
	}
	return setupShare(c)
}

// Restore ordinary Ctrl+C handling before reading another terminal prompt.
func setupCheck(out io.Writer) error {
	ctx, cancel := contextForTunnel()
	defer cancel()
	return runDoctor(ctx, nil, out)
}

func setupShare(c settings) error {
	var r relayFlags
	r.bindConnection(flag.NewFlagSet("tunnl setup", flag.ContinueOnError))
	cfg, stop, err := r.config(c, nil, 1)
	if err != nil {
		return err
	}
	defer stop()
	cfg.Target, err = targetURL(c.Port, "")
	if err != nil {
		return err
	}
	cfg.Domain = c.Domain
	ctx, cancel := contextForTunnel()
	defer cancel()
	return runSingleTunnel(ctx, cfg)
}
