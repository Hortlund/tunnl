package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/names"
	"golang.org/x/term"
)

const defaultRelay = "relay.tunnl.at:443"

type settings struct {
	Server string `json:"server,omitempty"`
	Token  string `json:"token,omitempty"`
	Port   int    `json:"port,omitempty"`
	Target string `json:"target,omitempty"`
	Domain string `json:"domain,omitempty"`
}

func (s settings) tokenForRelay(relay string) string {
	if relay == "" || relay != s.Server {
		return ""
	}
	return s.Token
}

func configure(args []string) error {
	flags := flag.NewFlagSet("tunnl configure", flag.ContinueOnError)
	server := flags.String("server", "", "relay address including port")
	port := flags.Int("port", 0, "default local HTTP port (0 clears the saved target)")
	target := flags.String("to", "", "default local HTTP URL (empty clears the saved target)")
	domain := flags.String("domain", "", "default named subdomain (empty for a random name)")
	tokenFromInput := flags.Bool("token-stdin", false, "read the new client token from standard input")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments to tunnl configure")
	}
	config, err := loadSettings()
	if err != nil {
		return err
	}
	explicit := explicitFlags(flags)
	previousRelay := config.Server
	if explicit["server"] {
		config.Server = strings.TrimSpace(*server)
	} else if config.Server == "" {
		config.Server = envOr("TUNNL_SERVER", defaultRelay)
	}
	if err := client.ValidateRelayAddress(config.Server); err != nil {
		return err
	}
	if explicit["port"] && explicit["to"] {
		return errors.New("--port and --to cannot be used together")
	}
	if explicit["port"] || explicit["to"] {
		config.Port, config.Target = *port, *target
	}
	if config.Port != 0 || config.Target != "" {
		if _, err := targetURL(config.Port, config.Target); err != nil {
			return err
		}
	}
	if explicit["domain"] {
		config.Domain = strings.TrimSpace(*domain)
		if config.Domain != "" {
			config.Domain, err = names.Normalize(config.Domain)
			if err != nil {
				return err
			}
		}
	}
	changedRelay := previousRelay != "" && previousRelay != config.Server
	if config.Server != previousRelay {
		config.Token = ""
	}
	if config.Token == "" && !changedRelay {
		config.Token = os.Getenv("TUNNL_TOKEN")
	}
	token, err := readToken(*tokenFromInput, config.Token != "")
	if err != nil {
		return err
	}
	if token != "" {
		config.Token = token
	}
	if config.Token == "" {
		if changedRelay {
			return errors.New("enter the client token for the new relay or use --token-stdin")
		}
		return errors.New("enter a client token, set TUNNL_TOKEN, or use --token-stdin")
	}

	path, err := settingsPath()
	if err != nil {
		return err
	}
	if err := writeConfig(path, config); err != nil {
		return fmt.Errorf("save client settings: %w", err)
	}
	fmt.Println("Saved tunnl client configuration.")
	if config.Port != 0 || config.Target != "" {
		fmt.Println("Run tunnl doctor to check your app and relay before sharing.")
	} else {
		fmt.Println("Run tunnl doctor --port 3001 with your app's port before sharing.")
	}
	return nil
}

func readToken(fromInput, hasToken bool) (string, error) {
	if fromInput {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if strings.TrimSpace(line) == "" {
			return "", errors.New("no client token received on standard input")
		}
		return strings.TrimSpace(line), nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", nil
	}
	if hasToken {
		fmt.Fprint(os.Stderr, "Tunnl client token (Enter to keep current): ")
	} else {
		fmt.Fprint(os.Stderr, "Tunnl client token: ")
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return strings.TrimSpace(string(value)), err
}

func explicitFlags(flags *flag.FlagSet) map[string]bool {
	explicit := make(map[string]bool)
	flags.Visit(func(option *flag.Flag) { explicit[option.Name] = true })
	return explicit
}

func settingsPath() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "tunnl", "config.json"), nil
}

func loadSettings() (settings, error) {
	var config settings
	path, err := settingsPath()
	if err != nil {
		// One-off flag and environment configuration also works on hosts without a user config directory.
		return config, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return config, nil
	}
	if err != nil {
		return config, fmt.Errorf("read client settings: %w", err)
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return settings{}, fmt.Errorf("parse client settings at %s: %w", path, err)
	}
	return config, nil
}

func writeConfig(path string, config any) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encodeErr := json.NewEncoder(file).Encode(config)
	closeErr := file.Close()
	if err := errors.Join(encodeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
