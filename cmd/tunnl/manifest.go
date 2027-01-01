package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// A project file describes only the local services. It cannot change the
// trusted relay, choose a token, or disable certificate verification.
type projectFile struct {
	Version int `json:"version"`
	Tunnels []struct {
		Name       string `json:"name"`
		Target     string `json:"target,omitempty"`
		Port       int    `json:"port,omitempty"`
		Domain     string `json:"domain,omitempty"`
		HostHeader string `json:"host_header,omitempty"`
	} `json:"tunnels"`
}

func loadProject(path string) ([]profileTunnel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, errors.New("project file exceeds 1 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var file projectFile
	if err := dec.Decode(&file); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid project JSON or unsupported field")
	}
	if file.Version != 1 || len(file.Tunnels) == 0 || len(file.Tunnels) > 64 {
		return nil, errors.New("expected project version 1 and 1–64 tunnels")
	}
	seen := make(map[string]bool)
	group := make([]profileTunnel, 0, len(file.Tunnels))
	for i, item := range file.Tunnels {
		if !profileNamePattern.MatchString(item.Name) || seen[item.Name] {
			return nil, fmt.Errorf("invalid or duplicate tunnel name at entry %d", i+1)
		}
		seen[item.Name] = true
		target, err := targetURL(item.Port, item.Target)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", item.Name, err)
		}
		entry := profileTunnel{name: item.Name, Target: target.String(), Domain: item.Domain, HostHeader: item.HostHeader}
		if err := entry.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", item.Name, err)
		}
		group = append(group, entry)
	}
	return group, validateProfileDomains("project", group)
}

func projectCommand(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println("Usage: tunnl project <check|run> FILE [relay flags]")
		return nil
	}
	if len(args) < 2 || (args[0] != "run" && args[0] != "check") {
		return errors.New("use tunnl project check FILE or tunnl project run FILE")
	}
	run := args[0] == "run"
	flags := flag.NewFlagSet("tunnl project "+args[0], flag.ContinueOnError)
	var relay relayFlags
	if run {
		relay.bind(flags)
	}
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected project argument")
	}
	group, err := loadProject(args[1])
	if err != nil {
		return err
	}
	if !run {
		printProfile(group)
		return nil
	}
	saved, err := loadSettings()
	if err != nil {
		return err
	}
	cfg, stop, err := relay.config(saved, explicitFlags(flags), len(group))
	if err != nil {
		return err
	}
	defer stop()
	return startProfile(ctx, cfg, "project", group)
}
