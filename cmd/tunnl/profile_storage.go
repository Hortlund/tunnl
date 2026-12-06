package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func profilesDirectory() (string, error) {
	path, err := settingsPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(path), "profiles"), nil
}

func profileDirectory(profile string) (string, error) {
	if !profileNamePattern.MatchString(profile) {
		return "", fmt.Errorf("invalid profile name %q: use 1–63 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit", profile)
	}
	root, err := profilesDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "profile-"+profile), nil
}

func profileTunnelPath(profile, tunnel string) (string, error) {
	if !profileNamePattern.MatchString(tunnel) {
		return "", fmt.Errorf("invalid tunnel name %q: use 1–63 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit", tunnel)
	}
	directory, err := profileDirectory(profile)
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "tunnel-"+tunnel+".json"), nil
}

func profileTunnelNames(directory string) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		file, found := strings.CutPrefix(entry.Name(), "tunnel-")
		name, jsonFile := strings.CutSuffix(file, ".json")
		if found && jsonFile && entry.Type().IsRegular() && profileNamePattern.MatchString(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func loadProfile(profile, only string) ([]profileTunnel, error) {
	directory, err := profileDirectory(profile)
	if err != nil {
		return nil, err
	}
	names := []string{only}
	if only == "" {
		names, err = profileTunnelNames(directory)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read profile %q: %w", profile, err)
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("no saved tunnels in profile %q", profile)
		}
	}
	tunnels := make([]profileTunnel, 0, len(names))
	for _, name := range names {
		path, err := profileTunnelPath(profile, name)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read tunnel %q in profile %q: %w", name, profile, err)
		}
		tunnel := profileTunnel{name: name}
		if err := json.Unmarshal(data, &tunnel); err != nil {
			return nil, fmt.Errorf("parse tunnel %q in profile %q: %w", name, profile, err)
		}
		if err := tunnel.validate(); err != nil {
			return nil, fmt.Errorf("invalid tunnel %q in profile %q: %w", name, profile, err)
		}
		tunnels = append(tunnels, tunnel)
	}
	return tunnels, nil
}

func listProfiles() error {
	root, err := profilesDirectory()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("list profiles: %w", err)
	}
	foundProfile := false
	for _, entry := range entries {
		name, found := strings.CutPrefix(entry.Name(), "profile-")
		if !found || !entry.IsDir() || !profileNamePattern.MatchString(name) {
			continue
		}
		tunnels, err := profileTunnelNames(filepath.Join(root, entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("list tunnels in profile %q: %w", name, err)
		}
		if len(tunnels) > 0 {
			fmt.Printf("%s\t%s\n", name, strings.Join(tunnels, ", "))
			foundProfile = true
		}
	}
	if !foundProfile {
		fmt.Println("No saved profiles. Use tunnl profile set to save a tunnel.")
	}
	return nil
}

func removeProfile(args []string) error {
	profile := args[0]
	if len(args) == 2 {
		tunnel := args[1]
		path, err := profileTunnelPath(profile, tunnel)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove tunnel %q from profile %q: %w", tunnel, profile, err)
		}
		fmt.Printf("Removed %s/%s\n", profile, tunnel)
		return nil
	}
	directory, err := profileDirectory(profile)
	if err != nil {
		return err
	}
	// Move the entire profile aside before deleting its files so a concurrent save can recreate it safely.
	trash, err := os.MkdirTemp(filepath.Dir(directory), ".removed-")
	if err != nil {
		return fmt.Errorf("remove profile %q: %w", profile, err)
	}
	defer os.RemoveAll(trash)
	if err := os.Rename(directory, filepath.Join(trash, "profile")); err != nil {
		return fmt.Errorf("remove profile %q: %w", profile, err)
	}
	fmt.Printf("Removed profile %s\n", profile)
	return nil
}
