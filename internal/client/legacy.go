package client

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Hortlund/tunnl/internal/names"
)

// Earlier relays send this message for a name owned by a different token.
const legacyDomainTaken = "domain is already reserved by another token"

func (c *Client) legacyDomainPath() string {
	root, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	key := c.config.Server + "\x00" + c.config.Token + "\x00" + c.config.Target.String()
	if c.config.LegacyStateScope != "" {
		key += "\x00" + c.config.LegacyStateScope
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(root, "tunnl", "legacy-domains", fmt.Sprintf("%x", sum))
}

func loadLegacyDomain(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return normalizeLegacyDomain(string(data))
}

func (c *Client) loadPreviousDomain() string {
	root, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	key := c.config.Server + "|" + c.config.Target.String()
	sum := sha256.Sum256([]byte(key))
	directory := filepath.Join(root, "tunnl")
	data, err := os.ReadFile(filepath.Join(directory, "domains", fmt.Sprintf("%x.json", sum)))
	if err == nil {
		var saved struct {
			Key    string `json:"key"`
			Domain string `json:"domain"`
		}
		if json.Unmarshal(data, &saved) == nil && saved.Key == key {
			return normalizeLegacyDomain(saved.Domain)
		}
	}

	data, err = os.ReadFile(filepath.Join(directory, "state.json"))
	if err != nil {
		return ""
	}
	var saved struct {
		Domains map[string]string `json:"domains"`
	}
	if json.Unmarshal(data, &saved) != nil {
		return ""
	}
	return normalizeLegacyDomain(saved.Domains[key])
}

func normalizeLegacyDomain(value string) string {
	domain, err := names.Normalize(value)
	if err != nil || names.IsTemporary(domain) {
		return ""
	}
	return domain
}

func (c *Client) relayRejection(message string, migrating bool) error {
	if migrating && message == legacyDomainTaken {
		// The previous cache was not token-scoped. Skip it on the next attempt.
		c.legacyDomain.CompareAndSwap(nil, new(string))
		return fmt.Errorf("previous tunnel name is unavailable: %s", message)
	}
	return fmt.Errorf("%w: %s", ErrRejected, message)
}

func saveLegacyDomain(path, domain string) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".domain-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(domain)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
