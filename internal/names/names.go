package names

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"unicode"
)

var reserved = map[string]struct{}{
	"admin": {}, "api": {}, "relay": {}, "status": {}, "tcp": {}, "www": {},
}

// BaseDomain normalizes a DNS hostname used to construct wildcard and relay names.
func BaseDomain(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || len(value) > 189 || net.ParseIP(value) != nil {
		return "", errors.New("base domain must be a DNS hostname such as tunnel.example.com")
	}
	for _, label := range strings.Split(value, ".") {
		if !validLabel(label, false) {
			return "", errors.New("base domain labels may contain letters, numbers, and interior hyphens")
		}
	}
	return value, nil
}

// ValidListenHost checks syntax without resolving DNS or checking interface availability.
func ValidListenHost(host string) bool {
	if host == "" {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return !strings.ContainsFunc(host, unicode.IsSpace) && !strings.ContainsFunc(host, unicode.IsControl)
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !validLabel(label, true) {
			return false
		}
	}
	return true
}

func validLabel(label string, allowUnderscore bool) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, char := range label {
		if allowUnderscore && char == '_' {
			continue
		}
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

func Normalize(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 3 || len(value) > 63 {
		return "", errors.New("domain must contain between 3 and 63 characters")
	}
	if _, found := reserved[value]; found {
		return "", errors.New("domain is reserved")
	}
	if value[0] == '-' || value[len(value)-1] == '-' {
		return "", errors.New("domain cannot begin or end with a hyphen")
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return "", errors.New("domain may only contain lowercase letters, numbers, and hyphens")
		}
	}
	return value, nil
}
