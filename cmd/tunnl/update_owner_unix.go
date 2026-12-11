//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// Only offer to execute the installer's default binary as root when the
// resolved path and all its parents are controlled by root.
func protectedClient(path string) bool {
	if path != "/usr/local/bin/tunnl" {
		return false
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return false
		}
		if (current == path && !info.Mode().IsRegular()) || (current != path && !info.IsDir()) {
			return false
		}
		if current == "/" {
			return true
		}
	}
}

func interactiveUpdate(isTerminal func(int) bool) bool {
	return isTerminal(int(os.Stdin.Fd())) &&
		isTerminal(int(os.Stdout.Fd())) &&
		isTerminal(int(os.Stderr.Fd()))
}

func retryProtectedUpdate(executable string, installed os.FileInfo, requestedTag, installTag string) error {
	if os.Geteuid() == 0 || !protectedClient(executable) {
		return fmt.Errorf("%w: installing tunnl %s requires write access to %s", os.ErrPermission, installTag, filepath.Dir(executable))
	}
	if err := checkInstalledClient(executable, installed); err != nil {
		return err
	}
	// Recheck latest as the privileged process. Only pin a version when the
	// user explicitly requested one, so another update cannot cause a downgrade.
	args := []string{"sudo", "--", executable, "update"}
	if requestedTag != "" {
		args = append(args, "--version", requestedTag)
	}
	if !interactiveUpdate(term.IsTerminal) {
		return fmt.Errorf("installing tunnl %s requires administrator access. Run %s", installTag, strings.Join(args, " "))
	}
	fmt.Fprintf(os.Stderr, "Installing tunnl %s in /usr/local/bin requires administrator access. Running %s\n", installTag, strings.Join(args, " "))
	return fmt.Errorf("could not run /usr/bin/sudo: %w", syscall.Exec("/usr/bin/sudo", args, os.Environ()))
}

func sameExecutableOwner(a, b os.FileInfo) bool {
	left, right := a.Sys().(*syscall.Stat_t), b.Sys().(*syscall.Stat_t)
	return left.Uid == right.Uid && left.Gid == right.Gid
}

func preserveExecutableOwnership(staged *os.File, installed os.FileInfo) error {
	info, err := staged.Stat()
	if err != nil {
		return err
	}
	if sameExecutableOwner(installed, info) {
		return nil
	}
	previous := installed.Sys().(*syscall.Stat_t)
	return staged.Chown(int(previous.Uid), int(previous.Gid))
}
