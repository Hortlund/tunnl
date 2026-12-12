//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/term"
)

func isBrokenPipe(err error) bool {
	return errors.Is(err, syscall.EPIPE)
}

func terminalSupportsColor(file *os.File) bool {
	return os.Getenv("TERM") != "" && term.IsTerminal(int(file.Fd()))
}
