//go:build !windows

package main

import (
	"os"

	"golang.org/x/term"
)

func terminalSupportsColor(file *os.File) bool {
	return os.Getenv("TERM") != "" && term.IsTerminal(int(file.Fd()))
}
