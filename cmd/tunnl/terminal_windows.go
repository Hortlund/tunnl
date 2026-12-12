package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func isBrokenPipe(err error) bool {
	return errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_NO_DATA)
}

func terminalSupportsColor(file *os.File) bool {
	const enableVirtualTerminalProcessing = 0x4
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(file.Fd()), &mode) == nil && mode&enableVirtualTerminalProcessing != 0
}
