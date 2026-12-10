package main

import (
	"os"
	"syscall"
)

func terminalSupportsColor(file *os.File) bool {
	const enableVirtualTerminalProcessing = 0x4
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(file.Fd()), &mode) == nil && mode&enableVirtualTerminalProcessing != 0
}
