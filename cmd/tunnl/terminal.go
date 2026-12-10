package main

import "os"

type terminalStyle bool

func terminalStyleFor(file *os.File) terminalStyle {
	return terminalStyle(os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && terminalSupportsColor(file))
}

func (style terminalStyle) paint(text, ansi string) string {
	if !style {
		return text
	}
	return "\x1b[" + ansi + "m" + text + "\x1b[0m"
}
