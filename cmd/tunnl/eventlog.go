package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/term"
)

const levelReady = slog.LevelInfo + 1

type eventHandler struct {
	writer      io.Writer
	style       terminalStyle
	interactive bool
	level       slog.Level
	mu          *sync.Mutex
	attrs       []slog.Attr
	group       string
}

func newEventLogger(file *os.File, level slog.Level) *slog.Logger {
	return slog.New(&eventHandler{
		writer: file, style: terminalStyleFor(file), interactive: term.IsTerminal(int(file.Fd())),
		level: level, mu: &sync.Mutex{},
	})
}

func (h *eventHandler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level }

func (h *eventHandler) Handle(_ context.Context, record slog.Record) error {
	attrs := slices.Clone(h.attrs)
	record.Attrs(func(attr slog.Attr) bool {
		attrs = appendEventAttr(attrs, h.group, attr)
		return true
	})
	level, color := "INFO", "36"
	switch {
	case record.Level >= slog.LevelError:
		level, color = "ERROR", "1;31"
	case record.Level >= slog.LevelWarn:
		level, color = "WARN", "1;33"
	case record.Level == levelReady:
		level, color = "READY", "1;32"
	case record.Level < slog.LevelInfo:
		level, color = "DEBUG", "36"
	}
	layout := "2006-01-02T15:04:05.000Z07:00"
	if h.interactive {
		layout = "15:04:05"
	}
	timestamp := record.Time.Format(layout)
	level = fmt.Sprintf("%-5s", level)
	indent := strings.Repeat(" ", len(timestamp+"  "+level+"  "))
	var output strings.Builder
	fmt.Fprintf(&output, "%s  %s  ", timestamp, h.style.paint(level, color))
	for _, attr := range attrs {
		if attr.Key == "tunnel" {
			fmt.Fprintf(&output, "[%s] ", eventText(attr.Value.String()))
			break
		}
	}
	fmt.Fprintln(&output, eventText(record.Message))
	for _, attr := range attrs {
		name, value := attr.Key, attr.Value.String()
		var remaining string
		switch name {
		case "tunnel":
			continue
		case "public":
			name = "Public"
		case "target":
			name = "Target"
		case "error":
			name = "Reason"
			value, remaining, _ = strings.Cut(value, "\n")
		case "retry_in":
			name = "Retry in"
		}
		value = eventText(value)
		if attr.Key == "public" {
			value = h.style.paint(value, "36")
		}
		prefix := fmt.Sprintf("%s%-8s  ", indent, eventText(name))
		fmt.Fprintln(&output, prefix+value)
		if remaining != "" {
			continuation := strings.Repeat(" ", len(prefix))
			for line := range strings.SplitSeq(remaining, "\n") {
				fmt.Fprintln(&output, continuation+eventText(line))
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.writer, output.String())
	return err
}

func (h *eventHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = slices.Clone(h.attrs)
	for _, attr := range attrs {
		clone.attrs = appendEventAttr(clone.attrs, h.group, attr)
	}
	return &clone
}

func (h *eventHandler) WithGroup(name string) slog.Handler {
	clone := *h
	if name != "" {
		clone.group += name + "."
	}
	return &clone
}

func appendEventAttr(attrs []slog.Attr, group string, attr slog.Attr) []slog.Attr {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return attrs
	}
	if attr.Value.Kind() == slog.KindGroup {
		if attr.Key != "" {
			group += attr.Key + "."
		}
		for _, child := range attr.Value.Group() {
			attrs = appendEventAttr(attrs, group, child)
		}
		return attrs
	}
	attr.Key = group + attr.Key
	return append(attrs, attr)
}

func eventText(value string) string {
	if strings.IndexFunc(value, func(r rune) bool { return !unicode.IsGraphic(r) }) >= 0 {
		return strconv.QuoteToGraphic(value)
	}
	return value
}
