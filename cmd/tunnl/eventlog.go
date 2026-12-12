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
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/Hortlund/tunnl/internal/client"
)

const levelReady = slog.LevelInfo + 1

type eventHandler struct {
	writer      io.Writer
	queue       *eventQueue
	style       terminalStyle
	interactive bool
	level       slog.Level
	mu          *sync.Mutex
	attrs       []slog.Attr
	group       string
}

func newEventLogger(file *os.File, level slog.Level) *slog.Logger {
	return slog.New(newEventHandler(file, level))
}

func newEventHandler(file *os.File, level slog.Level) *eventHandler {
	return &eventHandler{
		writer: file, style: terminalStyleFor(file), interactive: term.IsTerminal(int(file.Fd())),
		level: level, mu: &sync.Mutex{},
	}
}

func (h *eventHandler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level }

func (h *eventHandler) Handle(_ context.Context, record slog.Record) error {
	attrs := slices.Clone(h.attrs)
	record.Attrs(func(attr slog.Attr) bool {
		attrs = appendEventAttr(attrs, h.group, attr)
		return true
	})
	layout := "2006-01-02T15:04:05.000Z07:00"
	if h.interactive {
		layout = "15:04:05"
	}
	timestamp := record.Time.Format(layout)
	var label string
	for _, attr := range attrs {
		if attr.Key == "tunnel" {
			label = "[" + eventText(attr.Value.String()) + "] "
		}
		if attr.Key == "request" {
			if entry, ok := attr.Value.Any().(client.RequestLog); ok {
				return h.write(h.requestLine(timestamp, label, entry), record.Level)
			}
		}
	}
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
	level = fmt.Sprintf("%-5s", level)
	indent := strings.Repeat(" ", len(timestamp+"  "+level+"  "))
	var output strings.Builder
	fmt.Fprintf(&output, "%s  %s  %s", timestamp, h.style.paint(level, color), label)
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
		case "access":
			name = "Access"
		case "next":
			name = "Next"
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
	return h.write(output.String(), record.Level)
}

func (h *eventHandler) write(line string, level slog.Level) error {
	if h.queue != nil {
		h.queue.enqueue(line, level)
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.writer, line)
	return err
}

func (h *eventHandler) requestLine(timestamp, label string, entry client.RequestLog) string {
	status, color := strconv.Itoa(entry.Status), "1;32"
	switch {
	case entry.Status == 0:
		status, color = "CANCELED", "90"
	case entry.Status >= 500:
		color = "1;31"
	case entry.Status >= 400:
		color = "1;33"
	case entry.Status >= 300:
		color = "36"
	}
	duration := entry.Duration.Round(time.Millisecond).String()
	if entry.Duration < time.Millisecond {
		duration = max(time.Microsecond, entry.Duration.Round(time.Microsecond)).String()
	}
	suffix := ""
	if entry.LocalFailure {
		suffix = "  local service unavailable"
	}
	return fmt.Sprintf("%s  %-7s %s%-26s  %s  %7s%s\n", timestamp,
		requestField(entry.Method, 16), label, requestField(entry.Path, 96),
		h.style.paint(status, color), duration, suffix)
}

// Both fields come from the visitor. Keep each request on a single bounded line.
func requestField(value string, limit int) string {
	if len(value) > limit {
		value = value[:limit-3] + "..."
	}
	return eventText(value)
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
