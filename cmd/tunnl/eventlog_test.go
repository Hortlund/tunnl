package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEventLogFormatsTunnelAndDetails(t *testing.T) {
	var output bytes.Buffer
	handler := (&eventHandler{writer: &output, interactive: true, level: slog.LevelInfo, mu: &sync.Mutex{}}).
		WithAttrs([]slog.Attr{slog.String("tunnel", "checkout/api")})
	record := slog.NewRecord(time.Date(2026, 12, 10, 12, 4, 17, 0, time.UTC), levelReady, "Connected", 0)
	record.Add("public", "https://checkout-api.example.test", "target", "http://127.0.0.1:8080")
	if err := handler.Handle(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	slog.New(handler).Debug("Hidden by default")
	want := "12:04:17  READY  [checkout/api] Connected\n" +
		"                 Public    https://checkout-api.example.test\n" +
		"                 Target    http://127.0.0.1:8080\n"
	if got := output.String(); got != want {
		t.Fatalf("event output = %q, want %q", got, want)
	}
}

func TestEventLogUsesFullTimestampsWhenRedirected(t *testing.T) {
	var output bytes.Buffer
	handler := &eventHandler{writer: &output, level: slog.LevelInfo, mu: &sync.Mutex{}}
	timestamp := time.Date(2026, 12, 10, 23, 59, 59, 123_000_000, time.FixedZone("CET", 3600))
	for _, offset := range []time.Duration{0, time.Second} {
		record := slog.NewRecord(timestamp.Add(offset), slog.LevelWarn, "Reconnecting", 0)
		if err := handler.Handle(t.Context(), record); err != nil {
			t.Fatal(err)
		}
	}
	want := "2026-12-10T23:59:59.123+01:00  WARN   Reconnecting\n" +
		"2026-12-11T00:00:00.123+01:00  WARN   Reconnecting\n"
	if got := output.String(); got != want {
		t.Fatalf("event output = %q, want %q", got, want)
	}
}

func TestEventLogKeepsProfileUsageOnSeparateLines(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(&eventHandler{writer: &output, interactive: true, level: slog.LevelInfo, mu: &sync.Mutex{}})
	err := profileCommand([]string{"typo"})
	if err == nil {
		t.Fatal("expected profile command to reject an unknown subcommand")
	}
	logger.Error("Command failed", "error", err)
	_, details, _ := strings.Cut(output.String(), "\n")
	want := "                 Reason    " + strings.ReplaceAll(profileUsage, "\n", "\n                           ") + "\n"
	if details != want {
		t.Fatalf("usage output = %q, want %q", details, want)
	}
}

func TestEventLogColorsWarningsAndEscapesControlCharacters(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(&eventHandler{writer: &output, style: true, interactive: true, level: slog.LevelDebug, mu: &sync.Mutex{}})
	logger.Warn("Local service request failed", "error", errors.New("connection refused\n\x1b[31m"))
	if got := output.String(); !strings.Contains(got, "\x1b[1;33mWARN \x1b[0m") ||
		!strings.Contains(got, "Reason    connection refused\n                           \"\\x1b[31m\"\n") || strings.Contains(got, "\x1b[31m") {
		t.Fatalf("warning output = %q", got)
	}
}
