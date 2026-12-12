package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/client"
)

func TestVerboseRequestRows(t *testing.T) {
	var out bytes.Buffer
	handler := (&eventHandler{writer: &out, interactive: true, style: true, level: slog.LevelDebug, mu: &sync.Mutex{}}).
		WithAttrs([]slog.Attr{slog.String("tunnel", "shop/api")})
	for _, tt := range []struct {
		status int
		want   string
	}{
		{200, "\x1b[1;32m200\x1b[0m"},
		{301, "\x1b[36m301\x1b[0m"},
		{404, "\x1b[1;33m404\x1b[0m"},
		{501, "\x1b[1;31m501\x1b[0m"},
		{0, "\x1b[90mCANCELED\x1b[0m"},
	} {
		out.Reset()
		record := slog.NewRecord(time.Date(2026, 12, 12, 13, 4, 39, 0, time.UTC), slog.LevelDebug, "HTTP request", 0)
		record.Add("request", client.RequestLog{Method: "GET", Path: "/items", Status: tt.status, Duration: 28 * time.Millisecond})
		if err := handler.Handle(t.Context(), record); err != nil {
			t.Fatal(err)
		}
		want := "13:04:39  GET     [shop/api] /items" + strings.Repeat(" ", 22) + tt.want + "     28ms\n"
		if out.String() != want {
			t.Fatalf("got %q, want %q", out.String(), want)
		}
	}
}

func TestRequestRowRedirectionAndBounds(t *testing.T) {
	var out bytes.Buffer
	handler := &eventHandler{writer: &out, level: slog.LevelDebug, mu: &sync.Mutex{}}
	record := slog.NewRecord(time.Date(2026, 12, 12, 13, 4, 39, 0, time.UTC), slog.LevelDebug, "HTTP request", 0)
	record.Add("request", client.RequestLog{
		Method: "POST\nINJECT", Path: "/\x1b[31m" + strings.Repeat("a", 1000),
		Status: 502, Duration: 125 * time.Microsecond, LocalFailure: true,
	})
	if err := handler.Handle(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.HasPrefix(got, `2026-12-12T13:04:39.000Z  "POST\nINJECT"`) || strings.Count(got, "\n") != 1 ||
		strings.Contains(got, "\x1b") || len(got) > 220 || !strings.Contains(got, "...") ||
		!strings.Contains(got, "502    125µs  local service unavailable") {
		t.Fatalf("unexpected redirected request row: %q", got)
	}
}

func TestRequestLoggingRequiresVerbose(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		flags := relayFlags{server: "relay.test:443", token: "test", verbose: verbose}
		config, stopLogging, err := flags.config(settings{}, map[string]bool{"token": true}, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer stopLogging()
		if config.Logger.Enabled(t.Context(), slog.LevelDebug) != verbose {
			t.Fatalf("wrong debug logging level for verbose=%t", verbose)
		}
		for _, log := range []*slog.Logger{config.Logger, config.readyLogger} {
			if (log.Handler().(*eventHandler).queue != nil) != verbose {
				t.Fatalf("wrong output buffering for verbose=%t", verbose)
			}
		}
	}
}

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
