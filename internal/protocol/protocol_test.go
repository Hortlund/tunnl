package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestControlReaderKeepsConsecutiveFrames(t *testing.T) {
	var stream bytes.Buffer
	encoder := json.NewEncoder(&stream)
	if err := encoder.Encode(Hello{Version: Version, Mode: "http", Token: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Encode(Control{Type: "ping"}); err != nil {
		t.Fatal(err)
	}
	decoder := NewControlReader(&stream)
	var hello Hello
	if err := decoder.Decode(&hello); err != nil || hello.Version != Version {
		t.Fatalf("hello = %#v, error = %v", hello, err)
	}
	var control Control
	if err := decoder.Decode(&control); err != nil || control.Type != "ping" {
		t.Fatalf("control = %#v, error = %v", control, err)
	}
}

func TestControlReaderRejectsAFrameOverItsBudget(t *testing.T) {
	input := strings.NewReader(strings.Repeat(" ", maxFrameBytes+1) + "{}\n")
	var control Control
	if err := NewControlReader(input).Decode(&control); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized frame error = %v", err)
	}
}

func TestWriteHelloPreservesLegacyFrameBudget(t *testing.T) {
	hello := Hello{Version: Version, Mode: "http", Domain: "review", Token: "<"}
	legacy, err := json.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	largeToken := hello.Token + strings.Repeat("x", maxFrameBytes-len(legacy))
	for _, test := range []struct {
		name  string
		token string
		want  bool
	}{
		{"ordinary frame", "short-token", true},
		{"legacy limit", largeToken, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			hello.Token = test.token
			hello.WebSocket = true
			hello.ResponseSource = true
			hello.EphemeralNames = true
			var stream bytes.Buffer
			if err := WriteHello(&stream, hello); err != nil {
				t.Fatal(err)
			}
			if stream.Len() > maxFrameBytes+1 {
				t.Fatalf("wire frame is %d bytes", stream.Len())
			}
			var decoded Hello
			if err := NewControlReader(&stream).Decode(&decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.WebSocket != test.want {
				t.Fatalf("WebSocket = %t, want %t", decoded.WebSocket, test.want)
			}
			if decoded.Token != test.token || decoded.ResponseSource != test.want || decoded.EphemeralNames != test.want {
				t.Fatalf("capabilities = %v, %v, want both %v; token preserved = %v", decoded.ResponseSource, decoded.EphemeralNames, test.want, decoded.Token == test.token)
			}
			if (decoded.Domain != "") != test.want {
				t.Fatalf("legacy fallback name %q retained = %t, want %t", decoded.Domain, decoded.Domain != "", test.want)
			}
		})
	}
}

func TestResponseSourceConsumesOnlyThePrefix(t *testing.T) {
	for _, origin := range []bool{false, true} {
		var stream bytes.Buffer
		if err := WriteResponseSource(&stream, origin); err != nil {
			t.Fatal(err)
		}
		stream.WriteString("HTTP response")
		decoded, err := ReadResponseSource(&stream)
		if err != nil || decoded != origin || stream.String() != "HTTP response" {
			t.Fatalf("source = %v, want %v; remainder = %q; error = %v", decoded, origin, stream.String(), err)
		}
	}
	if _, err := ReadResponseSource(strings.NewReader("")); !errors.Is(err, io.EOF) {
		t.Fatalf("missing source error = %v", err)
	}
	if _, err := ReadResponseSource(strings.NewReader("H")); err == nil {
		t.Fatal("invalid source accepted")
	}
}
