package protocol

import (
	"bytes"
	"encoding/json"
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
