package protocol

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	Version            = 1
	ALPN               = "tunnl/1"
	RejectedCode       = 1
	ReplacedCode       = 2
	CapacityCode       = 6
	maxFrameBytes      = 16 << 10
	MaxHTTPHeaderBytes = (1 << 20) + (4 << 10)
	QUICIdleTimeout    = 45 * time.Second
	QUICKeepAlive      = 5 * time.Second
	HeartbeatInterval  = 10 * time.Second
)

// ControlReader reads the newline-delimited frames sent by both endpoints.
type ControlReader struct {
	reader *bufio.Reader
}

func NewControlReader(stream io.Reader) *ControlReader {
	return &ControlReader{reader: bufio.NewReaderSize(stream, maxFrameBytes+1)}
}

func (r *ControlReader) Decode(value any) error {
	frame, err := r.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return errors.New("tunnel control frame exceeds the size limit")
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(frame) != 0) {
		return err
	}
	return json.Unmarshal(frame, value)
}

type Hello struct {
	Version        int    `json:"version"`
	Token          string `json:"token"`
	Domain         string `json:"domain,omitempty"`
	Mode           string `json:"mode"`
	ResponseSource bool   `json:"response_source,omitempty"`
	WebSocket      bool   `json:"websocket,omitempty"`
	EphemeralNames bool   `json:"ephemeral_names,omitempty"` // Domain is a fallback for older relays.
}

type Welcome struct {
	OK             bool   `json:"ok"`
	Error          string `json:"error,omitempty"`
	Domain         string `json:"domain,omitempty"`
	URL            string `json:"url,omitempty"`
	ResponseSource bool   `json:"response_source,omitempty"`
	WebSocket      bool   `json:"websocket,omitempty"`
	Temporary      bool   `json:"temporary,omitempty"`
}

type Control struct {
	Type string `json:"type"`
}

// WriteHello drops optional capabilities if the legacy frame budget requires it.
func WriteHello(stream io.Writer, hello Hello) error {
	frame, err := json.Marshal(hello)
	if err == nil && len(frame) > maxFrameBytes && hello.WebSocket {
		hello.WebSocket = false
		frame, err = json.Marshal(hello)
	}
	if err == nil && len(frame) > maxFrameBytes && hello.EphemeralNames {
		hello.Domain = ""
		hello.EphemeralNames = false
		frame, err = json.Marshal(hello)
	}
	if err == nil && len(frame) > maxFrameBytes && hello.ResponseSource {
		hello.ResponseSource = false
		frame, err = json.Marshal(hello)
	}
	if err != nil {
		return err
	}
	_, err = stream.Write(append(frame, '\n'))
	return err
}

// WriteResponseSource writes the negotiated one-byte prefix before the HTTP response.
func WriteResponseSource(stream io.Writer, fromOrigin bool) error {
	var prefix [1]byte
	if fromOrigin {
		prefix[0] = 1
	}
	_, err := stream.Write(prefix[:])
	return err
}

func ReadResponseSource(stream io.Reader) (bool, error) {
	var prefix [1]byte
	_, err := io.ReadFull(stream, prefix[:])
	if err != nil {
		return false, err
	}
	if prefix[0] > 1 {
		return false, errors.New("invalid tunnel response source")
	}
	return prefix[0] == 1, nil
}
