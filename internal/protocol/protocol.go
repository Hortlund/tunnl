package protocol

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
)

const (
	Version            = 1
	ALPN               = "tunnl/1"
	RejectedCode       = 1
	maxFrameBytes      = 16 << 10
	MaxHTTPHeaderBytes = (1 << 20) + (4 << 10)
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
	Version int    `json:"version"`
	Token   string `json:"token"`
	Domain  string `json:"domain,omitempty"`
	Mode    string `json:"mode"`
}

type Welcome struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Domain string `json:"domain,omitempty"`
	URL    string `json:"url,omitempty"`
}

type Control struct {
	Type string `json:"type"`
}
