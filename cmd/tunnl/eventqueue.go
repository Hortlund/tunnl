package main

import (
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"
)

const (
	verboseQueueSize = 256
	// Leave room for connection events and warnings during a request burst.
	verboseDebugLimit = verboseQueueSize - 8
)

// All tunnels in a profile share one writer per output stream. Queue rendered
// lines so pending events don't retain requests, contexts or untrimmed paths.
type eventQueue struct {
	lines    chan string
	failures chan string
	done     chan struct{}

	mu      sync.Mutex
	closed  bool
	dropped uint64
}

func (h *eventHandler) tunnelLogger(tunnels int) (*slog.Logger, *eventQueue) {
	if h.level > slog.LevelDebug {
		return slog.New(h), nil
	}
	q := &eventQueue{
		lines: make(chan string, max(verboseQueueSize, tunnels)),
		// Each tunnel reports at most one terminal error.
		failures: make(chan string, tunnels),
		done:     make(chan struct{}),
	}
	buffered := *h
	buffered.queue = q
	go q.run(h)
	return slog.New(&buffered), q
}

func (q *eventQueue) enqueue(line string, level slog.Level) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	if level <= slog.LevelDebug && len(q.lines) >= verboseDebugLimit {
		q.dropped++
		return
	}
	dest := q.lines
	if level >= slog.LevelError {
		dest = q.failures
	}
	select {
	case dest <- line:
	default:
		q.dropped++
	}
}

// Prefer terminal failures over the request backlog, including during shutdown.
func (q *eventQueue) next() (string, bool) {
	select {
	case line := <-q.failures:
		return line, true
	default:
	}
	select {
	case line := <-q.failures:
		return line, true
	case line, ok := <-q.lines:
		if !ok && len(q.failures) > 0 {
			// A failure arrived between the first select and closure of lines.
			return <-q.failures, true
		}
		return line, ok
	}
}

func (q *eventQueue) run(output *eventHandler) {
	defer close(q.done)
	logger := slog.New(output)
	var lastReport time.Time
	for {
		line, ok := q.next()
		if !ok {
			return
		}
		_, err := io.WriteString(output.writer, line)
		if err != nil && (errors.Is(err, io.ErrClosedPipe) || isBrokenPipe(err)) {
			q.close()
			// The tunnel can outlive its log reader. Release any queued strings.
			for range q.lines {
			}
			for len(q.failures) > 0 {
				<-q.failures
			}
			return
		}
		if len(q.failures) > 0 || (len(q.lines) > 0 && time.Since(lastReport) < time.Second) {
			continue
		}
		q.mu.Lock()
		dropped := q.dropped
		q.dropped = 0
		q.mu.Unlock()
		if dropped != 0 {
			logger.Warn("Log output fell behind", "dropped", dropped)
			lastReport = time.Now()
		}
	}
}

func (q *eventQueue) close() {
	// Stream handlers can finish after the tunnel exits.
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.lines)
	}
	q.mu.Unlock()
}

func stopEventQueues(queues ...*eventQueue) {
	for _, q := range queues {
		if q != nil {
			q.close()
		}
	}
	// Both streams share one shutdown deadline, even when redirected together.
	timeout := time.After(250 * time.Millisecond)
	for _, q := range queues {
		if q == nil {
			continue
		}
		select {
		case <-q.done:
		case <-timeout:
			return
		}
	}
}
