package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/server"
	"golang.org/x/net/websocket"
)

func BenchmarkRelay(b *testing.B) {
	for _, transport := range []string{"quic", "tcp"} {
		b.Run(transport, func(b *testing.B) {
			for _, size := range []int{1, 256} {
				b.Run(fmt.Sprintf("post%dk", size), func(b *testing.B) {
					f := newRelayFixture(b, server.PortalConfig{})
					run := f.connect(b, transport, loadToken, false)
					defer run.cancel()
					body := bytes.Repeat([]byte("abcd"), size*256)
					if err := f.post(body); err != nil {
						b.Fatal(err)
					}
					b.ReportAllocs()
					b.SetBytes(int64(len(body)))
					for b.Loop() {
						if err := f.post(body); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
			b.Run("ws1k", func(b *testing.B) {
				f := newRelayFixture(b, server.PortalConfig{})
				run := f.connect(b, transport, loadToken, false)
				defer run.cancel()
				ws := f.socket(b)
				defer ws.Close()
				text := strings.Repeat("x", 1024)
				b.ReportAllocs()
				b.SetBytes(int64(len(text)))
				for b.Loop() {
					if err := echoMessage(ws, text); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

// Fixed-size 100µs bins keep measuring the client from dominating a long soak.
type histogram struct {
	bins  [5001]int
	count int
}

func (h *histogram) record(d time.Duration) {
	h.bins[min(int(d/(100*time.Microsecond)), len(h.bins)-1)]++
	h.count++
}
func (h *histogram) percentile(p int) string {
	total := 0
	for i, n := range h.bins {
		total += n
		if total*100 >= p*h.count && i < len(h.bins)-1 {
			return ((time.Duration(i) + 1) * 100 * time.Microsecond).String()
		}
	}
	return ">=500ms"
}

type usageSample struct {
	heap, disk int64
	goroutines int
}

func sample(t *testing.T, db string) usageSample {
	t.Helper()
	var stats runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&stats)
	u := usageSample{heap: int64(stats.HeapAlloc), goroutines: runtime.NumGoroutine()}
	entries, err := os.ReadDir(filepath.Dir(db))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		u.disk += info.Size()
	}
	return u
}

func soakCertificate(t *testing.T, duration time.Duration) (string, string) {
	t.Helper()
	// The development certificate expires in 24h. Reissue only the disposable
	// fixture to cover setup, the whole test and the final reconnect.
	cert, key := accountCertificate(t, "tunnl.test")
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf.NotAfter = time.Now().Add(duration + time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestSoakCertificateCoversFullDay(t *testing.T) {
	cert, key := soakCertificate(t, 24*time.Hour)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Until(leaf.NotAfter) < 24*time.Hour {
		t.Fatal("soak certificate expires too early", err)
	}
}

func TestRelaySoak(t *testing.T) {
	s := os.Getenv("TUNNL_SOAK")
	if s == "" {
		t.Skip("set TUNNL_SOAK to a duration of at least 20s")
	}
	duration, err := time.ParseDuration(s)
	if err != nil || duration < 20*time.Second {
		t.Fatal("invalid duration, need TUNNL_SOAK >= 20s")
	}
	cert, key := soakCertificate(t, duration)
	f := relayWithCertificate(t, server.PortalConfig{}, cert, key)
	started := time.Now()
	var baseline usageSample
	var total int
	for i := 0; time.Since(started) < duration || i < 4; i++ {
		mode := []string{"quic", "tcp"}[i%2]
		run := f.connect(t, mode, loadToken, false)
		ws := f.socket(t)
		h, elapsed := exercise(t, f, ws, 5*time.Second)
		total += h.count
		run.cancel()
		run.wait(t, false)
		assertSocketClosed(t, ws)
		assertOffline(t, f.cfg.HTTPAddr, "preview")
		u := sample(t, f.cfg.Database)
		t.Logf("cycle=%d mode=%s requests=%d rps=%.0f p50=%s p95=%s p99=%s live_heap=%d goroutines=%d db_bytes=%d", i+1, mode, h.count, float64(h.count)/elapsed.Seconds(), h.percentile(50), h.percentile(95), h.percentile(99), u.heap, u.goroutines, u.disk)
		if i == 1 {
			baseline = u
		}
		if i > 1 && (u.heap-baseline.heap > 64<<20 || u.goroutines-baseline.goroutines > 64) {
			t.Fatalf("resource growth after warmup: heap=%d bytes goroutines=%d", u.heap-baseline.heap, u.goroutines-baseline.goroutines)
		}
	}
	t.Logf("requests=%d errors=0 elapsed_ms=%d", total, time.Since(started).Milliseconds())
}

// Keep a WebSocket active across HTTP/2 bursts. Drain before disconnecting so
// unexpected data loss is always an error, never counted as a planned outage.
func exercise(t *testing.T, f *relayFixture, ws *websocket.Conn, duration time.Duration) (histogram, time.Duration) {
	t.Helper()
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), duration)
	defer cancel()
	type result struct {
		h   histogram
		err error
	}
	results := make(chan result, 4)
	for n := range cap(results) {
		go func() {
			var r result
			defer func() { results <- r }()
			body := bytes.Repeat([]byte{byte(n)}, 1024)
			for ctx.Err() == nil {
				begin := time.Now()
				if r.err = f.post(body); r.err != nil {
					cancel()
					return
				}
				r.h.record(time.Since(begin))
			}
		}()
	}
	for message := 0; ctx.Err() == nil; message++ {
		if err := echoMessage(ws, fmt.Sprintf("ping-%d", message)); err != nil {
			t.Error(err)
			cancel()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var h histogram
	for range cap(results) {
		r := <-results
		if r.err != nil {
			t.Error(r.err)
		}
		if r.h.count == 0 {
			t.Error("idle worker")
		}
		h.count += r.h.count
		for i, n := range r.h.bins {
			h.bins[i] += n
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	return h, time.Since(started)
}
