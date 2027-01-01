package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/protocol"
	"github.com/Hortlund/tunnl/internal/server"
)

func TestWebSocketForwarding(t *testing.T) {
	for _, transport := range []string{"quic", "tcp"} {
		t.Run(transport, func(t *testing.T) { checkWebSocketForwarding(t, transport) })
	}
}

func checkWebSocketForwarding(t *testing.T, transport string) {
	closed := make(chan struct{}, 4)
	waiting := make(chan struct{})
	canceled := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/app/socket", websocket.Handler(func(ws *websocket.Conn) {
		defer func() { closed <- struct{}{} }()
		_ = ws.SetDeadline(time.Now().Add(10 * time.Second))
		r := ws.Request()
		if r.Host != "local.test" || r.URL.RawQuery != "base=1&client=2" ||
			r.Header.Get("Origin") != "http://live.tunnl.test" || r.Header.Get("X-Forwarded-Host") != "live.tunnl.test" ||
			r.Header.Get("Sec-WebSocket-Protocol") != "vite-hmr" {
			t.Errorf("unexpected upgrade: %s %s %v", r.Host, r.URL, r.Header)
			return
		}
		if err := websocket.Message.Send(ws, "ready"); err != nil {
			t.Error(err)
			return
		}
		var text string
		if err := websocket.Message.Receive(ws, &text); err != nil {
			return
		}
		if err := websocket.Message.Send(ws, text); err != nil {
			t.Error(err)
			return
		}
		var binary []byte
		if err := websocket.Message.Receive(ws, &binary); err != nil {
			t.Error(err)
			return
		}
		if err := websocket.Message.Send(ws, binary); err != nil {
			t.Error(err)
		}
	}))
	mux.HandleFunc("/app/denied", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hop") != "" || r.Header.Get("Connection") != "Upgrade" {
			t.Errorf("unexpected hop-by-hop headers: %v", r.Header)
		}
		w.Header().Set("X-Reason", "origin")
		http.Error(w, "forbidden", http.StatusForbidden)
	})
	mux.HandleFunc("/app/wait", func(w http.ResponseWriter, r *http.Request) {
		close(waiting)
		<-r.Context().Done()
		close(canceled)
	})
	mux.HandleFunc("/app/wrong", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "other")
		w.WriteHeader(http.StatusSwitchingProtocols)
	})
	halfClosed := make(chan error, 1)
	mux.HandleFunc("/app/half-close", func(w http.ResponseWriter, r *http.Request) {
		halfClosed <- handleHalfClose(w, r)
	})
	target := httptest.NewServer(mux)
	defer target.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	httpAddr, quicAddr := loopback, loopback
	httpsAddr := ""
	if transport == "tcp" {
		httpsAddr = loopback
	}
	service, err := server.New(server.Config{HTTPSAddr: httpsAddr,
		HTTPAddr: httpAddr, QUICAddr: quicAddr, BaseDomain: "tunnl.test", Logger: logger,
		Database: filepath.Join(t.TempDir(), "relay.db"), AuthTokens: []string{"test-token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	ctx, stop := context.WithCancel(t.Context())
	serverDone := make(chan error, 1)
	httpAddr, httpsAddr, quicAddr = startRelay(t, ctx, service, serverDone)
	relay := quicAddr
	if transport == "tcp" {
		relay = httpsAddr
	}
	defer func() {
		stop()
		if err := <-serverDone; err != nil {
			t.Error(err)
		}
	}()
	waitForHealth(t, httpAddr)

	ready := make(chan protocol.Welcome, 1)
	tunnel, err := client.New(client.Config{
		Server: relay, Transport: transport, Token: "test-token", Domain: "live", InsecureSkipVerify: true,
		Target: targetURL(t, target.URL+"/app?base=1"), HostHeader: "local.test", Logger: logger,
		OnReady: func(w protocol.Welcome) { ready <- w },
	})
	if err != nil {
		t.Fatal(err)
	}
	startClient := func() (context.CancelFunc, <-chan error) {
		t.Helper()
		clientCtx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		clientDone := make(chan error, 1)
		go func() { clientDone <- tunnel.Run(clientCtx) }()
		select {
		case welcome := <-ready:
			if !welcome.WebSocket {
				t.Fatal("WebSocket capability not negotiated")
			}
		case err := <-clientDone:
			t.Fatalf("client stopped before ready: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("client did not connect")
		}
		return cancel, clientDone
	}
	cancel, clientDone := startClient()

	dial := func() *websocket.Conn {
		t.Helper()
		config, err := websocket.NewConfig("ws://live.tunnl.test/socket?client=2", "http://live.tunnl.test")
		if err != nil {
			t.Fatal(err)
		}
		config.Protocol = []string{"vite-hmr"}
		conn, err := net.DialTimeout("tcp", httpAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		ws, err := websocket.NewClient(config, conn)
		if err != nil {
			t.Fatal(err)
		}
		var greeting string
		if err := websocket.Message.Receive(ws, &greeting); err != nil || greeting != "ready" {
			t.Fatalf("initial message %q: %v", greeting, err)
		}
		return ws
	}

	ws := dial()
	if err := websocket.Message.Send(ws, "hello"); err != nil {
		t.Fatal(err)
	}
	var text string
	if err := websocket.Message.Receive(ws, &text); err != nil || text != "hello" {
		t.Fatalf("echo %q: %v", text, err)
	}
	// Only the still-open WebSocket has sent data. Both short text frames
	// have two bytes of framing each. Poll in case the write just returned.
	const expectedBytes = len("ready") + len("hello") + 4
	deadline := time.Now().Add(time.Second)
	for {
		status, err := service.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if status.ResponseBytes == uint64(expectedBytes) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("response bytes while socket is open = %d, want %d", status.ResponseBytes, expectedBytes)
		}
		time.Sleep(time.Millisecond)
	}

	assertUpgradeResponse(t, httpAddr, "live", "/denied", http.StatusForbidden, "forbidden\n")
	assertUpgradeResponse(t, httpAddr, "live", "/wrong", http.StatusBadGateway, "local service unavailable\n")
	binary := bytes.Repeat([]byte{0, 0xff, 1}, 64<<10)
	if err := websocket.Message.Send(ws, binary); err != nil {
		t.Fatal(err)
	}
	var echo []byte
	if err := websocket.Message.Receive(ws, &echo); err != nil || !bytes.Equal(echo, binary) {
		t.Fatalf("binary echo length %d: %v", len(echo), err)
	}
	assertSocketClosed(t, ws)
	waitForSocketEvent(t, closed)

	for _, initiator := range []string{"visitor", "app"} {
		t.Run("half-close by "+initiator, func(t *testing.T) {
			assertHalfClose(t, httpAddr, initiator, halfClosed)
		})
	}

	ws = dial()
	ws.Close()
	waitForSocketEvent(t, closed)

	conn, err := net.DialTimeout("tcp", httpAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET /wait HTTP/1.1\r\nHost: live.tunnl.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	waitForSocketEvent(t, waiting)
	conn.Close()
	waitForSocketEvent(t, canceled)

	// A disconnected client must release both sockets and allow a fresh
	// upgrade on the same reserved domain.
	ws = dial()
	cancel()
	assertSocketClosed(t, ws)
	waitForSocketEvent(t, closed)
	select {
	case err := <-clientDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not stop")
	}

	_, clientDone = startClient()
	ws = dial()
	stop()
	assertSocketClosed(t, ws)
	waitForSocketEvent(t, closed)
	select {
	case <-clientDone:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not observe shutdown")
	}
}

func waitForSocketEvent(t *testing.T, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for local WebSocket handler")
	}
}

func assertSocketClosed(t testing.TB, ws *websocket.Conn) {
	t.Helper()
	defer ws.Close()
	if _, err := ws.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected socket EOF, got %v", err)
	}
}

func assertUpgradeResponse(t *testing.T, address, domain, path string, status int, body string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = domain + ".tunnl.test"
	r.Header.Set("Connection", "keep-alive, uPgRaDe, X-Hop")
	r.Header.Set("Upgrade", "WebSocket")
	r.Header.Set("X-Hop", "discard")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status || string(data) != body || resp.Header.Get("Upgrade") != "" {
		t.Fatalf("response %d %q %v: %v", resp.StatusCode, data, resp.Header, err)
	}
	if status == http.StatusForbidden && resp.Header.Get("X-Reason") != "origin" {
		t.Fatal("missing app rejection header")
	}
}

// Use raw frames because websocket.Conn.Read reports EOF for both a close
// frame and a disconnected socket. Both frames carry status 1000.
const (
	visitorClose = "\x88\x82\x01\x02\x03\x04\x02\xea" // Masked with 01 02 03 04.
	appClose     = "\x88\x02\x03\xe8"
)

func handleHalfClose(w http.ResponseWriter, r *http.Request) error {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"); err != nil {
		return err
	}
	return exchangeCloseFrames(conn, rw.Reader, r.URL.Query().Get("first") == "app", appClose, visitorClose)
}

func assertHalfClose(t *testing.T, address, initiator string, result <-chan error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /half-close?first=%s HTTP/1.1\r\nHost: live.tunnl.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", initiator); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d", res.StatusCode)
	}
	if err := exchangeCloseFrames(conn, reader, initiator == "visitor", visitorClose, appClose); err != nil {
		t.Errorf("visitor: %v", err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Errorf("app: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("app did not finish the close handshake")
	}
}

func exchangeCloseFrames(conn net.Conn, reader io.Reader, first bool, send, want string) error {
	write := func() error {
		if _, err := io.WriteString(conn, send); err != nil {
			return err
		}
		return conn.(*net.TCPConn).CloseWrite()
	}
	if first {
		if err := write(); err != nil {
			return err
		}
	}
	// Delay the acknowledgement until the initiating FIN has propagated.
	got, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	if string(got) != want {
		return fmt.Errorf("close frame = %x, want %x", got, want)
	}
	if !first {
		return write()
	}
	return nil
}
