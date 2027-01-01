package integration_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/server"
)

// A real Chromium tab keeps the public page open through a disconnect. The
// second client attempts QUIC against a UDP black hole and must fall back.
func TestVitePreview(t *testing.T) {
	if os.Getenv("TUNNL_VITE") != "1" {
		t.Skip("see docs/performance.md for browser dependencies")
	}
	f := newRelayFixture(t, server.PortalConfig{})
	origin := freeTCPAddr(t)
	f.origin = "http://" + origin
	initial := f.connect(t, "quic", loadToken, false)
	defer initial.cancel()

	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../scripts/preview_smoke.cjs", t.TempDir(), origin, f.cfg.HTTPSAddr, f.cfg.TLSCert)
	cmd.Stderr = os.Stderr
	progress, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	var fallback *tunnelRun
	lines := bufio.NewScanner(progress)
	for lines.Scan() {
		t.Log(lines.Text())
		if lines.Text() != "switch transport" || fallback != nil {
			continue
		}
		initial.cancel()
		initial.wait(t, false)
		assertOffline(t, f.cfg.HTTPAddr, "preview")
		silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		f.cfg.QUICAddr = silent.LocalAddr().String()
		fallback = f.connect(t, "auto", loadToken, false)
		defer fallback.cancel()
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if fallback == nil {
		t.Fatal("missing reconnect")
	}
}
