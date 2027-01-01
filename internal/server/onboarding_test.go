package server

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
)

func TestFirstShare(t *testing.T) {
	p := testPortal(t, "open")
	a := signIn(t, p, "a")
	signIn(t, p, "b")
	account := AccountPage{Account: a}
	account.Stats.Devices = []store.Device{{Expires: time.Now().Unix() - 10}}
	if steps, err := p.firstSteps(t.Context(), account); err != nil || steps.Ready {
		t.Fatal(steps, err)
	}
	u := newUsage(p.s.store, a.Owner(), Limits{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	u.markShared(ctx)
	if u.shared.Load() {
		t.Fatal("failed write should be retried")
	}
	u.markShared(t.Context())
	u.markShared(t.Context())
	for _, who := range []string{"a", "b"} {
		body := visit(t, p, who, "GET", "/", "", 200).Body.String()
		if strings.Contains(body, "First response received") != (who == "a") {
			t.Fatal("wrong progress for", who)
		}
	}
	if err := p.s.Suspend(t.Context(), a.ID, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(visit(t, p, "a", "GET", "/", "", 200).Body.String(), "getting-started") {
		t.Fatal("suspended account received setup prompt")
	}
}

// Use real portal HTML and handlers on loopback. Synthetic sessions let
// Chromium exercise account-bound forms without an external identity provider.
func TestPortalBrowser(t *testing.T) {
	if os.Getenv("TUNNL_PORTAL_BROWSER") != "1" {
		t.Skip("set TUNNL_PORTAL_BROWSER=1 with Playwright available")
	}
	p := testPortal(t, "open")
	signIn(t, p, "a")
	signIn(t, p, "b")
	host := httptest.NewUnstartedServer(p)
	p.origin = "https://" + host.Listener.Addr().String()
	host.StartTLS()
	defer host.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../scripts/onboarding.cjs", p.origin)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("browser test: %v\n%s", err, output)
	} else {
		t.Log(string(output))
	}
}
