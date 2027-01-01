package store

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLedgerConcurrentAndDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	one, err := db.SignIn(ctx, "issuer", "one", "one@example.com")
	if err != nil {
		t.Fatal(err)
	}
	two, err := db.SignIn(ctx, "issuer", "two", "two@example.com")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 30, 23, 59, 59, 0, time.UTC)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			err := db.Meter(ctx, one.Owner(), at.Add(time.Duration(i%2)*time.Second), 10, 1, 100)
			if err != nil && !errors.Is(err, ErrQuota) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	usage, err := db.Usage(ctx, one.Owner(), at)
	if err != nil || usage.Bytes != 100 || usage.Requests != 10 {
		t.Fatal(usage, err)
	}
	if err = db.Meter(ctx, one.Owner(), at, 0, 1, 100); !errors.Is(err, ErrQuota) {
		t.Fatal(err)
	}
	if err = db.Meter(ctx, two.Owner(), at, 1, 1, 100); err != nil {
		t.Fatal(err)
	}
	if err = db.Meter(ctx, one.Owner(), at.Add(25*time.Hour), 100, 1, 100); err != nil {
		t.Fatal(err)
	}
}

func TestSignupGuardsAndIdentityRevocation(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "signup.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	first, err := db.SignInLimited(ctx, "issuer", "alice", "alice@example.org", "client", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SignInLimited(ctx, "issuer", "alice", "alice@example.org", "client", true, 1); err != nil {
		t.Fatal("existing login blocked", err)
	}
	if _, err = db.SignInLimited(ctx, "issuer", "eve", "ALICE@example.org", "other", true, 1); !errors.Is(err, ErrSignup) {
		t.Fatal(err)
	}
	if _, err = db.SignInLimited(ctx, "issuer", "eve", "eve@example.org", "client", true, 1); !errors.Is(err, ErrSignup) {
		t.Fatal(err)
	}
	if err = db.AddDevice(ctx, first.ID, "demo", "hash", "test", "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err = db.RevokeIdentity(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if devices, err := db.Devices(ctx, first.ID); err != nil || len(devices) != 0 {
		t.Fatal(devices, err)
	}
}
