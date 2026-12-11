package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenAdoptsUnversionedDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if _, err := legacy.Exec(schemaMigrations[0]); err != nil {
		t.Fatal(err)
	}
	owner := tokenHash("existing owner")
	if _, err := legacy.Exec(`INSERT INTO domain_reservations VALUES ('saved', ?, 1, 1)`, owner); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		opened, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer opened.Close()
		var current int
		if err := opened.db.QueryRow("PRAGMA user_version").Scan(&current); err != nil || current != len(schemaMigrations) {
			t.Fatalf("schema version = %d, error = %v", current, err)
		}
		if err := opened.Reserve(t.Context(), "saved", tokenHash("another owner")); !errors.Is(err, ErrDomainTaken) {
			t.Fatalf("legacy reservation owner was lost: %v", err)
		}
		if err := opened.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckCountsTokensWithoutSavingMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if _, err := legacy.Exec(schemaMigrations[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO client_tokens VALUES ('id', 'managed', 'hash', 'tnl_', 1, NULL)`); err != nil {
		t.Fatal(err)
	}
	count, err := Check(path)
	if err != nil || count != 1 {
		t.Fatalf("managed token count = %d, error = %v", count, err)
	}
	var current int
	if err := legacy.QueryRow("PRAGMA user_version").Scan(&current); err != nil || current != 0 {
		t.Fatalf("schema version after check = %d, error = %v", current, err)
	}
}

func TestCheckRequiresWALAccessWithoutPendingMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restored.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := migrate(t.Context(), db, schemaMigrations, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(t.Context(), "COMMIT")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	// Block the WAL index even when tests run as root. The restored database
	// itself is writable and still uses SQLite's default rollback journal.
	if err := os.Mkdir(path+"-shm", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(path); err == nil {
		t.Fatal("check accepted a database that cannot open its WAL")
	}
	if err := os.Remove(path + "-shm"); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(path); err != nil {
		t.Fatalf("check after restoring WAL access: %v", err)
	}
}

func TestMigrationRollsBackOnFailure(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "database.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	finish := func(*sql.Conn) error {
		t.Fatal("finished a failed migration")
		return nil
	}
	if err := migrate(t.Context(), db, []string{"CREATE TABLE example (name TEXT)", "INSERT INTO missing VALUES (1)"}, finish); err == nil {
		t.Fatal("expected the second migration to fail")
	}
	var current, tables int
	if err := db.QueryRow("PRAGMA user_version").Scan(&current); err != nil || current != 0 {
		t.Fatalf("schema version after failed migration = %d, error = %v", current, err)
	}
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'example'").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("partial schema after failed migration = %d, error = %v", tables, err)
	}
}

func TestOpenRejectsNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("PRAGMA user_version = 99999"); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(path); err == nil {
		opened.Close()
		t.Fatal("opened a database from an unsupported version")
	}
}

func TestReservationOwnershipPersists(t *testing.T) {
	t.Parallel()
	database, err := Open(filepath.Join(t.TempDir(), "tunnl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	owner := tokenHash("owner")
	if err := database.Reserve(ctx, "geph", owner); err != nil {
		t.Fatal(err)
	}
	if err := database.Reserve(ctx, "geph", owner); err != nil {
		t.Fatalf("same owner could not reclaim domain: %v", err)
	}
	if err := database.Reserve(ctx, "geph", tokenHash("stranger")); !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("different owner error = %v, want ErrDomainTaken", err)
	}
}

func TestClientTokenLifecycle(t *testing.T) {
	t.Parallel()
	database, err := Open(filepath.Join(t.TempDir(), "tunnl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	hash := tokenHash("tnl_secret")
	if err := database.CreateClientToken(ctx, "token-id", "Andy", hash, "tnl_secret"); err != nil {
		t.Fatal(err)
	}
	matched, err := database.AuthenticateClientToken(ctx, hash)
	if err != nil || !matched {
		t.Fatalf("AuthenticateClientToken() = %t, %v", matched, err)
	}
	matched, err = database.AuthenticateClientToken(ctx, tokenHash("wrong"))
	if err != nil || matched {
		t.Fatalf("wrong token matched = %t, %v", matched, err)
	}
	tokens, err := database.ListClientTokens(ctx)
	if err != nil || len(tokens) != 1 || tokens[0].Label != "Andy" || tokens[0].LastUsedAt == nil {
		t.Fatalf("ListClientTokens() = %#v, %v", tokens, err)
	}
	deleted, err := database.DeleteClientToken(ctx, "token-id")
	if err != nil || !deleted {
		t.Fatalf("DeleteClientToken() = %t, %v", deleted, err)
	}
	matched, err = database.AuthenticateClientToken(ctx, hash)
	if err != nil || matched {
		t.Fatalf("revoked token matched = %t, %v", matched, err)
	}
}

func TestDNSConfigPersists(t *testing.T) {
	t.Parallel()
	database, err := Open(filepath.Join(t.TempDir(), "tunnl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	initial, err := database.DNSConfig(ctx)
	if err != nil || initial.Provider != "manual" {
		t.Fatalf("initial DNSConfig() = %#v, %v", initial, err)
	}
	if err := database.SetDNSConfig(ctx, DNSConfig{Provider: "cloudflare", Zone: "tunnl.at", Target: "203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	configured, err := database.DNSConfig(ctx)
	if err != nil || configured.Provider != "cloudflare" || configured.Zone != "tunnl.at" || configured.Target != "203.0.113.10" || configured.UpdatedAt.Before(time.Now().Add(-time.Minute)) {
		t.Fatalf("configured DNSConfig() = %#v, %v", configured, err)
	}
}

func TestHasReservation(t *testing.T) {
	t.Parallel()
	database, err := Open(filepath.Join(t.TempDir(), "tunnl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	const domain = "chosen-name"
	if got, err := database.HasReservation(ctx, domain); err != nil || got {
		t.Fatalf("unclaimed name reserved = %t, %v", got, err)
	}
	if err := database.Reserve(ctx, domain, tokenHash("owner")); err != nil {
		t.Fatal(err)
	}
	if got, err := database.HasReservation(ctx, domain); err != nil || !got {
		t.Fatalf("claimed name reserved = %t, %v", got, err)
	}
}

func tokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
