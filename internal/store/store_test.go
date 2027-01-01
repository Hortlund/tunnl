package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	var revision string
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
		if err := opened.Reserve(t.Context(), "saved", owner); err != nil {
			t.Fatal(err)
		}
		rows, err := opened.Reservations(t.Context(), "saved")
		if err != nil || len(rows) != 1 || rows[0].Revision == "" || (revision != "" && revision != rows[0].Revision) {
			t.Fatalf("legacy reservation revision missing or changed: %+v, %v", rows, err)
		}
		revision = rows[0].Revision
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

func TestMigrateExistingPaidAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(schemaMigrations[0] + accountSchema + `
        INSERT INTO accounts(id,identity,issuer,email,customer,plan,status,valid_until,token_hash)
        VALUES ('a','subject','issuer','a@example.org','cus','price','active',1234,'old-hash');
        PRAGMA user_version=2;`)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, err := s.AccountByToken(t.Context(), "old-hash")
	if err != nil || a.Customer != "cus" || a.Status != "active" || a.ValidUntil != 1234 || a.PaidThrough != 0 || a.Subscription != "" {
		t.Fatalf("unexpected migrated grant: %+v, %v", a, err)
	}
}

func TestBillingQueueRecoversExpiredGrantsUnderLoad(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "queue.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().Truncate(time.Second)
	// Each batch has enough valid grants waiting to fill every slot.
	_, err = s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<107)
        INSERT INTO accounts(id,identity,issuer,email,customer,status,valid_until,next_check)
        SELECT 'id'||i,'identity'||i,'issuer','a@example.org','cus'||i,'active',
               CASE WHEN i<=7 THEN ?1-1 ELSE ?1+3600+i END, ?1-200+i FROM n`, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range [][]string{{"cus1", "cus2", "cus3", "cus4", "cus5"}, {"cus6", "cus7"}} {
		batch, err := s.DueCustomers(t.Context(), now.Add(time.Duration(i)*time.Minute))
		if err != nil || len(batch) != 50 {
			t.Fatalf("batch %d: %v, %v", i, batch, err)
		}
		got := batch[len(batch)-len(want):]
		slices.Sort(got)
		if !slices.Equal(got, want) || (i == 0 && batch[0] != "cus8") {
			t.Fatalf("batch %d: expected urgent grants followed by %v, got %v", i, want, batch)
		}
	}
}

func TestBillingQueueRecoversMissedPaymentsUnderLoad(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "queue.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().Truncate(time.Second)
	// Five earlier expirations fill the first recovery allocation. There
	// are enough valid renewals to keep filling every slot on both ticks.
	_, err = s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<3100)
        INSERT INTO accounts(id,identity,issuer,email,customer,status,valid_until,next_check)
        SELECT 'id'||i,'identity'||i,'issuer','a@example.org','cus'||i,
               CASE i WHEN 6 THEN 'payment_required' WHEN 7 THEN 'inactive' ELSE 'active' END,
               CASE WHEN i<=7 THEN 0 ELSE ?1+3600+i END, ?1-3200+i FROM n`, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		batch, err := s.DueCustomers(t.Context(), now.Add(time.Duration(i)*time.Minute))
		if err != nil || len(batch) != 50 {
			t.Fatalf("batch %d: size %d, error %v", i, len(batch), err)
		}
		for _, id := range []string{"cus6", "cus7"} {
			if slices.Contains(batch, id) != (i == 1) {
				t.Errorf("batch %d: unexpected recovery order for %s", i, id)
			}
		}
	}
}

func TestBillingQueuePrioritizesExpiringGrants(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "queue.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	now := time.Now()
	_, err = s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<200)
        INSERT INTO accounts(id,identity,issuer,email,customer,status)
        SELECT 'old'||i,'identity'||i,'issuer','old@example.com','cus'||i,
        CASE WHEN i<=100 THEN 'active' ELSE 'inactive' END FROM n`)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"later", "urgent", "abandoned"} {
		a, err := s.SignIn(ctx, "issuer", id, id+"@example.org")
		if err != nil {
			t.Fatal(err)
		}
		if err = s.BindCustomer(ctx, a.ID, id); err != nil {
			t.Fatal(err)
		}
		a.Customer = id
		grant := Entitlement{Status: "active", ValidUntil: now.Add(24 * time.Hour).Unix()}
		if id == "urgent" {
			grant.ValidUntil = now.Add(90 * time.Minute).Unix()
		}
		if id == "abandoned" {
			grant = Entitlement{Status: "inactive"}
		}
		if err = s.SetPlan(ctx, a, "price", grant); err != nil {
			t.Fatal(err)
		}
	}
	when := now.Add(61 * time.Minute)
	batch, err := s.DueCustomers(ctx, when)
	if err != nil || len(batch) != 50 || batch[0] != "urgent" || batch[1] != "later" {
		t.Fatal("billing priority", batch, err)
	}
	for range 5 {
		more, err := s.DueCustomers(ctx, when)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range more {
			if id == "urgent" || id == "later" || id == "abandoned" {
				t.Fatal("reclaimed early", id)
			}
		}
	}
	retry, err := s.DueCustomers(ctx, when.Add(5*time.Minute))
	if err != nil || len(retry) == 0 || retry[0] != "urgent" {
		t.Fatal("lost retry", err, retry)
	}
}
