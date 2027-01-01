package store

import (
	"path/filepath"
	"testing"
)

func TestAccountRecords(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	a, err := db.SignIn(ctx, "example", "test", "user@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := db.Record(ctx, a.ID, "test"); err != nil || v != "" {
		t.Fatal(v, err)
	}
	for _, value := range []string{"old", "updated"} {
		if err := db.SetRecord(ctx, a.ID, "test", value); err != nil {
			t.Fatal(err)
		}
	}
	if rows, err := db.RecentRecords(ctx, "test"); err != nil || len(rows) != 1 || rows[0].Value != "updated" || rows[0].Email != a.Email {
		t.Fatal(rows, err)
	}
	if _, err := db.db.ExecContext(ctx, "DELETE FROM accounts WHERE id=?", a.ID); err != nil {
		t.Fatal(err)
	}
	if rows, err := db.RecentRecords(ctx, "test"); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	if err := db.SetRecord(ctx, a.ID, "test", "stale"); err == nil {
		t.Fatal("orphaned account record")
	}
}
