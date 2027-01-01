package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceActivityAndPrivacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, err := db.SignInLimited(ctx, "issuer", "one", "one@example.com", "peer", true, 1)
	must(err)
	if _, err = db.SignInLimited(ctx, "issuer", "two", "two@example.com", "peer", true, 1); !errors.Is(err, ErrSignup) {
		t.Fatal(err)
	}
	conf := ServiceSettings{Announcement: "Maintenance", PauseSignups: true}
	must(db.SaveSettings(ctx, conf))
	if err = db.SaveSettings(ctx, ServiceSettings{}); err == nil {
		t.Fatal("stale settings accepted")
	}
	if _, err = db.SignIn(ctx, "issuer", "two", "two@example.com"); !errors.Is(err, ErrSignup) {
		t.Fatal("signup not paused", err)
	}
	_, err = db.SignIn(ctx, "issuer", "one", "one@example.com")
	must(err)
	if n, b, err := db.SignupActivity(ctx); err != nil || n != 3 || b != 2 {
		t.Fatal(n, b, err)
	}
	conf, err = db.Settings(ctx)
	must(err)
	conf.PauseSignups = false
	must(db.SaveSettings(ctx, conf))
	b, err := db.SignIn(ctx, "issuer", "two", "two@example.com")
	must(err)
	must(db.SetRecord(ctx, b.ID, "support", "unrelated"))
	must(db.SetRecord(ctx, a.ID, "support", "help me"))
	must(db.SetNote(ctx, a.ID, "private notes"))
	must(db.SetGrant(ctx, a.ID, time.Now().Add(time.Hour).Unix()))
	must(db.AddDevice(ctx, a.ID, "work", "token-secret-hash", "prefix", "demo", 0))
	must(db.Reserve(ctx, "demo", a.Owner()))
	claims, err := db.OwnedReservations(ctx, a.Owner())
	must(err)
	rev := claims[0].Revision
	must(db.SetAlias(ctx, a, "demo", rev, "staging.example.org"))
	must(db.SaveRule(ctx, a.ID, a.Owner(), "demo", rev, VisitorRule{Password: "visitor-secret-hash"}))
	for _, query := range []string{"ONE@EXAMPLE.COM", "demo", "STAGING.example.org", a.ID} {
		hits, err := db.SearchAccounts(ctx, query)
		must(err)
		if len(hits) != 1 || hits[0].GrantUntil == 0 || hits[0].ID != a.ID {
			t.Fatal(query, hits)
		}
	}
	at := time.Date(2026, 6, 12, 1, 1, 0, 0, time.UTC)
	must(db.SetAllowance(ctx, a.Owner(), Allowance{Monthly: 101}))
	for _, day := range []int{-30, -1, 0} {
		must(db.Meter(ctx, a.Owner(), at.AddDate(0, 0, day), 30, 2, 101))
	}
	usage, err := db.UsageSummaries(ctx, at)
	must(err)
	if usage[a.ID] != (UsageSummary{Bytes: 60, Requests: 4, TodayBytes: 30, TodayRequests: 2, Monthly: 101}) || usage[b.ID].Bytes != 0 {
		t.Fatal(usage)
	}
	must(db.SetSetting(ctx, "metrics", "totals"))
	must(db.Close())
	db, err = Open(path)
	must(err)
	defer db.Close()
	if v, err := db.Setting(ctx, "metrics"); err != nil || v != "totals" {
		t.Fatal(v, err)
	}
	report, err := db.ExportAccount(ctx, a.ID)
	must(err)
	if report.Feedback != "help me" || len(report.Devices) != 1 || len(report.Traffic) != 3 || len(report.Names) != 1 || !report.Names[0].Protected || report.Names[0].Host != "staging.example.org" {
		t.Fatal(report)
	}
	data, err := json.Marshal(report)
	must(err)
	for _, secret := range []string{"secret-hash", "private notes", rev, "unrelated", "two@example.com", b.ID} {
		if strings.Contains(string(data), secret) {
			t.Fatal("sensitive export")
		}
	}
	must(db.DeleteRecord(ctx, a.ID, "support"))
	if v, err := db.Record(ctx, a.ID, "support"); err != nil || v != "" {
		t.Fatal(v, err)
	}
	must(db.DeleteAccount(ctx, a.ID, a))
	if v, err := db.Record(ctx, a.ID, "operator_note"); err != nil || v != "" {
		t.Fatal("notes survived deletion", err)
	}
}

func TestMigrateServiceFromNine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v9.db")
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range schemaMigrations[:9] {
		if _, err = db.Exec(step); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec("INSERT INTO accounts(id,identity,email,issuer) VALUES('id','old','old@example.com','test');PRAGMA user_version=9"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = Check(path); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, err := s.Account(t.Context(), "id")
	if err != nil || a.Email != "old@example.com" || a.GrantUntil != 0 {
		t.Fatal(a, err)
	}
	if cfg, err := s.Settings(t.Context()); err != nil || cfg != (ServiceSettings{}) {
		t.Fatal(cfg, err)
	}
}
