package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"
)

// All per-name settings follow the reservation. Deleting a claim cascades to
// its policies and aliases so a later claimant never inherits either.
const managementSchema = `
CREATE TABLE devices (
 id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 label TEXT NOT NULL, hash TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, scope TEXT NOT NULL,
 expires INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0, UNIQUE(account,label)
);
CREATE INDEX devices_owner ON devices(account);
CREATE TABLE retired_names (domain TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE visitor_rules (
 domain TEXT PRIMARY KEY REFERENCES domain_reservations(domain) ON DELETE CASCADE,
 password TEXT NOT NULL, allowlist TEXT NOT NULL, denylist TEXT NOT NULL, expires INTEGER NOT NULL, version TEXT NOT NULL
);
CREATE TABLE aliases (
 host TEXT PRIMARY KEY, domain TEXT UNIQUE NOT NULL REFERENCES domain_reservations(domain) ON DELETE CASCADE,
 proof TEXT NOT NULL, verified_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE traffic (
 owner TEXT NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0, requests INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(owner,day)
) WITHOUT ROWID;
CREATE TABLE allowances (
 owner TEXT PRIMARY KEY, tunnels INTEGER NOT NULL, rps INTEGER NOT NULL, mib INTEGER NOT NULL,
 monthly INTEGER NOT NULL, scope TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE signup_limits (peer TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(peer,day));
CREATE INDEX account_email ON accounts(issuer,email COLLATE NOCASE);
CREATE TRIGGER token_cleanup AFTER DELETE ON client_tokens BEGIN
 DELETE FROM allowances WHERE owner='token:'||old.id;
 DELETE FROM traffic WHERE owner='token:'||old.id;
END;
`

type Device struct {
	ID, Label, Prefix, Scope string
	Expires, LastUsed        int64
}

func (s *Store) AddDevice(ctx context.Context, id, label, hash, prefix, scope string, expires int64) error {
	return s.change(ctx, id, "device.issue", prefix, `INSERT INTO devices(id,account,label,hash,prefix,scope,expires)
 SELECT ?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM devices WHERE account=?) < 20 AND EXISTS(SELECT 1 FROM accounts WHERE id=? AND suspended=0)`,
		rand.Text(), id, label, hash, prefix, scope, expires, id, id)
}
func (s *Store) RemoveDevice(ctx context.Context, id, device string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var hash, prefix string
	if err = tx.QueryRowContext(ctx, "DELETE FROM devices WHERE id=? AND account=? RETURNING hash,prefix", device, id).Scan(&hash, &prefix); err != nil {
		return "", err
	}
	if err = audit(ctx, tx, id, "device.revoke", prefix); err != nil {
		return "", err
	}
	return hash, tx.Commit()
}
func (s *Store) Devices(ctx context.Context, id string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,label,prefix,scope,expires,last_used FROM devices WHERE account=? ORDER BY label", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var v Device
		if err = rows.Scan(&v.ID, &v.Label, &v.Prefix, &v.Scope, &v.Expires, &v.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) DeviceLogin(ctx context.Context, hash, domain string) (Account, int64, error) {
	var id string
	var expires int64
	now := time.Now().Unix()
	err := s.db.QueryRowContext(ctx, `UPDATE devices SET last_used=? WHERE hash=? AND (expires=0 OR expires>?) AND (scope='' OR scope=?) RETURNING account,expires`, now, hash, now, domain).Scan(&id, &expires)
	if err != nil {
		return Account{}, 0, err
	}
	a, err := s.Account(ctx, id)
	return a, expires, err
}

type VisitorRule struct {
	Password    string `json:"-"`
	Allow, Deny string
	Expires     int64
	Version     string
}

func (s *Store) Rule(ctx context.Context, domain string) (v VisitorRule, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT password,allowlist,denylist,expires,version FROM visitor_rules WHERE domain=?", domain).Scan(&v.Password, &v.Allow, &v.Deny, &v.Expires, &v.Version)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}
func (s *Store) SaveRule(ctx context.Context, actor, owner, domain, revision string, v VisitorRule) error {
	return s.change(ctx, actor, "access.update", domain, `INSERT INTO visitor_rules(domain,password,allowlist,denylist,expires,version)
 SELECT domain,?,?,?,?,? FROM domain_reservations WHERE domain=? AND revision=? AND revision<>'' AND (?='' OR token_hash=?)
 AND coalesce((SELECT version FROM visitor_rules WHERE domain=?),'')=?
 ON CONFLICT(domain) DO UPDATE SET password=excluded.password,allowlist=excluded.allowlist,denylist=excluded.denylist,expires=excluded.expires,version=excluded.version`, v.Password, v.Allow, v.Deny, v.Expires, rand.Text(), domain, revision, owner, owner, domain, v.Version)
}

type Allowance struct {
	Tunnels int    `json:"tunnels"`
	RPS     int    `json:"rps"`
	MiB     int    `json:"mib"`
	Monthly int64  `json:"monthly"`
	Scope   string `json:"scope"`
	Expires int64  `json:"expires"`
}

func (s *Store) Allowance(ctx context.Context, owner string) (v Allowance, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT tunnels,rps,mib,monthly,scope,expires FROM allowances WHERE owner=?", owner).Scan(&v.Tunnels, &v.RPS, &v.MiB, &v.Monthly, &v.Scope, &v.Expires)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}
func (s *Store) SetAllowance(ctx context.Context, owner string, v Allowance) error {
	return s.change(ctx, "admin", "limits.update", owner, `INSERT INTO allowances VALUES(?,?,?,?,?,?,?) ON CONFLICT(owner) DO UPDATE SET tunnels=excluded.tunnels,rps=excluded.rps,mib=excluded.mib,monthly=excluded.monthly,scope=excluded.scope,expires=excluded.expires`, owner, v.Tunnels, v.RPS, v.MiB, v.Monthly, v.Scope, v.Expires)
}
func (s *Store) ManagedID(ctx context.Context, hash string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT id FROM client_tokens WHERE token_hash=?", hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return id, err
}

type UsageDay struct {
	Day      string `json:"day"`
	Bytes    int64  `json:"bytes"`
	Requests int64  `json:"requests"`
}
type UsageReport struct {
	Bytes    int64      `json:"bytes"`
	Requests int64      `json:"requests"`
	Days     []UsageDay `json:"days"`
}

var ErrQuota = errors.New("monthly outbound quota reached")

// Meter authorizes and books outbound bytes before writing to a visitor.
// The aggregate check and upsert are a single SQLite statement, including
// for concurrent HTTP and WebSocket traffic straddling a UTC day boundary.
func (s *Store) Meter(ctx context.Context, owner string, now time.Time, n, requests, limit int64) error {
	day := now.UTC().Format(time.DateOnly)
	result, err := s.db.ExecContext(ctx, `INSERT INTO traffic(owner,day,bytes,requests)
 SELECT ?1,?2,?3,?4 WHERE
 CASE WHEN substr(?1,1,8)='account:' THEN EXISTS(SELECT 1 FROM accounts WHERE id=substr(?1,9))
      WHEN substr(?1,1,6)='token:' THEN EXISTS(SELECT 1 FROM client_tokens WHERE id=substr(?1,7))
      ELSE 0 END
 AND (?5=0 OR (SELECT coalesce(sum(bytes),0) FROM traffic WHERE owner=?1 AND day>=?6 AND day<?7) + ?8 <= ?5)
 ON CONFLICT(owner,day) DO UPDATE SET bytes=bytes+excluded.bytes,requests=requests+excluded.requests`, owner, day, n, requests, limit, day[:7]+"-01", day[:7]+"-32", max(n, 1))
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed != 1 {
		return ErrQuota
	}
	return err
}
func (s *Store) Usage(ctx context.Context, owner string, now time.Time) (UsageReport, error) {
	month := now.UTC().Format("2006-01")
	rows, err := s.db.QueryContext(ctx, "SELECT day,bytes,requests FROM traffic WHERE owner=? AND day>=? AND day<? ORDER BY day", owner, month+"-01", month+"-32")
	var report UsageReport
	if err != nil {
		return report, err
	}
	defer rows.Close()
	for rows.Next() {
		var d UsageDay
		if err = rows.Scan(&d.Day, &d.Bytes, &d.Requests); err != nil {
			return report, err
		}
		report.Bytes += d.Bytes
		report.Requests += d.Requests
		report.Days = append(report.Days, d)
	}
	return report, rows.Err()
}

func (s *Store) DeleteAccount(ctx context.Context, actor string, a Account) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Retain only the label and deadline. This covers involuntary offboarding
	// as well as self-deletion. An explicit, individual release stays immediate.
	if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO retired_names(domain,expires)
 SELECT domain,? FROM domain_reservations WHERE token_hash=?`, time.Now().Add(7*24*time.Hour).Unix(), a.Owner()); err != nil {
		return err
	}
	for _, stmt := range []string{"DELETE FROM domain_reservations WHERE token_hash=?", "DELETE FROM allowances WHERE owner=?", "DELETE FROM traffic WHERE owner=?"} {
		if _, err = tx.ExecContext(ctx, stmt, a.Owner()); err != nil {
			return err
		}
	}
	if err = tx.QueryRowContext(ctx, "DELETE FROM accounts WHERE id=? AND coalesce(customer,'')=? AND suspended=? AND email=? RETURNING id", a.ID, a.Customer, a.Suspended, a.Email).Scan(&a.ID); err != nil {
		return err
	}
	if err = audit(ctx, tx, actor, "account.delete", a.ID); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) Prune(ctx context.Context, now time.Time, days int) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM audit WHERE at<?", now.AddDate(0, 0, -days).Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM retired_names WHERE expires<=?", now.Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM signup_activity WHERE day<?", now.UTC().Format(time.DateOnly)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM signup_limits WHERE day<?", now.UTC().Format(time.DateOnly)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM traffic WHERE day<?", now.UTC().AddDate(0, 0, -400).Format(time.DateOnly))
	return err
}

func (s *Store) OwnedRule(ctx context.Context, domain, revision, owner string) (v VisitorRule, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT password,allowlist,denylist,expires,version FROM visitor_rules JOIN domain_reservations USING(domain)
 WHERE domain=? AND revision=? AND token_hash=?`, domain, revision, owner).Scan(&v.Password, &v.Allow, &v.Deny, &v.Expires, &v.Version)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

type actorKey struct{}

func WithOperator(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, actorKey{}, name)
}
func (s *Store) ExportAudit(ctx context.Context) ([]Event, error) {
	return s.auditEvents(ctx, 10000)
}

func (s *Store) ReservationRule(ctx context.Context, domain, revision string) (v VisitorRule, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(password,''),coalesce(allowlist,''),coalesce(denylist,''),coalesce(expires,0),coalesce(version,'')
 FROM domain_reservations LEFT JOIN visitor_rules USING(domain) WHERE domain=? AND revision=? AND revision<>''`, domain, revision).Scan(&v.Password, &v.Allow, &v.Deny, &v.Expires, &v.Version)
	return
}

func (s *Store) PrimaryHash(ctx context.Context, id string) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, "SELECT coalesce(token_hash,'') FROM accounts WHERE id=?", id).Scan(&hash)
	return hash, err
}
