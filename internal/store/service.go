package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const serviceSchema = `
ALTER TABLE accounts ADD COLUMN grant_until INTEGER NOT NULL DEFAULT 0;
CREATE TABLE service_settings (
 id INTEGER PRIMARY KEY CHECK(id=1), signups INTEGER NOT NULL, tunnels INTEGER NOT NULL,
 purchases INTEGER NOT NULL, announcement TEXT NOT NULL, revision TEXT NOT NULL
);
INSERT INTO service_settings VALUES (1,0,0,0,'','');
CREATE TABLE service_records (key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK(length(value)<=1048576));
CREATE TABLE signup_activity(day TEXT PRIMARY KEY, attempts INTEGER NOT NULL, blocked INTEGER NOT NULL);
`

type ServiceSettings struct {
	PauseSignups, PauseTunnels, PausePurchases bool
	Announcement, Revision                     string
}

func (s *Store) Settings(ctx context.Context) (v ServiceSettings, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT signups,tunnels,purchases,announcement,revision FROM service_settings WHERE id=1").Scan(&v.PauseSignups, &v.PauseTunnels, &v.PausePurchases, &v.Announcement, &v.Revision)
	return
}

func (s *Store) SaveSettings(ctx context.Context, v ServiceSettings) error {
	if utf8.RuneCountInString(v.Announcement) > 1000 || strings.ContainsRune(v.Announcement, 0) {
		return errors.New("invalid announcement")
	}
	return s.change(ctx, "admin", "service.update", "service", `UPDATE service_settings SET signups=?,tunnels=?,purchases=?,announcement=?,revision=? WHERE id=1 AND revision=?`, v.PauseSignups, v.PauseTunnels, v.PausePurchases, strings.TrimSpace(v.Announcement), rand.Text(), v.Revision)
}

// Only trusted extensions choose keys. Keep non-personal aggregates separate from account records.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if len(key) == 0 || len(key) > 128 || len(value) > 1<<20 {
		return errors.New("invalid service record")
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO service_records VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}
func (s *Store) Setting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM service_records WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetGrant(ctx context.Context, id string, until int64) error {
	if until != 0 && (until <= time.Now().Unix() || until > 253402300799) {
		return errors.New("invalid grant deadline")
	}
	action := "grant.set"
	if until == 0 {
		action = "grant.remove"
	}
	return s.change(ctx, "admin", action, id, "UPDATE accounts SET grant_until=? WHERE id=?", until, id)
}

func (s *Store) SetNote(ctx context.Context, id, note string) error {
	if len(note) > 4096 || strings.ContainsRune(note, 0) {
		return errors.New("invalid operator note")
	}
	return s.change(ctx, "admin", "note.update", id, `INSERT INTO account_records(account,name,value,updated)
 VALUES(?,'operator_note',?,?) ON CONFLICT(account,name) DO UPDATE SET value=excluded.value,updated=excluded.updated`, id, note, time.Now().Unix())
}

func (s *Store) SignupActivity(ctx context.Context) (attempts, blocked int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT attempts,blocked FROM signup_activity WHERE day=?", time.Now().UTC().Format(time.DateOnly)).Scan(&attempts, &blocked)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

func (s *Store) SearchAccounts(ctx context.Context, query string) ([]Account, error) {
	query = strings.TrimSpace(query)
	if len(query) > 320 {
		return nil, errors.New("query too long")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE
 instr(lower(email),lower(?1))>0 OR instr(lower(id),lower(?1))>0 OR instr(lower(customer),lower(?1))>0
 OR 'account:'||id IN (SELECT token_hash FROM domain_reservations LEFT JOIN aliases USING(domain)
 WHERE instr(domain,lower(?1))>0 OR instr(host,lower(?1))>0)
 ORDER BY id=?1 DESC, email=?1 COLLATE NOCASE DESC,id LIMIT 100`, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

func (s *Store) DeleteRecord(ctx context.Context, id, name string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM account_records WHERE account=? AND name=?", id, name)
	return err
}

type UsageSummary struct{ Bytes, Requests, TodayBytes, TodayRequests, Monthly int64 }

// One snapshot for an operator report, including accounts without traffic.
func (s *Store) UsageSummaries(ctx context.Context, now time.Time) (map[string]UsageSummary, error) {
	day := now.UTC().Format(time.DateOnly)
	rows, err := s.db.QueryContext(ctx, `SELECT a.id,coalesce(sum(t.bytes),0),coalesce(sum(t.requests),0),
 coalesce(sum(t.bytes) FILTER(WHERE t.day=?1),0),coalesce(sum(t.requests) FILTER(WHERE t.day=?1),0),coalesce(l.monthly,0)
 FROM accounts a LEFT JOIN traffic t ON t.owner='account:'||a.id AND t.day>=?2 AND t.day<=?1
 LEFT JOIN allowances l ON l.owner='account:'||a.id GROUP BY a.id`, day, day[:7]+"-01")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]UsageSummary{}
	for rows.Next() {
		var id string
		var v UsageSummary
		if err = rows.Scan(&id, &v.Bytes, &v.Requests, &v.TodayBytes, &v.TodayRequests, &v.Monthly); err != nil {
			return nil, err
		}
		result[id] = v
	}
	return result, rows.Err()
}

type ExportName struct {
	Name      string `json:"name"`
	Host      string `json:"hostname,omitempty"`
	Protected bool   `json:"password_protected"`
	Allow     string `json:"allow,omitempty"`
	Deny      string `json:"deny,omitempty"`
	Expires   int64  `json:"expires,omitempty"`
}

// Export uses an explicit allowlist. Exclude private notes, credential material,
// reservation proofs, raw requests, payment IDs and internal notification state.
type Export struct {
	Version   int          `json:"version"`
	At        time.Time    `json:"exported_at"`
	ID        string       `json:"id"`
	Email     string       `json:"email"`
	Tier      string       `json:"tier,omitempty"`
	Suspended bool         `json:"suspended"`
	Names     []ExportName `json:"names"`
	Devices   []Device     `json:"devices"`
	Traffic   []UsageDay   `json:"daily_traffic_utc"`
	Feedback  string       `json:"latest_feedback,omitempty"`
}

func (s *Store) ExportAccount(ctx context.Context, id string) (Export, error) {
	out := Export{Version: 1, At: time.Now().UTC(), ID: id, Names: []ExportName{}, Devices: []Device{}, Traffic: []UsageDay{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT email,suspended,coalesce((SELECT value FROM account_records WHERE account=id AND name='support'),'') FROM accounts WHERE id=?`, id).Scan(&out.Email, &out.Suspended, &out.Feedback)
	if err != nil {
		return out, err
	}
	query := func(stmt string, param string, add func(*sql.Rows) error) error {
		rows, err := tx.QueryContext(ctx, stmt, param)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err = add(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	owner := "account:" + id
	err = query(`SELECT domain,coalesce(host,''),coalesce(password,'')<>'',coalesce(allowlist,''),coalesce(denylist,''),coalesce(expires,0)
 FROM domain_reservations LEFT JOIN aliases USING(domain) LEFT JOIN visitor_rules USING(domain) WHERE token_hash=? ORDER BY domain`, owner, func(rows *sql.Rows) error {
		var v ExportName
		if err := rows.Scan(&v.Name, &v.Host, &v.Protected, &v.Allow, &v.Deny, &v.Expires); err != nil {
			return err
		}
		out.Names = append(out.Names, v)
		return nil
	})
	if err != nil {
		return out, err
	}
	err = query("SELECT id,label,prefix,scope,expires,last_used FROM devices WHERE account=? ORDER BY label", id, func(rows *sql.Rows) error {
		var d Device
		if err := rows.Scan(&d.ID, &d.Label, &d.Prefix, &d.Scope, &d.Expires, &d.LastUsed); err != nil {
			return err
		}
		out.Devices = append(out.Devices, d)
		return nil
	})
	if err != nil {
		return out, err
	}
	err = query("SELECT day,bytes,requests FROM traffic WHERE owner=? ORDER BY day", owner, func(rows *sql.Rows) error {
		var d UsageDay
		if err := rows.Scan(&d.Day, &d.Bytes, &d.Requests); err != nil {
			return err
		}
		out.Traffic = append(out.Traffic, d)
		return nil
	})
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}
