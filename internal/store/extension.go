package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Portal extensions can persist a small, bounded record per account and key.
// Keys are constants supplied by the extension, never request parameters.
const extensionSchema = `
CREATE TABLE account_records (
 account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 name TEXT NOT NULL, value TEXT NOT NULL CHECK(length(value)<=4096),
 updated INTEGER NOT NULL, PRIMARY KEY(account,name)
);
CREATE INDEX record_recent ON account_records(name,updated DESC);
`

type AccountRecord struct {
	Account, Email, Value string
	Updated               int64
}

func (s *Store) Record(ctx context.Context, id, name string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM account_records WHERE account=? AND name=?", id, name).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func (s *Store) SetRecord(ctx context.Context, id, name, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO account_records(account,name,value,updated)
 VALUES(?,?,?,?) ON CONFLICT(account,name) DO UPDATE SET value=excluded.value,updated=excluded.updated`, id, name, value, time.Now().Unix())
	return err
}

func (s *Store) RecentRecords(ctx context.Context, name string) ([]AccountRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.account,a.email,r.value,r.updated FROM account_records AS r
 JOIN accounts AS a ON a.id=r.account WHERE r.name=? ORDER BY r.updated DESC,r.account LIMIT 100`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []AccountRecord
	for rows.Next() {
		var r AccountRecord
		if err := rows.Scan(&r.Account, &r.Email, &r.Value, &r.Updated); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// MarkShared preserves the first successful share across sessions and relays
// using this database. Never store the URL, visitor or request details.
func (s *Store) MarkShared(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO account_records(account,name,value,updated)
 VALUES(?,'first_share','yes',?) ON CONFLICT(account,name) DO NOTHING`, id, time.Now().Unix())
	return err
}
