package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type Alias struct {
	Host, Domain, Owner, Proof string
	Until                      int64
}

func (s *Store) SetAlias(ctx context.Context, a Account, domain, revision, host string) error {
	if host == "" {
		return s.change(ctx, a.ID, "alias.remove", domain, `DELETE FROM aliases WHERE domain=? AND EXISTS(SELECT 1 FROM domain_reservations WHERE domain=? AND revision=? AND token_hash=?)`, domain, domain, revision, a.Owner())
	}
	return s.change(ctx, a.ID, "alias.verify", domain, `INSERT INTO aliases(host,domain,proof,verified_until)
 SELECT ?,domain,revision,? FROM domain_reservations WHERE domain=? AND revision=? AND token_hash=?
 ON CONFLICT(domain) DO UPDATE SET host=excluded.host,proof=excluded.proof,verified_until=excluded.verified_until`, host, time.Now().Add(24*time.Hour).Unix(), domain, revision, a.Owner())
}
func (s *Store) Alias(ctx context.Context, host string) (v Alias, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT host,domain,token_hash,proof,verified_until FROM aliases JOIN domain_reservations USING(domain)
 WHERE host=? AND proof=revision AND verified_until>?`, host, time.Now().Unix()).Scan(&v.Host, &v.Domain, &v.Owner, &v.Proof, &v.Until)
	return
}
func (s *Store) AliasHost(ctx context.Context, domain, proof string) (string, error) {
	var host string
	err := s.db.QueryRowContext(ctx, `SELECT host FROM aliases WHERE domain=? AND proof=?`, domain, proof).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return host, err
}
func (s *Store) AliasBatch(ctx context.Context, after string) ([]Alias, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host,domain,proof FROM aliases WHERE verified_until<? AND host>? ORDER BY host LIMIT 50`, time.Now().Add(12*time.Hour).Unix(), after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var batch []Alias
	for rows.Next() {
		var v Alias
		if err = rows.Scan(&v.Host, &v.Domain, &v.Proof); err != nil {
			return nil, err
		}
		batch = append(batch, v)
	}
	return batch, rows.Err()
}
func (s *Store) RenewAlias(ctx context.Context, v Alias) error {
	_, err := s.db.ExecContext(ctx, "UPDATE aliases SET verified_until=? WHERE host=? AND domain=? AND proof=?", time.Now().Add(24*time.Hour).Unix(), v.Host, v.Domain, v.Proof)
	return err
}
