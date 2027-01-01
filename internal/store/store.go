package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrDomainTaken = errors.New("domain is already reserved by another token")

type Store struct {
	db *sql.DB
}

type ClientToken struct {
	Hash       string `json:"-"`
	ID         string
	Label      string
	Prefix     string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

type DNSConfig struct {
	Provider  string
	Zone      string
	Target    string
	UpdatedAt time.Time
}

type Reservation struct {
	Domain   string
	Revision string
	LastSeen time.Time
}

func Open(path string) (*Store, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	if err := migrate(ctx, db, schemaMigrations, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, "COMMIT")
		return err
	}); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return &Store{db: db}, nil
}

// Check verifies the pending migrations and counts managed tokens without saving schema changes.
func Check(path string) (int, error) {
	db, err := openDB(path)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	ctx := context.Background()
	var count int
	if err := migrate(ctx, db, schemaMigrations, func(conn *sql.Conn) error {
		if err := conn.QueryRowContext(ctx, countClientTokensQuery).Scan(&count); err != nil {
			return fmt.Errorf("count client tokens: %w", err)
		}
		_, err := conn.ExecContext(ctx, "ROLLBACK")
		return err
	}); err != nil {
		return 0, fmt.Errorf("check sqlite schema: %w", err)
	}
	return count, nil
}

func openDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	for _, pragma := range []string{
		"PRAGMA busy_timeout=5000",
		// Check must also exercise WAL startup, even when no migration writes are pending.
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=FULL",
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("configure sqlite: %w", err)
		}
	}
	return db, nil
}

// Append new migrations in order. Migration 1 adopts existing unversioned databases.
var schemaMigrations = []string{`
		CREATE TABLE IF NOT EXISTS domain_reservations (
			domain TEXT PRIMARY KEY,
			token_hash TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			last_seen_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS domain_reservations_token
			ON domain_reservations(token_hash);
		CREATE TABLE IF NOT EXISTS client_tokens (
			id TEXT PRIMARY KEY,
			label TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			prefix TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			last_used_at INTEGER
		);
		CREATE TABLE IF NOT EXISTS dns_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			provider TEXT NOT NULL,
			zone TEXT NOT NULL,
			target TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		);
`, accountSchema, `
ALTER TABLE accounts ADD COLUMN subscription TEXT NOT NULL DEFAULT '';
ALTER TABLE accounts ADD COLUMN paid_through INTEGER NOT NULL DEFAULT 0;
`, `
ALTER TABLE accounts ADD COLUMN checkout_attempt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts RENAME COLUMN checked TO next_check;
`, `
ALTER TABLE accounts ADD COLUMN customer_attempt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN customer_email TEXT NOT NULL DEFAULT '';
`, `
ALTER TABLE accounts ADD COLUMN customer_pending INTEGER NOT NULL DEFAULT 0;
`, `
ALTER TABLE domain_reservations ADD COLUMN revision TEXT NOT NULL DEFAULT '';
UPDATE domain_reservations SET revision=lower(hex(randomblob(16)));
`, managementSchema, extensionSchema, serviceSchema}

func migrate(ctx context.Context, db *sql.DB, migrations []string, finish func(*sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Serialize schema changes even if two processes open the database concurrently.
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")
	var current int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	if current < 0 || current > len(migrations) {
		return fmt.Errorf("database schema version %d is unsupported by this release (expected 0–%d)", current, len(migrations))
	}
	for index := current; index < len(migrations); index++ {
		if _, err := conn.ExecContext(ctx, migrations[index]); err != nil {
			return fmt.Errorf("apply schema version %d: %w", index+1, err)
		}
	}
	if current != len(migrations) {
		if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", len(migrations))); err != nil {
			return err
		}
	}
	return finish(conn)
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) Reserve(ctx context.Context, domain, tokenHash string) error {
	now := time.Now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner string
	err = tx.QueryRowContext(ctx, "SELECT token_hash FROM domain_reservations WHERE domain = ?", domain).Scan(&owner)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var retired bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM retired_names WHERE domain=? AND expires>?)", domain, now).Scan(&retired); err != nil {
			return err
		}
		if retired {
			return ErrDomainTaken
		}
		// A new claim needs a fresh revision even if the same owner reclaims
		// the name in the same second. Reconnects keep the original revision.
		if _, err = tx.ExecContext(ctx, `INSERT INTO domain_reservations(domain, token_hash, created_at, last_seen_at, revision)
			VALUES (?, ?, ?, ?, lower(hex(randomblob(16))))`, domain, tokenHash, now, now); err != nil {
			return err
		}
		if id, ok := strings.CutPrefix(tokenHash, "account:"); ok {
			if err = audit(ctx, tx, id, "reserve", domain); err != nil {
				return err
			}
		}
	case err != nil:
		return err
	case owner != tokenHash:
		return ErrDomainTaken
	default:
		if _, err = tx.ExecContext(ctx, "UPDATE domain_reservations SET last_seen_at = ? WHERE domain = ?", now, domain); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Reservations(ctx context.Context, prefix string) ([]Reservation, error) {
	return s.queryReservations(ctx, `SELECT domain, last_seen_at, revision FROM domain_reservations
		WHERE domain >= ? AND domain < ? ORDER BY domain LIMIT 100`, prefix, prefix+"{")
}

func (s *Store) OwnedReservations(ctx context.Context, owner string) ([]Reservation, error) {
	return s.queryReservations(ctx, `SELECT domain, last_seen_at, revision FROM domain_reservations
		WHERE token_hash = ? ORDER BY domain`, owner)
}

func (s *Store) queryReservations(ctx context.Context, query string, args ...any) ([]Reservation, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var reservations []Reservation
	for rows.Next() {
		var value Reservation
		var lastSeen int64
		if err := rows.Scan(&value.Domain, &lastSeen, &value.Revision); err != nil {
			return nil, err
		}
		value.LastSeen = time.Unix(lastSeen, 0).UTC()
		reservations = append(reservations, value)
	}
	return reservations, rows.Err()
}

func (s *Store) ReleaseReservation(ctx context.Context, domain, revision string) (bool, error) {
	return changed(s.change(ctx, "admin", "release", domain,
		"DELETE FROM domain_reservations WHERE domain = ? AND revision = ? AND revision <> ''", domain, revision))
}

func (s *Store) HasReservation(ctx context.Context, domain string) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM domain_reservations WHERE domain = ?)", domain).Scan(&exists)
	return exists, err
}

func (s *Store) CountReservations(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM domain_reservations").Scan(&count)
	return count, err
}

func (s *Store) CreateClientToken(ctx context.Context, id, label, tokenHash, prefix string) error {
	return s.change(ctx, "admin", "create", id, `INSERT INTO client_tokens(id, label, token_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)`, id, label, tokenHash, prefix, time.Now().Unix())
}

func (s *Store) AuthenticateClientToken(ctx context.Context, tokenHash string) (bool, error) {
	result, err := s.db.ExecContext(ctx, "UPDATE client_tokens SET last_used_at = ? WHERE token_hash = ?", time.Now().Unix(), tokenHash)
	if err != nil {
		return false, err
	}
	matched, err := result.RowsAffected()
	return matched == 1, err
}

func (s *Store) ListClientTokens(ctx context.Context) ([]ClientToken, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, label, prefix, created_at, last_used_at, token_hash FROM client_tokens ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []ClientToken
	for rows.Next() {
		var token ClientToken
		var createdAt int64
		var lastUsedAt sql.NullInt64
		if err := rows.Scan(&token.ID, &token.Label, &token.Prefix, &createdAt, &lastUsedAt, &token.Hash); err != nil {
			return nil, err
		}
		token.CreatedAt = time.Unix(createdAt, 0).UTC()
		if lastUsedAt.Valid {
			value := time.Unix(lastUsedAt.Int64, 0).UTC()
			token.LastUsedAt = &value
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

func (s *Store) DeleteClientToken(ctx context.Context, id string) (bool, error) {
	return changed(s.change(ctx, "admin", "revoke", id, "DELETE FROM client_tokens WHERE id = ?", id))
}

func (s *Store) ClientTokenHash(ctx context.Context, id string) (string, error) {
	var tokenHash string
	err := s.db.QueryRowContext(ctx, "SELECT token_hash FROM client_tokens WHERE id = ?", id).Scan(&tokenHash)
	return tokenHash, err
}

const countClientTokensQuery = "SELECT COUNT(*) FROM client_tokens"

func (s *Store) CountClientTokens(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, countClientTokensQuery).Scan(&count)
	return count, err
}

func (s *Store) DNSConfig(ctx context.Context) (DNSConfig, error) {
	var config DNSConfig
	var updatedAt int64
	err := s.db.QueryRowContext(ctx, "SELECT provider, zone, target, updated_at FROM dns_config WHERE id = 1").Scan(&config.Provider, &config.Zone, &config.Target, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSConfig{Provider: "manual"}, nil
	}
	if err != nil {
		return DNSConfig{}, err
	}
	config.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return config, nil
}

func (s *Store) SetDNSConfig(ctx context.Context, config DNSConfig) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO dns_config(id, provider, zone, target, updated_at)
		VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET provider = excluded.provider, zone = excluded.zone, target = excluded.target, updated_at = excluded.updated_at
	`, config.Provider, config.Zone, config.Target, time.Now().Unix())
	return err
}
