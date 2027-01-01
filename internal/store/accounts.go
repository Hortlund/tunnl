package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Account reservations use an opaque, stable "account:" owner, disjoint from
// the hex token hashes used by older clients. No legacy rows need rewriting.
const accountSchema = `
CREATE TABLE accounts (
 id TEXT PRIMARY KEY, identity TEXT UNIQUE NOT NULL, issuer TEXT NOT NULL, email TEXT NOT NULL,
 customer TEXT UNIQUE, plan TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
 valid_until INTEGER NOT NULL DEFAULT 0, suspended INTEGER NOT NULL DEFAULT 0,
 token_hash TEXT UNIQUE, prefix TEXT NOT NULL DEFAULT '', checked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX account_check ON accounts(checked) WHERE customer IS NOT NULL;
CREATE TABLE audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
 actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL
);
`

type Entitlement struct {
	Status       string `json:"status"`
	ValidUntil   int64  `json:"valid_until"`
	Subscription string `json:"-"`
	PaidThrough  int64  `json:"-"`
}

type Account struct {
	GrantUntil int64 `json:"-"`
	Entitlement
	CustomerAttempt int64  `json:"-"`
	CustomerEmail   string `json:"-"`
	CustomerPending bool   `json:"-"`
	CheckoutAttempt int64  `json:"-"`
	Issuer          string `json:"-"`
	ID              string `json:"id"`
	Email           string `json:"email"`
	Customer        string `json:"customer,omitempty"`
	Plan            string `json:"-"`
	Suspended       bool   `json:"suspended"`
	Prefix          string `json:"prefix"`
}

func (a Account) Owner() string { return "account:" + a.ID }

type Event struct {
	At     int64  `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target"`
}

func audit(ctx context.Context, tx *sql.Tx, actor, action, target string) error {
	if name, ok := ctx.Value(actorKey{}).(string); ok && actor == "admin" {
		actor = name
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO audit(at,actor,action,target) VALUES (?,?,?,?)", time.Now().Unix(), actor, action, target); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM audit WHERE id <= last_insert_rowid()-10000")
	return err
}

func (s *Store) Audit(ctx context.Context) ([]Event, error) {
	return s.auditEvents(ctx, 100)
}
func (s *Store) auditEvents(ctx context.Context, limit int) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT at,actor,action,target FROM audit ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.At, &e.Actor, &e.Action, &e.Target); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

const accountColumns = "id,issuer,email,coalesce(customer,''),plan,status,valid_until,suspended,prefix,subscription,paid_through,checkout_attempt,customer_attempt,customer_email,customer_pending,grant_until"

func scanAccount(row interface{ Scan(...any) error }) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Issuer, &a.Email, &a.Customer, &a.Plan, &a.Status, &a.ValidUntil, &a.Suspended, &a.Prefix, &a.Subscription, &a.PaidThrough, &a.CheckoutAttempt, &a.CustomerAttempt, &a.CustomerEmail, &a.CustomerPending, &a.GrantUntil)
	return a, err
}

func (s *Store) SignIn(ctx context.Context, issuer, identity, email string) (Account, error) {
	return s.SignInLimited(ctx, issuer, identity, email, "", false, 0)
}

var ErrSignup = errors.New("signup unavailable")

func (s *Store) SignInLimited(ctx context.Context, issuer, identity, email, peer string, unique bool, daily int) (Account, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, err
	}
	defer tx.Rollback()
	var known, paused bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM accounts WHERE identity=?),signups FROM service_settings WHERE id=1", identity).Scan(&known, &paused); err != nil {
		return Account{}, err
	}
	blocked := !known && paused
	if unique && !blocked {
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM accounts WHERE issuer=? AND email=? COLLATE NOCASE AND identity<>?)", issuer, email, identity).Scan(&blocked); err != nil {
			return Account{}, err
		}
	}
	if !known {
		day := time.Now().UTC().Format(time.DateOnly)
		if daily > 0 && !blocked {
			var count int
			if err = tx.QueryRowContext(ctx, `INSERT INTO signup_limits VALUES(?,?,1) ON CONFLICT(peer,day) DO UPDATE SET count=count+1 RETURNING count`, peer, day).Scan(&count); err != nil {
				return Account{}, err
			}
			blocked = count > daily
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO signup_activity VALUES(?,1,?) ON CONFLICT(day) DO UPDATE SET attempts=attempts+1,blocked=blocked+excluded.blocked`, day, blocked); err != nil {
			return Account{}, err
		}
	}
	if blocked {
		if err = tx.Commit(); err != nil {
			return Account{}, err
		}
		return Account{}, ErrSignup
	}
	a, err := scanAccount(tx.QueryRowContext(ctx, `INSERT INTO accounts(id,issuer,identity,email) VALUES (?,?,?,?)
 ON CONFLICT(identity) DO UPDATE SET email=excluded.email RETURNING `+accountColumns, rand.Text(), issuer, identity, email))
	if err != nil {
		return Account{}, err
	}
	if err = audit(ctx, tx, a.ID, "sign-in", a.ID); err != nil {
		return Account{}, err
	}
	return a, tx.Commit()
}

// RevokeIdentity invalidates the last verified email and credentials together.
// Never provision an account for a rejected login or change operator suspension.
func (s *Store) RevokeIdentity(ctx context.Context, identity string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, `UPDATE accounts SET email='',token_hash=NULL,prefix='' WHERE identity=? RETURNING id`, identity).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM devices WHERE account=?", id); err != nil {
		return "", err
	}
	if err = audit(ctx, tx, "oidc", "identity.revoked", id); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func (s *Store) Account(ctx context.Context, id string) (Account, error) {
	return scanAccount(s.db.QueryRowContext(ctx, "SELECT "+accountColumns+" FROM accounts WHERE id=?", id))
}
func (s *Store) AccountByToken(ctx context.Context, hash string) (Account, error) {
	return scanAccount(s.db.QueryRowContext(ctx, "SELECT "+accountColumns+" FROM accounts WHERE token_hash=?", hash))
}
func (s *Store) AccountByCustomer(ctx context.Context, customer string) (Account, error) {
	return scanAccount(s.db.QueryRowContext(ctx, "SELECT "+accountColumns+" FROM accounts WHERE customer=?", customer))
}
func (s *Store) Accounts(ctx context.Context, after string) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+accountColumns+" FROM accounts WHERE id>? ORDER BY id LIMIT 100", after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	accounts := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	}
	return accounts, rows.Err()
}

// Claim a bounded batch for five minutes. Keep the earliest expiring grants
// ahead of inactive customers even when there is a large checkout backlog.
func (s *Store) DueCustomers(ctx context.Context, now time.Time) ([]string, error) {
	// A missed payment notification can leave any customer without a valid
	// grant. Give the five oldest due checks in that group a turn even when
	// renewals fill the queue. Failed claims rejoin after five minutes.
	rows, err := s.db.QueryContext(ctx, `WITH recovery AS (
        SELECT id FROM accounts WHERE customer IS NOT NULL AND next_check<=?2
        AND (status<>'active' OR valid_until<=?2) ORDER BY next_check, id LIMIT 5
    )
    UPDATE accounts SET next_check=?1 WHERE id IN
        (SELECT id FROM accounts WHERE customer IS NOT NULL AND next_check<=?2
         ORDER BY id IN (SELECT id FROM recovery) DESC,
                  (status='active' AND valid_until>?2) DESC,
                  CASE WHEN valid_until>?2 THEN valid_until END, next_check, id LIMIT 50)
        RETURNING customer,valid_until,status='active' AND valid_until>?2`, now.Add(5*time.Minute).Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type check struct {
		customer string
		until    int64
		active   bool
	}
	var batch []check
	for rows.Next() {
		var c check
		if err := rows.Scan(&c.customer, &c.until, &c.active); err != nil {
			return nil, err
		}
		batch = append(batch, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// SQLite does not guarantee RETURNING order.
	slices.SortStableFunc(batch, func(a, b check) int {
		if a.active != b.active {
			if a.active {
				return -1
			}
			return 1
		}
		if !a.active {
			return 0
		}
		return cmp.Compare(a.until, b.until)
	})
	ids := make([]string, len(batch))
	for i, c := range batch {
		ids[i] = c.customer
	}
	return ids, nil
}

func (s *Store) AdvanceCheckout(ctx context.Context, a Account) error {
	return s.change(ctx, "billing", "checkout.failed", a.ID,
		"UPDATE accounts SET checkout_attempt=checkout_attempt+1 WHERE id=? AND customer=? AND checkout_attempt=?", a.ID, a.Customer, a.CheckoutAttempt)
}

func (s *Store) change(ctx context.Context, actor, action, target, query string, args ...any) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	if action != "" {
		if err = audit(ctx, tx, actor, action, target); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BeginCustomer pins the only mutable creation parameter to this attempt's key.
func (s *Store) BeginCustomer(ctx context.Context, a Account) error {
	return s.change(ctx, "billing", "", a.ID,
		"UPDATE accounts SET customer_pending=1,customer_email=? WHERE id=? AND customer IS NULL AND customer_pending=0 AND customer_attempt=?", a.Email, a.ID, a.CustomerAttempt)
}

func (s *Store) AdvanceCustomer(ctx context.Context, a Account, rejectedEmail bool) error {
	return s.change(ctx, "billing", "customer.failed", a.ID,
		`UPDATE accounts SET customer_attempt=customer_attempt+1, customer_pending=0,
		 customer_email=CASE WHEN ? THEN '' ELSE customer_email END
		 WHERE id=? AND customer IS NULL AND customer_pending=1 AND customer_attempt=?`, rejectedEmail, a.ID, a.CustomerAttempt)
}

func (s *Store) BindCustomer(ctx context.Context, id, customer string) error {
	// Start at the current time so a new customer cannot jump ahead of older overdue checks.
	return s.change(ctx, id, "customer", id, "UPDATE accounts SET customer=?,customer_email='',customer_attempt=0,customer_pending=0,next_check=? WHERE id=? AND customer IS NULL", customer, time.Now().Unix(), id)
}
func (s *Store) SetPlan(ctx context.Context, a Account, plan string, grant Entitlement) error {
	action := ""
	if a.Status != grant.Status || a.Plan != plan {
		action = "subscription." + grant.Status
	}
	now := time.Now()
	next := now.Add(time.Hour)
	switch grant.Status {
	case "inactive":
		next = now.Add(24 * time.Hour)
	case "active":
		if grant.ValidUntil <= next.Add(5*time.Minute).Unix() {
			next = now.Add(5 * time.Minute)
		}
	}
	return s.change(ctx, "billing", action, a.ID, `UPDATE accounts SET plan=?,status=?,valid_until=?,subscription=?,paid_through=?,next_check=?
        WHERE id=? AND customer=?`, plan, grant.Status, grant.ValidUntil, grant.Subscription, grant.PaidThrough, next.Unix(), a.ID, a.Customer)
}
func (s *Store) SetSuspended(ctx context.Context, id string, suspended bool) error {
	action := "resume"
	if suspended {
		action = "suspend"
	}
	return s.change(ctx, "admin", action, id, "UPDATE accounts SET suspended=? WHERE id=?", suspended, id)
}
func (s *Store) SetAccountToken(ctx context.Context, id, hash, prefix string) error {
	action := "issue"
	if hash == "" {
		action = "revoke"
	}
	return s.change(ctx, id, action, id, "UPDATE accounts SET token_hash=nullif(?,''),prefix=? WHERE id=?", hash, prefix, id)
}

func (s *Store) OwnedDomains(ctx context.Context, owner string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT domain FROM domain_reservations WHERE token_hash=? ORDER BY domain", owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (s *Store) ReleaseOwned(ctx context.Context, a Account, domain, revision string) error {
	return s.change(ctx, a.ID, "release", domain,
		"DELETE FROM domain_reservations WHERE token_hash=? AND domain=? AND revision=? AND revision<>''", a.Owner(), domain, revision)
}

// Rotate keeps the managed ID and transfers reservations atomically. Legacy
// bootstrap credentials remain operator-managed and have no managed ID.
func (s *Store) Rotate(ctx context.Context, id, old, hash, prefix string) (ClientToken, error) {
	var token ClientToken
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ClientToken{}, err
	}
	defer tx.Rollback()
	var createdAt int64
	if err = tx.QueryRowContext(ctx, "UPDATE client_tokens SET token_hash=?,prefix=?,last_used_at=NULL WHERE id=? AND token_hash=? RETURNING id,label,prefix,created_at", hash, prefix, id, old).Scan(&token.ID, &token.Label, &token.Prefix, &createdAt); err != nil {
		return ClientToken{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE domain_reservations SET token_hash=? WHERE token_hash=?", hash, old); err != nil {
		return ClientToken{}, err
	}
	if err = audit(ctx, tx, "admin", "rotate", id); err != nil {
		return ClientToken{}, err
	}
	token.CreatedAt = time.Unix(createdAt, 0).UTC()
	return token, tx.Commit()
}

func changed(err error) (bool, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
