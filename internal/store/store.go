// Package store keeps the gate's durable state in an embedded SQLite file:
// deduplication keys, the delivery outbox and quarantined events.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// ErrDuplicate means the event was already accepted within the dedupe window.
var ErrDuplicate = errors.New("store: duplicate event")

// ErrNotFound means no record has the given id.
var ErrNotFound = errors.New("store: not found")

// Store is the gate's database.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS seen (
	source_id TEXT NOT NULL,
	key       TEXT NOT NULL,
	seen_at   INTEGER NOT NULL,
	PRIMARY KEY (source_id, key)
);
CREATE INDEX IF NOT EXISTS seen_at_idx ON seen(seen_at);

CREATE TABLE IF NOT EXISTS outbox (
	envelope_id     TEXT PRIMARY KEY,
	source_id       TEXT NOT NULL,
	url             TEXT NOT NULL,
	envelope        BLOB NOT NULL,
	attempts        INTEGER NOT NULL DEFAULT 0,
	next_attempt_at INTEGER NOT NULL,
	last_error      TEXT NOT NULL DEFAULT '',
	created_at      INTEGER NOT NULL,
	destination     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS quarantine (
	envelope_id TEXT PRIMARY KEY,
	source_id   TEXT NOT NULL,
	event_type  TEXT NOT NULL,
	url         TEXT NOT NULL,
	reason      TEXT NOT NULL,
	envelope    BLOB NOT NULL,
	original    BLOB,
	status      TEXT NOT NULL DEFAULT 'held',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL,
	destination TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS quarantine_status_idx ON quarantine(status, created_at);
`

// addedColumns are columns newer than the first release, added to databases
// created before them. Each needs a default, so that an older gate can still
// write to the file.
var addedColumns = []struct{ table, column, def string }{
	{"outbox", "destination", "TEXT NOT NULL DEFAULT ''"},
	{"quarantine", "destination", "TEXT NOT NULL DEFAULT ''"},
}

// lateSchema needs the added columns. Deliveries are read one lane at a
// time, so the old index over all due rows is no longer used.
const lateSchema = `
CREATE INDEX IF NOT EXISTS outbox_lane_idx ON outbox(destination, url, next_attempt_at, created_at);
DROP INDEX IF EXISTS outbox_due_idx;
`

// migrate creates missing tables, columns and indexes. Once a database is
// up to date it writes nothing.
func migrate(db *sql.DB) error {
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	if missing, err := missingColumns(db); err != nil {
		return err
	} else if len(missing) > 0 {
		if err := addColumns(db); err != nil {
			return err
		}
	}
	_, err := db.Exec(lateSchema)
	return err
}

// addColumns looks again inside a write transaction, since another process
// (the server, or a gate quarantine command) may be migrating the same file.
func addColumns(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	missing, err := missingColumns(tx)
	if err != nil {
		return err
	}
	for _, ddl := range missing {
		if _, err := tx.Exec(ddl); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// missingColumns returns the statements that add the columns db lacks.
func missingColumns(db interface {
	QueryRow(string, ...any) *sql.Row
}) ([]string, error) {
	var out []string
	for _, c := range addedColumns {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			out = append(out, `ALTER TABLE `+c.table+` ADD COLUMN `+c.column+` `+c.def)
		}
	}
	return out, nil
}

// Open opens or creates the database at path. Use ":memory:" in tests.
func Open(path string) (*Store, error) {
	dsn := path
	if path == ":memory:" {
		// A shared in-memory database, so every pooled connection sees it.
		dsn = "file::memory:?cache=shared"
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dsn += sep + "_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		db.SetMaxOpenConns(1)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: initialise %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB returns the underlying database, for packages that keep their own
// tables in the same file (the UI's event history).
func (s *Store) DB() *sql.DB { return s.db }

// Ping checks the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Seen reports whether any of keys was recorded for source since after.
// It is a cheap early check; Commit is authoritative.
func (s *Store) Seen(ctx context.Context, source string, keys []string, after time.Time) (bool, error) {
	for _, k := range keys {
		var n int
		err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM seen WHERE source_id = ? AND key = ? AND seen_at >= ?`,
			source, k, after.UnixMilli()).Scan(&n)
		if err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	return false, nil
}

// Commit is the atomic record of one accepted event.
type Commit struct {
	Source      string
	Keys        []string  // dedupe keys
	DedupeAfter time.Time // keys older than this do not count as duplicates
	At          time.Time
	Action      string // deliver, drop or quarantine
	EnvelopeID  string
	EventType   string
	Destination string // named destination, or "" for the source's default
	URL         string // delivery URL; empty for a named destination, whose URL is in the config
	Envelope    []byte
	Reason      string // quarantine reason
	Original    []byte // raw body, kept only when retain_original is on
}

// Commit records the dedupe keys and, depending on the action, queues the
// envelope for delivery or holds it in quarantine, all in one transaction.
// It returns ErrDuplicate if any key was already seen inside the window.
func (s *Store) Commit(ctx context.Context, c Commit) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, k := range c.Keys {
		var seenAt int64
		err := tx.QueryRowContext(ctx, `SELECT seen_at FROM seen WHERE source_id = ? AND key = ?`, c.Source, k).Scan(&seenAt)
		switch {
		case err == nil && seenAt >= c.DedupeAfter.UnixMilli():
			return ErrDuplicate
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO seen(source_id, key, seen_at) VALUES(?, ?, ?)
			 ON CONFLICT(source_id, key) DO UPDATE SET seen_at = excluded.seen_at`,
			c.Source, k, c.At.UnixMilli()); err != nil {
			return err
		}
	}

	now := c.At.UnixMilli()
	switch c.Action {
	case "deliver":
		_, err = tx.ExecContext(ctx,
			`INSERT INTO outbox(envelope_id, source_id, destination, url, envelope, next_attempt_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)`,
			c.EnvelopeID, c.Source, c.Destination, c.URL, c.Envelope, now, now)
	case "quarantine":
		_, err = tx.ExecContext(ctx,
			`INSERT INTO quarantine(envelope_id, source_id, event_type, destination, url, reason, envelope, original, created_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.EnvelopeID, c.Source, c.EventType, c.Destination, c.URL, c.Reason, c.Envelope, c.Original, now, now)
	case "drop":
	default:
		return fmt.Errorf("store: unknown action %q", c.Action)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// PruneSeen deletes dedupe keys recorded before t.
func (s *Store) PruneSeen(ctx context.Context, before time.Time) (int64, error) {
	r, err := s.db.ExecContext(ctx, `DELETE FROM seen WHERE seen_at < ?`, before.UnixMilli())
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// OutboxItem is one envelope waiting for delivery.
type OutboxItem struct {
	EnvelopeID string
	SourceID   string
	Lane
	Envelope  []byte
	Attempts  int
	LastError string
}

// Lane identifies the envelopes that wait for each other: all of those for
// one named destination, or for one URL when no destination is named.
type Lane struct {
	Destination string // name in the config, or ""
	URL         string // set only when Destination is ""
}

// LaneDue is a lane with envelopes waiting, and when the first one is due.
type LaneDue struct {
	Lane
	Next time.Time
}

// Lanes returns every lane with envelopes waiting. It makes one index
// lookup per lane, so a long queue does not make it slower.
func (s *Store) Lanes(ctx context.Context) ([]LaneDue, error) {
	var out []LaneDue
	var l LaneDue
	for op := ">="; ; op = ">" {
		var next int64
		err := s.db.QueryRowContext(ctx,
			`SELECT destination, url, next_attempt_at FROM outbox WHERE (destination, url) `+op+` (?, ?)
			 ORDER BY destination, url, next_attempt_at LIMIT 1`,
			l.Destination, l.URL).Scan(&l.Destination, &l.URL, &next)
		if errors.Is(err, sql.ErrNoRows) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		l.Next = time.UnixMilli(next)
		out = append(out, l)
	}
}

// Due returns up to limit of a lane's items whose next attempt is due at
// now, in delivery order.
func (s *Store) Due(ctx context.Context, lane Lane, now time.Time, limit int) ([]OutboxItem, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT envelope_id, source_id, envelope, attempts, last_error FROM outbox
		 WHERE destination = ? AND url = ? AND next_attempt_at <= ? ORDER BY next_attempt_at, created_at, rowid LIMIT ?`,
		lane.Destination, lane.URL, now.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []OutboxItem
	for rows.Next() {
		it := OutboxItem{Lane: lane}
		if err := rows.Scan(&it.EnvelopeID, &it.SourceID, &it.Envelope, &it.Attempts, &it.LastError); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Delivered removes a delivered envelope from the outbox.
func (s *Store) Delivered(ctx context.Context, id string) error {
	return s.exec1(ctx, `DELETE FROM outbox WHERE envelope_id = ?`, id)
}

// Retry records a failed attempt and schedules the next one.
func (s *Store) Retry(ctx context.Context, id string, attempts int, next time.Time, lastErr string) error {
	return s.exec1(ctx, `UPDATE outbox SET attempts = ?, next_attempt_at = ?, last_error = ? WHERE envelope_id = ?`,
		attempts, next.UnixMilli(), lastErr, id)
}

// FailToQuarantine moves an undeliverable envelope from the outbox to
// quarantine, replacing its stored envelope with env. An envelope that was
// released earlier goes back to held.
func (s *Store) FailToQuarantine(ctx context.Context, id, eventType, reason string, env []byte, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var source string
	var lane Lane
	if err := tx.QueryRowContext(ctx, `SELECT source_id, destination, url FROM outbox WHERE envelope_id = ?`, id).
		Scan(&source, &lane.Destination, &lane.URL); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE envelope_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO quarantine(envelope_id, source_id, event_type, destination, url, reason, envelope, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(envelope_id) DO UPDATE SET
		   status = 'held', destination = excluded.destination, url = excluded.url, reason = excluded.reason, envelope = excluded.envelope, updated_at = excluded.updated_at`,
		id, source, eventType, lane.Destination, lane.URL, reason, env, at.UnixMilli(), at.UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

// OutboxDepth returns the number of envelopes waiting for delivery.
func (s *Store) OutboxDepth(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&n)
	return n, err
}

// Quarantined is one held event.
type Quarantined struct {
	EnvelopeID string    `json:"envelope_id"`
	SourceID   string    `json:"source_id"`
	EventType  string    `json:"event_type"`
	Reason     string    `json:"reason"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	// Destination is where a release sends it: a named destination, or ""
	// for the source's default, whose address is then in URL.
	Destination string `json:"destination,omitempty"`
	URL         string `json:"-"`
	Envelope    []byte `json:"-"`
	Original    []byte `json:"-"`
}

// Quarantine statuses.
const (
	StatusHeld     = "held"
	StatusReleased = "released"
	StatusDropped  = "dropped"
)

// ListQuarantine returns quarantined events with status (all if empty),
// newest first.
func (s *Store) ListQuarantine(ctx context.Context, status string, limit int) ([]Quarantined, error) {
	q := `SELECT envelope_id, source_id, event_type, reason, status, created_at, updated_at FROM quarantine`
	args := []any{}
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC, envelope_id LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Quarantined
	for rows.Next() {
		var r Quarantined
		var c, u int64
		if err := rows.Scan(&r.EnvelopeID, &r.SourceID, &r.EventType, &r.Reason, &r.Status, &c, &u); err != nil {
			return nil, err
		}
		r.CreatedAt, r.UpdatedAt = time.UnixMilli(c).UTC(), time.UnixMilli(u).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// QuarantineCounts returns how many quarantined events have each status.
func (s *Store) QuarantineCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM quarantine GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// GetQuarantine returns one quarantined event with its envelope.
func (s *Store) GetQuarantine(ctx context.Context, id string) (*Quarantined, error) {
	var r Quarantined
	var c, u int64
	err := s.db.QueryRowContext(ctx,
		`SELECT envelope_id, source_id, event_type, reason, status, created_at, updated_at, destination, url, envelope, original
		 FROM quarantine WHERE envelope_id = ?`, id).
		Scan(&r.EnvelopeID, &r.SourceID, &r.EventType, &r.Reason, &r.Status, &c, &u, &r.Destination, &r.URL, &r.Envelope, &r.Original)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt, r.UpdatedAt = time.UnixMilli(c).UTC(), time.UnixMilli(u).UTC()
	return &r, nil
}

// ErrNotHeld means the event was already released or dropped.
var ErrNotHeld = errors.New("store: event is not held")

// Release queues a held event for delivery to lane with the given (updated)
// envelope and marks it released.
func (s *Store) Release(ctx context.Context, id string, lane Lane, env []byte, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var status, source string
	err = tx.QueryRowContext(ctx, `SELECT status, source_id FROM quarantine WHERE envelope_id = ?`, id).Scan(&status, &source)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != StatusHeld {
		return ErrNotHeld
	}
	ms := at.UnixMilli()
	if _, err := tx.ExecContext(ctx, `UPDATE quarantine SET status = ?, updated_at = ?, envelope = ?, destination = ?, url = ? WHERE envelope_id = ?`,
		StatusReleased, ms, env, lane.Destination, lane.URL, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO outbox(envelope_id, source_id, destination, url, envelope, next_attempt_at, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(envelope_id) DO UPDATE SET destination = excluded.destination, url = excluded.url, envelope = excluded.envelope, attempts = 0, next_attempt_at = excluded.next_attempt_at`,
		id, source, lane.Destination, lane.URL, env, ms, ms); err != nil {
		return err
	}
	return tx.Commit()
}

// Drop marks a held event as dropped. The record is kept for audit.
func (s *Store) Drop(ctx context.Context, id string, at time.Time) error {
	r, err := s.db.ExecContext(ctx, `UPDATE quarantine SET status = ?, updated_at = ? WHERE envelope_id = ? AND status = ?`,
		StatusDropped, at.UnixMilli(), id, StatusHeld)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		if _, err := s.GetQuarantine(ctx, id); err != nil {
			return err
		}
		return ErrNotHeld
	}
	return nil
}

func (s *Store) exec1(ctx context.Context, q string, args ...any) error {
	r, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
