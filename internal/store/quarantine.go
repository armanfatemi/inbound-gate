package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// Quarantined is one event in quarantine.
type Quarantined struct {
	EnvelopeID string    `json:"envelope_id"`
	SourceID   string    `json:"source_id"`
	EventType  string    `json:"event_type"`
	Rule       string    `json:"rule,omitempty"`
	Reason     string    `json:"reason"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	URL        string    `json:"-"`
	Envelope   []byte    `json:"-"` // empty once the stored text was deleted
	Original   []byte    `json:"-"`
}

// HeldSince is when the event was last put in quarantine. A released event
// whose delivery fails is held again from that moment, not from the first.
func (q Quarantined) HeldSince() time.Time {
	if q.Status == StatusHeld {
		return q.UpdatedAt
	}
	return q.CreatedAt
}

// Quarantine statuses.
const (
	StatusHeld     = "held"
	StatusReleased = "released"
	StatusDropped  = "dropped"
	StatusExpired  = "expired" // held longer than quarantine.retention
)

// ruleOf is SQL for the rule recorded in a stored envelope, or an empty
// string when the envelope is not JSON.
func ruleOf(envelope string) string {
	text := "CAST(" + envelope + " AS TEXT)"
	return "CASE WHEN json_valid(" + text + ") THEN COALESCE(json_extract(" + text + ", '$.policy.rule'), '') ELSE '' END"
}

// migrate upgrades databases written by older versions. v0.1.0 had no rule
// column; it is filled in from the stored envelopes. The server and the CLI
// may open the file at the same time, so the check is repeated under the
// write lock.
func migrate(db *sql.DB) error {
	type querier interface {
		QueryRow(string, ...any) *sql.Row
	}
	hasRule := func(q querier) (bool, error) {
		var n int
		err := q.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('quarantine') WHERE name = 'rule'`).Scan(&n)
		return n > 0, err
	}
	if ok, err := hasRule(db); ok || err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if ok, err := hasRule(tx); ok || err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE quarantine ADD COLUMN rule TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE quarantine SET rule = ` + ruleOf("envelope")); err != nil {
		return err
	}
	return tx.Commit()
}

// QuarantineFilter selects quarantined events. Zero values match everything.
type QuarantineFilter struct {
	Status     string
	Source     string
	EventType  string
	Rule       string
	HeldBefore time.Time // held since before this time
	HeldAfter  time.Time // held since this time or later
	Limit      int       // 0 means no limit
}

// ListQuarantine returns quarantined events with status (all if empty),
// newest first.
func (s *Store) ListQuarantine(ctx context.Context, status string, limit int) ([]Quarantined, error) {
	return s.FindQuarantine(ctx, QuarantineFilter{Status: status, Limit: limit})
}

// FindQuarantine returns the events matching f, newest first, without their
// envelopes.
func (s *Store) FindQuarantine(ctx context.Context, f QuarantineFilter) ([]Quarantined, error) {
	const heldSince = `CASE WHEN status = '` + StatusHeld + `' THEN updated_at ELSE created_at END`
	var where []string
	var args []any
	add := func(cond string, arg any) { where = append(where, cond); args = append(args, arg) }
	for _, c := range []struct{ col, val string }{
		{"status", f.Status}, {"source_id", f.Source}, {"event_type", f.EventType}, {"rule", f.Rule},
	} {
		if c.val != "" {
			add(c.col+" = ?", c.val)
		}
	}
	if !f.HeldBefore.IsZero() {
		add(heldSince+" < ?", f.HeldBefore.UnixMilli())
	}
	if !f.HeldAfter.IsZero() {
		add(heldSince+" >= ?", f.HeldAfter.UnixMilli())
	}
	q := `SELECT envelope_id, source_id, event_type, rule, reason, status, created_at, updated_at FROM quarantine`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += ` ORDER BY created_at DESC, envelope_id DESC LIMIT ?`
	limit := f.Limit
	if limit <= 0 {
		limit = -1 // SQLite: no limit
	}
	rows, err := s.db.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Quarantined
	for rows.Next() {
		var r Quarantined
		var c, u int64
		if err := rows.Scan(&r.EnvelopeID, &r.SourceID, &r.EventType, &r.Rule, &r.Reason, &r.Status, &c, &u); err != nil {
			return nil, err
		}
		r.CreatedAt, r.UpdatedAt = time.UnixMilli(c).UTC(), time.UnixMilli(u).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// HeldStats returns how many events are held and since when the oldest has
// been. The time is zero when nothing is held.
func (s *Store) HeldStats(ctx context.Context) (int, time.Time, error) {
	var n int
	var oldest sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(updated_at) FROM quarantine WHERE status = ?`, StatusHeld).Scan(&n, &oldest)
	if err != nil || !oldest.Valid {
		return n, time.Time{}, err
	}
	return n, time.UnixMilli(oldest.Int64).UTC(), nil
}

// wipe is the SET list that deletes what a quarantine row holds of the event
// itself. A policy error can quote the value it failed on, so the reason is
// cut too.
const wipe = `envelope = x'', original = NULL,
	reason = CASE WHEN reason LIKE 'policy error: %' THEN 'policy error' ELSE reason END`

// ExpireQuarantine marks up to limit events held since before the cutoff as
// expired and deletes their stored text, oldest first. It returns the events
// it expired. The status check and the change are one statement, so an event
// released or dropped at the same moment is either expired or acted on,
// never both.
func (s *Store) ExpireQuarantine(ctx context.Context, before, at time.Time, limit int) ([]Quarantined, error) {
	rows, err := s.db.QueryContext(ctx,
		`UPDATE quarantine SET status = ?, updated_at = ?, `+wipe+`
		 WHERE status = ? AND envelope_id IN (
			SELECT envelope_id FROM quarantine WHERE status = ? AND updated_at < ? ORDER BY updated_at LIMIT ?)
		 RETURNING envelope_id, source_id, event_type, rule`,
		StatusExpired, at.UnixMilli(), StatusHeld, StatusHeld, before.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Quarantined
	for rows.Next() {
		r := Quarantined{Status: StatusExpired}
		if err := rows.Scan(&r.EnvelopeID, &r.SourceID, &r.EventType, &r.Rule); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// WipeFinished deletes the stored text of up to limit events that were
// released or dropped before the cutoff. The rows stay, as a record. An
// event still being delivered keeps its envelope in the outbox.
func (s *Store) WipeFinished(ctx context.Context, before time.Time, limit int) (int64, error) {
	r, err := s.db.ExecContext(ctx,
		`UPDATE quarantine SET `+wipe+` WHERE envelope_id IN (
			SELECT envelope_id FROM quarantine
			WHERE length(envelope) > 0 AND status IN ('released', 'dropped') AND updated_at < ? LIMIT ?)`,
		before.UnixMilli(), limit)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}
