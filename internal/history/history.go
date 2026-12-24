// Package history keeps a short record of recent events for the web UI.
//
// It is fed by the audit log: every audit record (rejected, decided,
// delivered, released, ...) updates one row per event and adds a row to that
// event's timeline. Records are queued and written by a single background
// goroutine, so the webhook path only pays for a channel send; if the queue
// is full the record is skipped and counted, never waited for.
//
// The history is a convenience, not the source of truth: the outbox and
// quarantine tables in package store are. Rows are pruned by age and count,
// and rejected requests are counted separately so a flood of bad requests
// cannot push real events out.
package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/policy"
)

// Statuses an event can be in. They describe where the event is now, not
// what the policy decided (that is Event.Action).
const (
	StatusPending   = "pending"   // queued for delivery
	StatusRetrying  = "retrying"  // an attempt failed; will retry
	StatusDelivered = "delivered" // the agent accepted it
	StatusHeld      = "held"      // in quarantine
	StatusReleased  = "released"  // released by an operator, queued for delivery
	StatusDropped   = "dropped"   // dropped by policy or by an operator
	StatusExpired   = "expired"   // held longer than quarantine.retention; text deleted
	StatusRejected  = "rejected"  // failed an ingress or authentication check
	StatusDuplicate = "duplicate" // already received
	StatusError     = "error"     // internal failure; the sender was told to retry
)

// Statuses lists every status, in the order the UI shows them.
var Statuses = []string{StatusDelivered, StatusPending, StatusRetrying, StatusReleased, StatusHeld, StatusDropped, StatusExpired, StatusRejected, StatusDuplicate, StatusError}

// ErrNotFound means no event has the given id.
var ErrNotFound = errors.New("history: not found")

const schema = `
CREATE TABLE IF NOT EXISTS ui_events (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	envelope_id    TEXT,
	received_at    INTEGER NOT NULL,
	updated_at     INTEGER NOT NULL,
	source_id      TEXT NOT NULL DEFAULT '',
	event_type     TEXT NOT NULL DEFAULT '',
	delivery_id    TEXT NOT NULL DEFAULT '',
	status         TEXT NOT NULL,
	status_reason  TEXT NOT NULL DEFAULT '',
	action         TEXT NOT NULL DEFAULT '',
	rule           TEXT NOT NULL DEFAULT '',
	reason         TEXT NOT NULL DEFAULT '',
	http_status    INTEGER NOT NULL DEFAULT 0,
	remote_ip      TEXT NOT NULL DEFAULT '',
	verified       INTEGER,
	body_bytes     INTEGER NOT NULL DEFAULT 0,
	content_sha256 TEXT NOT NULL DEFAULT '',
	author         TEXT NOT NULL DEFAULT '',
	trust          TEXT NOT NULL DEFAULT '',
	fields         INTEGER NOT NULL DEFAULT 0,
	removals       INTEGER NOT NULL DEFAULT 0,
	attempts       INTEGER NOT NULL DEFAULT 0,
	latency_ms     REAL NOT NULL DEFAULT 0,
	summary        BLOB,
	envelope       BLOB
);
CREATE UNIQUE INDEX IF NOT EXISTS ui_events_envelope_idx ON ui_events(envelope_id) WHERE envelope_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ui_events_received_idx ON ui_events(received_at);

CREATE TABLE IF NOT EXISTS ui_stages (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id    INTEGER NOT NULL REFERENCES ui_events(id) ON DELETE CASCADE,
	at          INTEGER NOT NULL,
	stage       TEXT NOT NULL,
	action      TEXT NOT NULL DEFAULT '',
	attempt     INTEGER NOT NULL DEFAULT 0,
	http_status INTEGER NOT NULL DEFAULT 0,
	reason      TEXT NOT NULL DEFAULT '',
	latency_ms  REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ui_stages_event_idx ON ui_stages(event_id);
`

// Options configure a Recorder.
type Options struct {
	Retention    time.Duration
	MaxEvents    int  // per class: accepted events and rejected requests are counted apart
	StoreContent bool // keep the sanitized envelope; otherwise metadata only
	// Sources are the configured source ids. A request for any other id is
	// recorded under "unknown", so a scanner cannot fill the source list.
	// Nil accepts every id.
	Sources []string
	Buffer  int // queue length; default 4096
	Now     func() time.Time
}

// Recorder writes audit records into the history tables and answers
// queries about them.
type Recorder struct {
	db      *sql.DB
	opts    Options
	known   map[string]bool
	in      chan item
	dropped atomic.Int64
	writes  int

	mu      sync.Mutex
	subs    map[*Subscription]struct{}
	stopped bool
}

type item struct {
	rec   audit.Record
	flush chan struct{}
}

// Open creates the history tables if needed. With StoreContent off it also
// clears envelopes stored while it was on.
func Open(ctx context.Context, db *sql.DB, opts Options) (*Recorder, error) {
	if opts.Buffer <= 0 {
		opts.Buffer = 4096
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return nil, fmt.Errorf("history: initialise: %w", err)
	}
	if !opts.StoreContent {
		if _, err := db.ExecContext(ctx, `UPDATE ui_events SET envelope = NULL WHERE envelope IS NOT NULL`); err != nil {
			return nil, err
		}
	}
	r := &Recorder{db: db, opts: opts, in: make(chan item, opts.Buffer), subs: map[*Subscription]struct{}{}}
	if opts.Sources != nil {
		r.known = map[string]bool{}
		for _, s := range opts.Sources {
			r.known[s] = true
		}
	}
	return r, nil
}

// Purge deletes the history tables. The gate calls it at start-up when the
// UI is off, so stored content does not outlive the setting.
func Purge(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS ui_stages; DROP TABLE IF EXISTS ui_events;`)
	return err
}

// Add queues a record. It never blocks: when the queue is full the record
// is dropped and counted (see Dropped).
func (r *Recorder) Add(rec audit.Record) {
	if rec.DryRun || rec.Stage == audit.StageHandshake { // a handshake is not an event
		return
	}
	select {
	case r.in <- item{rec: rec}:
	default:
		r.dropped.Add(1)
	}
}

// Dropped is how many records were skipped because the queue was full.
func (r *Recorder) Dropped() int64 { return r.dropped.Load() }

// Run writes queued records until ctx is cancelled, then writes what is
// left, closes every subscription and returns. It prunes once a minute.
func (r *Recorder) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	_, _ = r.Prune(ctx)
	for {
		select {
		case <-ctx.Done():
			r.stop()
			bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			r.drain(bg)
			cancel()
			return
		case it := <-r.in:
			// Not ctx: stopping must not cut off a write and lose its records.
			r.batch(context.WithoutCancel(ctx), it)
		case <-tick.C:
			_, _ = r.Prune(ctx)
		}
	}
}

// batch writes it and whatever else is already queued in one transaction.
func (r *Recorder) batch(ctx context.Context, first item) {
	items := []item{first}
	for len(items) < 256 {
		select {
		case it := <-r.in:
			items = append(items, it)
			continue
		default:
		}
		break
	}
	var recs []audit.Record
	for _, it := range items {
		if it.flush == nil {
			recs = append(recs, it.rec)
		}
	}
	if len(recs) > 0 {
		_ = r.Write(ctx, recs...) // a failed write loses history only
	}
	for _, it := range items {
		if it.flush != nil {
			close(it.flush)
		}
	}
	r.writes += len(recs)
	if r.writes >= 500 {
		r.writes = 0
		_, _ = r.Prune(ctx)
	}
}

func (r *Recorder) drain(ctx context.Context) {
	for {
		select {
		case it := <-r.in:
			r.batch(ctx, it)
		default:
			return
		}
	}
}

// Flush waits until every record added before it has been written. It
// needs Run to be running.
func (r *Recorder) Flush(ctx context.Context) error {
	r.mu.Lock()
	stopped := r.stopped
	r.mu.Unlock()
	if stopped {
		return errors.New("history: recorder stopped")
	}
	done := make(chan struct{})
	select {
	case r.in <- item{flush: done}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Write records recs synchronously, in one transaction, and tells
// subscribers about the events they changed.
func (r *Recorder) Write(ctx context.Context, recs ...audit.Record) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var touched []int64
	for _, rec := range recs {
		id, err := r.apply(ctx, tx, rec)
		if err != nil {
			return err
		}
		touched = append(touched, id)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.publish(ctx, touched)
	return nil
}

// apply writes one record and returns the id of the event row it changed.
func (r *Recorder) apply(ctx context.Context, tx *sql.Tx, rec audit.Record) (int64, error) {
	at := rec.Time
	if at.IsZero() {
		at = r.opts.Now()
	}
	ms := at.UnixMilli()
	source, reason := r.sourceName(rec.Source), clip(rec.Reason, 1000)
	if source != rec.Source && rec.Source != "" {
		reason = clip(fmt.Sprintf("%s %q", reason, clip(rec.Source, 64)), 1000)
	}

	var id int64
	cur := ""
	if rec.EnvelopeID != "" {
		err := tx.QueryRowContext(ctx, `SELECT id, status FROM ui_events WHERE envelope_id = ?`, rec.EnvelopeID).Scan(&id, &cur)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	status := nextStatus(cur, rec.Stage, rec.Action)
	if id == 0 {
		var envID any
		if rec.EnvelopeID != "" {
			envID = rec.EnvelopeID
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO ui_events(envelope_id, received_at, updated_at, source_id, event_type, delivery_id, status, http_status, remote_ip, body_bytes, content_sha256, reason, latency_ms)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			envID, ms-int64(rec.LatencyMS), ms, source, clip(rec.EventType, 200), clip(rec.DeliveryID, 200), status,
			rec.HTTPStatus, clip(rec.RemoteIP, 64), rec.BodyBytes, clip(rec.ContentSHA256, 64), reason, rec.LatencyMS)
		if err != nil {
			return 0, err
		}
		if id, err = res.LastInsertId(); err != nil {
			return 0, err
		}
	}

	switch rec.Stage {
	case audit.StageDecided:
		m := r.summarise(rec)
		sum, err := json.Marshal(m.summary)
		if err != nil {
			return 0, err
		}
		var env []byte
		if r.opts.StoreContent && len(rec.Envelope) > 0 {
			env = rec.Envelope
		}
		var verified any
		if rec.Verified != nil {
			verified = *rec.Verified
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE ui_events SET received_at = ?, updated_at = ?, source_id = ?, event_type = ?, delivery_id = ?, status = ?,
			   action = ?, rule = ?, reason = ?, http_status = ?, remote_ip = ?, verified = ?, body_bytes = ?, content_sha256 = ?,
			   author = ?, trust = ?, fields = ?, removals = ?, latency_ms = ?, summary = ?, envelope = COALESCE(?, envelope)
			 WHERE id = ?`,
			ms-int64(rec.LatencyMS), ms, source, clip(rec.EventType, 200), clip(rec.DeliveryID, 200), status,
			rec.Action, clip(rec.Rule, 200), reason, rec.HTTPStatus, clip(rec.RemoteIP, 64), verified, rec.BodyBytes, clip(rec.ContentSHA256, 64),
			clip(m.author, 200), m.trust, len(m.summary.Untrusted), m.removals, rec.LatencyMS, sum, env, id)
		if err != nil {
			return 0, err
		}
	case audit.StageExpired:
		// Expiry deletes the event's text, so its copy here goes as well,
		// with what a policy error quotes of it.
		const cut = `reason = CASE WHEN reason LIKE 'policy error: %' THEN 'policy error' ELSE reason END`
		_, err := tx.ExecContext(ctx, `UPDATE ui_events SET updated_at = ?, status = ?, status_reason = ?, envelope = NULL, `+cut+` WHERE id = ?`, ms, status, reason, id)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ui_stages SET `+cut+` WHERE event_id = ?`, id); err != nil {
			return 0, err
		}
	case audit.StageRejected, audit.StageDuplicate, audit.StageError:
		// The row was just inserted with everything these stages carry.
	default:
		var env []byte
		if r.opts.StoreContent && len(rec.Envelope) > 0 {
			env = rec.Envelope
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE ui_events SET updated_at = ?, status = ?, status_reason = ?, attempts = MAX(attempts, ?), envelope = COALESCE(?, envelope)
			 WHERE id = ?`, ms, status, reason, rec.Attempt, env, id)
		if err != nil {
			return 0, err
		}
	}

	_, err := tx.ExecContext(ctx,
		`INSERT INTO ui_stages(event_id, at, stage, action, attempt, http_status, reason, latency_ms) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		id, ms, rec.Stage, rec.Action, rec.Attempt, rec.HTTPStatus, reason, rec.LatencyMS)
	return id, err
}

// nextStatus is the status after stage, given the current one. Stages can
// arrive out of order (the deliverer may report "delivered" before the gate
// reports "decided"), so "decided" only sets the status of a new event.
func nextStatus(cur, stage, action string) string {
	switch stage {
	case audit.StageDecided:
		if cur != "" {
			return cur
		}
		switch action {
		case string(envelope.ActionDeliver):
			return StatusPending
		case string(envelope.ActionDrop):
			return StatusDropped
		}
		return StatusHeld
	case audit.StageDeliveryRetry:
		if cur == StatusDelivered || cur == StatusHeld || cur == StatusDropped || cur == StatusExpired {
			return cur
		}
		return StatusRetrying
	case audit.StageDelivered:
		return StatusDelivered
	case audit.StageDeliveryFailed:
		return StatusHeld
	case audit.StageReleased:
		if cur == StatusDelivered {
			return cur
		}
		return StatusReleased
	case audit.StageDropped:
		return StatusDropped
	case audit.StageExpired:
		return StatusExpired
	case audit.StageRejected:
		return StatusRejected
	case audit.StageDuplicate:
		return StatusDuplicate
	}
	if cur != "" {
		return cur
	}
	return StatusError
}

func (r *Recorder) sourceName(id string) string {
	if r.known == nil || r.known[id] || id == "" {
		return clip(id, 64)
	}
	return "unknown"
}

// summary is what the history keeps about an event's content when it does
// not keep the content: field names, authors, trust and what was removed.
type summary struct {
	Untrusted []audit.Field                     `json:"untrusted"`
	Redacted  []string                          `json:"redacted,omitempty"`
	Detectors []envelope.DetectorResult         `json:"detectors,omitempty"`
	Hidden    []envelope.StructuralModification `json:"structural_modifications,omitempty"`
}

type summarised struct {
	summary  summary
	author   string
	trust    string
	removals int
}

// summarise extracts metadata from a decided record, preferring the
// envelope (which has every field) to the audit summary. No text is kept.
func (r *Recorder) summarise(rec audit.Record) summarised {
	var out summarised
	out.summary.Redacted, out.summary.Detectors = rec.Redacted, rec.Detectors
	var env envelope.Envelope
	if len(rec.Envelope) > 0 && json.Unmarshal(rec.Envelope, &env) == nil {
		out.summary.Untrusted = audit.Fields(env.Untrusted, false)
		out.summary.Hidden = env.Event.Modifications
		if s, ok := env.Event.Structural["sender.login"].(string); ok {
			out.author = s
		}
	} else {
		for _, f := range rec.Fields {
			f.Text = ""
			out.summary.Untrusted = append(out.summary.Untrusted, f)
		}
	}
	if out.summary.Untrusted == nil {
		out.summary.Untrusted = []audit.Field{}
	}
	// The trust shown is the lowest of any field; the author is the person
	// behind the lowest-trust field that names one, so an unmapped field
	// with no author does not hide who wrote the rest.
	lowest, named := -1, -1
	for _, f := range out.summary.Untrusted {
		rank := f.Trust.Rank()
		if lowest < 0 || rank < lowest {
			lowest, out.trust = rank, string(f.Trust)
		}
		if f.Author != "" && (named < 0 || rank < named) {
			named, out.author = rank, f.Author
		}
		for _, m := range f.Modifications {
			if policy.HiddenKind(m.Kind) {
				out.removals += m.Count
			}
		}
	}
	for _, m := range out.summary.Hidden {
		if policy.HiddenKind(m.Kind) {
			out.removals += m.Count
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}

// Prune deletes events older than the retention and, separately for
// accepted events and for rejected requests, all but the newest MaxEvents.
// It returns how many events it deleted.
func (r *Recorder) Prune(ctx context.Context) (int64, error) {
	var total int64
	cut := r.opts.Now().Add(-r.opts.Retention).UnixMilli()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM ui_events WHERE received_at < ?`, []any{cut}},
		{`DELETE FROM ui_events WHERE envelope_id IS NOT NULL AND id <= (
			SELECT id FROM ui_events WHERE envelope_id IS NOT NULL ORDER BY id DESC LIMIT 1 OFFSET ?)`, []any{r.opts.MaxEvents}},
		{`DELETE FROM ui_events WHERE envelope_id IS NULL AND id <= (
			SELECT id FROM ui_events WHERE envelope_id IS NULL ORDER BY id DESC LIMIT 1 OFFSET ?)`, []any{r.opts.MaxEvents}},
	} {
		res, err := r.db.ExecContext(ctx, q.sql, q.args...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	if total > 0 {
		// ON DELETE CASCADE covers this when foreign keys are on; this is
		// for connections where they are not.
		if _, err := r.db.ExecContext(ctx, `DELETE FROM ui_stages WHERE event_id NOT IN (SELECT id FROM ui_events)`); err != nil {
			return total, err
		}
	}
	return total, nil
}

// ParseCursor reads a Page.Next value.
func ParseCursor(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid cursor %q", s)
	}
	return n, nil
}

// ValidStatus reports whether s is a known status.
func ValidStatus(s string) bool {
	for _, v := range Statuses {
		if v == s {
			return true
		}
	}
	return false
}
