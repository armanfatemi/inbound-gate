package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
)

// Event is one row of the history: an accepted event, or a rejected or
// duplicate request.
type Event struct {
	ID           int64     `json:"id"`
	Ref          string    `json:"ref"` // envelope id, or the row id for requests that got none
	EnvelopeID   string    `json:"envelope_id,omitempty"`
	ReceivedAt   time.Time `json:"received_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Source       string    `json:"source"`
	EventType    string    `json:"event_type,omitempty"`
	DeliveryID   string    `json:"delivery_id,omitempty"`
	Status       string    `json:"status"`
	StatusReason string    `json:"status_reason,omitempty"`
	Action       string    `json:"action,omitempty"`
	Rule         string    `json:"rule,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Author       string    `json:"author,omitempty"`
	Trust        string    `json:"trust,omitempty"`
	Fields       int       `json:"fields"`
	Removals     int       `json:"removals"`
	Attempts     int       `json:"attempts"`
	HTTPStatus   int       `json:"http_status,omitempty"`
	LatencyMS    float64   `json:"latency_ms"`
}

// Detail is an event with its timeline and, when stored, its envelope.
type Detail struct {
	Event
	RemoteIP                string                            `json:"remote_ip,omitempty"`
	Verified                *bool                             `json:"verified,omitempty"`
	BodyBytes               int                               `json:"body_bytes"`
	ContentSHA256           string                            `json:"content_sha256,omitempty"`
	Untrusted               []audit.Field                     `json:"untrusted"`
	Redacted                []string                          `json:"redacted,omitempty"`
	Detectors               []envelope.DetectorResult         `json:"detectors"`
	StructuralModifications []envelope.StructuralModification `json:"structural_modifications,omitempty"`
	Stages                  []Stage                           `json:"stages"`
	ContentStored           bool                              `json:"content_stored"`
	Envelope                json.RawMessage                   `json:"envelope"`
}

// Stage is one step in an event's timeline.
type Stage struct {
	At         time.Time `json:"at"`
	Stage      string    `json:"stage"`
	Action     string    `json:"action,omitempty"`
	Attempt    int       `json:"attempt,omitempty"`
	HTTPStatus int       `json:"http_status,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	LatencyMS  float64   `json:"latency_ms,omitempty"`
}

const eventCols = `id, COALESCE(envelope_id, ''), received_at, updated_at, source_id, event_type, delivery_id, status, status_reason,
	action, rule, reason, author, trust, fields, removals, attempts, http_status, latency_ms`

type scanner interface{ Scan(...any) error }

func scanEvent(s scanner, extra ...any) (Event, error) {
	var e Event
	var rec, upd int64
	dest := append([]any{&e.ID, &e.EnvelopeID, &rec, &upd, &e.Source, &e.EventType, &e.DeliveryID, &e.Status, &e.StatusReason,
		&e.Action, &e.Rule, &e.Reason, &e.Author, &e.Trust, &e.Fields, &e.Removals, &e.Attempts, &e.HTTPStatus, &e.LatencyMS}, extra...)
	if err := s.Scan(dest...); err != nil {
		return e, err
	}
	e.ReceivedAt, e.UpdatedAt = time.UnixMilli(rec).UTC(), time.UnixMilli(upd).UTC()
	e.Ref = e.EnvelopeID
	if e.Ref == "" {
		e.Ref = strconv.FormatInt(e.ID, 10)
	}
	return e, nil
}

// Filter selects events. Zero values match everything.
type Filter struct {
	Source    string
	EventType string
	Action    string
	Status    []string
	Since     time.Time // received at or after
	Until     time.Time // received before
	Query     string    // part of an envelope id, delivery id, author or content hash
	Before    int64     // cursor: only events with a smaller id
	Limit     int       // default 50, at most 500
}

// Page is one page of events, newest first. Next is the cursor for the
// following page, or empty on the last one.
type Page struct {
	Events []Event `json:"events"`
	Next   string  `json:"next,omitempty"`
}

// List returns events matching f, newest first.
func (r *Recorder) List(ctx context.Context, f Filter) (*Page, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	var where []string
	var args []any
	add := func(cond string, a ...any) { where = append(where, cond); args = append(args, a...) }
	if f.Source != "" {
		add("source_id = ?", f.Source)
	}
	if f.EventType != "" {
		add("event_type = ?", f.EventType)
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	if len(f.Status) > 0 {
		marks := make([]string, len(f.Status))
		for i, s := range f.Status {
			if !ValidStatus(s) {
				return nil, fmt.Errorf("unknown status %q", s)
			}
			marks[i] = "?"
			args = append(args, s)
		}
		where = append(where, "status IN ("+strings.Join(marks, ",")+")")
	}
	if !f.Since.IsZero() {
		add("received_at >= ?", f.Since.UnixMilli())
	}
	if !f.Until.IsZero() {
		add("received_at < ?", f.Until.UnixMilli())
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		add(`(instr(lower(COALESCE(envelope_id, '')), ?) > 0 OR instr(lower(delivery_id), ?) > 0
			OR instr(lower(author), ?) > 0 OR content_sha256 LIKE ? ESCAPE '\')`,
			q, q, q, strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)+"%")
	}
	if f.Before > 0 {
		add("id < ?", f.Before)
	}
	q := `SELECT ` + eventCols + ` FROM ui_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit+1)
	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	page := &Page{Events: []Event{}}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		page.Events = append(page.Events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Events) > limit {
		page.Events = page.Events[:limit]
		page.Next = strconv.FormatInt(page.Events[limit-1].ID, 10)
	}
	return page, nil
}

// Get returns one event by envelope id or, for requests without one, by
// row id.
func (r *Recorder) Get(ctx context.Context, ref string) (*Detail, error) {
	where, arg := "envelope_id = ?", any(ref)
	if !strings.HasPrefix(ref, "env_") {
		n, err := strconv.ParseInt(ref, 10, 64)
		if err != nil {
			return nil, ErrNotFound
		}
		where, arg = "id = ?", n
	}
	var d Detail
	var verified sql.NullBool
	var sum, env []byte
	row := r.db.QueryRowContext(ctx, `SELECT `+eventCols+`, remote_ip, verified, body_bytes, content_sha256, summary, envelope
		FROM ui_events WHERE `+where, arg)
	e, err := scanEvent(row, &d.RemoteIP, &verified, &d.BodyBytes, &d.ContentSHA256, &sum, &env)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.Event = e
	if verified.Valid {
		d.Verified = &verified.Bool
	}
	var s summary
	if len(sum) > 0 {
		_ = json.Unmarshal(sum, &s)
	}
	d.Untrusted, d.Redacted, d.Detectors, d.StructuralModifications = s.Untrusted, s.Redacted, s.Detectors, s.Hidden
	if d.Untrusted == nil {
		d.Untrusted = []audit.Field{}
	}
	if d.Detectors == nil {
		d.Detectors = []envelope.DetectorResult{}
	}
	if len(env) > 0 {
		d.ContentStored, d.Envelope = true, env
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT at, stage, action, attempt, http_status, reason, latency_ms FROM ui_stages WHERE event_id = ? ORDER BY at, id`, d.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	d.Stages = []Stage{}
	for rows.Next() {
		var st Stage
		var at int64
		if err := rows.Scan(&at, &st.Stage, &st.Action, &st.Attempt, &st.HTTPStatus, &st.Reason, &st.LatencyMS); err != nil {
			return nil, err
		}
		st.At = time.UnixMilli(at).UTC()
		d.Stages = append(d.Stages, st)
	}
	return &d, rows.Err()
}

// Lookup returns the events with the given envelope ids, by envelope id.
// Ids not in the history are left out.
func (r *Recorder) Lookup(ctx context.Context, envelopeIDs []string) (map[string]Event, error) {
	out := map[string]Event{}
	if len(envelopeIDs) == 0 {
		return out, nil
	}
	args := make([]any, len(envelopeIDs))
	for i, id := range envelopeIDs {
		args[i] = id
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+eventCols+` FROM ui_events WHERE envelope_id IN (?`+strings.Repeat(",?", len(args)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out[e.EnvelopeID] = e
	}
	return out, rows.Err()
}

// Bucket counts events by status in one time slot.
type Bucket struct {
	Start  time.Time      `json:"start"`
	Counts map[string]int `json:"counts"`
}

// SourceCount counts one source's events by status.
type SourceCount struct {
	Source string         `json:"source"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
}

// Stats summarises a time window.
type Stats struct {
	Since         time.Time      `json:"since"`
	Until         time.Time      `json:"until"`
	BucketSeconds int64          `json:"bucket_seconds"`
	Buckets       []Bucket       `json:"buckets"`
	Totals        map[string]int `json:"totals"`
	Received      int            `json:"received"` // accepted events: everything that got an envelope
	Sources       []SourceCount  `json:"sources"`
	LatencyP50MS  float64        `json:"latency_p50_ms"`
	LatencyP95MS  float64        `json:"latency_p95_ms"`
}

// Stats counts events received in [since, until) by status, in buckets of
// step, by source, and in total.
func (r *Recorder) Stats(ctx context.Context, since, until time.Time, step time.Duration) (*Stats, error) {
	if step <= 0 || !until.After(since) {
		return nil, errors.New("history: empty window")
	}
	from, to, stepMS := since.UnixMilli(), until.UnixMilli(), step.Milliseconds()
	n := int((to - from + stepMS - 1) / stepMS)
	if n > 2000 {
		return nil, errors.New("history: too many buckets")
	}
	s := &Stats{Since: since.UTC(), Until: until.UTC(), BucketSeconds: int64(step / time.Second), Totals: map[string]int{}, Sources: []SourceCount{}}
	for i := range n {
		s.Buckets = append(s.Buckets, Bucket{Start: time.UnixMilli(from + int64(i)*stepMS).UTC(), Counts: map[string]int{}})
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT (received_at - ?) / ?, source_id, status, envelope_id IS NOT NULL, COUNT(*) FROM ui_events
		 WHERE received_at >= ? AND received_at < ? GROUP BY 1, 2, 3, 4`, from, stepMS, from, to)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	bySource := map[string]*SourceCount{}
	for rows.Next() {
		var b, count int
		var source, status string
		var accepted bool
		if err := rows.Scan(&b, &source, &status, &accepted, &count); err != nil {
			return nil, err
		}
		if b >= 0 && b < n {
			s.Buckets[b].Counts[status] += count
		}
		s.Totals[status] += count
		if accepted {
			s.Received += count
		}
		sc := bySource[source]
		if sc == nil {
			sc = &SourceCount{Source: source, Counts: map[string]int{}}
			bySource[source] = sc
		}
		sc.Total += count
		sc.Counts[status] += count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, sc := range bySource {
		s.Sources = append(s.Sources, *sc)
	}
	sort.Slice(s.Sources, func(i, j int) bool {
		if s.Sources[i].Total != s.Sources[j].Total {
			return s.Sources[i].Total > s.Sources[j].Total
		}
		return s.Sources[i].Source < s.Sources[j].Source
	})
	if s.Received > 0 {
		pct := func(p float64) float64 {
			var v float64
			_ = r.db.QueryRowContext(ctx, `SELECT latency_ms FROM ui_events WHERE envelope_id IS NOT NULL AND action != ''
				AND received_at >= ? AND received_at < ? ORDER BY latency_ms LIMIT 1 OFFSET ?`,
				from, to, int(p*float64(s.Received-1))).Scan(&v)
			return v
		}
		s.LatencyP50MS, s.LatencyP95MS = pct(0.5), pct(0.95)
	}
	return s, nil
}

// Oldest returns when the oldest event in the history was received, or
// false if the history is empty.
func (r *Recorder) Oldest(ctx context.Context) (time.Time, bool, error) {
	var ms sql.NullInt64
	if err := r.db.QueryRowContext(ctx, `SELECT MIN(received_at) FROM ui_events`).Scan(&ms); err != nil || !ms.Valid {
		return time.Time{}, false, err
	}
	return time.UnixMilli(ms.Int64).UTC(), true, nil
}

// Facets are the distinct values seen, for filter menus.
type Facets struct {
	Sources    []string `json:"sources"`
	EventTypes []string `json:"event_types"`
	Statuses   []string `json:"statuses"`
}

// Facets returns the sources and event types present in the history.
func (r *Recorder) Facets(ctx context.Context) (*Facets, error) {
	f := &Facets{Statuses: Statuses}
	var err error
	if f.Sources, err = r.distinct(ctx, "source_id"); err != nil {
		return nil, err
	}
	if f.EventTypes, err = r.distinct(ctx, "event_type"); err != nil {
		return nil, err
	}
	return f, nil
}

func (r *Recorder) distinct(ctx context.Context, col string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT `+col+` FROM ui_events WHERE `+col+` != '' ORDER BY 1 LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
