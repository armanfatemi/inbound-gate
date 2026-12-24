package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var t0 = time.Unix(1_800_000_000, 0)

var agentLane = Lane{URL: "http://agent"}

func commit(id, action string, keys ...string) Commit {
	return Commit{Source: "gh", Keys: keys, DedupeAfter: t0.Add(-time.Hour), At: t0, Action: action,
		EnvelopeID: id, EventType: "issues.opened", URL: "http://agent", Envelope: []byte(`{"id":"` + id + `"}`), Reason: "r"}
}

func TestDedupe(t *testing.T) {
	s := open(t)
	if err := s.Commit(ctx, commit("e1", "deliver", "id:1", "body:a")); err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.Seen(ctx, "gh", []string{"id:2", "body:a"}, t0.Add(-time.Hour)); !seen {
		t.Fatal("body key should be seen")
	}
	if seen, _ := s.Seen(ctx, "other", []string{"body:a"}, t0.Add(-time.Hour)); seen {
		t.Fatal("dedupe is per source")
	}
	// Same delivery id, different body: replay with a modified body.
	if err := s.Commit(ctx, commit("e2", "deliver", "id:1", "body:b")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("got %v", err)
	}
	// Different delivery id, same body: replay with a forged delivery id.
	if err := s.Commit(ctx, commit("e3", "drop", "id:9", "body:a")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("got %v", err)
	}
	// The failed commit must not have recorded its other keys.
	if seen, _ := s.Seen(ctx, "gh", []string{"id:9"}, t0.Add(-time.Hour)); seen {
		t.Fatal("rolled-back commit leaked a key")
	}
	if n, _ := s.OutboxDepth(ctx); n != 1 {
		t.Fatalf("outbox depth %d, want 1", n)
	}

	// Outside the window a key no longer counts.
	late := commit("e4", "drop", "id:1")
	late.DedupeAfter = t0.Add(time.Minute)
	late.At = t0.Add(2 * time.Minute)
	if err := s.Commit(ctx, late); err != nil {
		t.Fatalf("expired key should not block: %v", err)
	}
	n, err := s.PruneSeen(ctx, t0.Add(time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("prune removed %d (%v), want 1 (body:a)", n, err)
	}
}

func TestConcurrentDuplicateCommits(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := commit("e"+string(rune('a'+i)), "drop", "id:same")
			if err := s.Commit(ctx, c); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, ErrDuplicate) {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent commits succeeded, want exactly 1", ok)
	}
}

func TestOutboxLifecycle(t *testing.T) {
	s := open(t)
	if lanes, err := s.Lanes(ctx); err != nil || len(lanes) != 0 {
		t.Fatal("empty outbox has no lanes", lanes, err)
	}
	for _, id := range []string{"a", "b"} {
		if err := s.Commit(ctx, commit(id, "deliver", "k:"+id)); err != nil {
			t.Fatal(err)
		}
	}
	due, err := s.Due(ctx, agentLane, t0, 10)
	if err != nil || len(due) != 2 {
		t.Fatalf("due %d (%v)", len(due), err)
	}
	if due[0].URL != "http://agent" || string(due[0].Envelope) == "" {
		t.Fatal("item fields missing")
	}
	if err := s.Retry(ctx, "a", 1, t0.Add(time.Minute), "503"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delivered(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delivered(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if due, _ := s.Due(ctx, agentLane, t0, 10); len(due) != 0 {
		t.Fatal("retried item should not be due yet")
	}
	lanes, _ := s.Lanes(ctx)
	if len(lanes) != 1 || lanes[0].Lane != agentLane || !lanes[0].Next.Equal(t0.Add(time.Minute)) {
		t.Fatalf("lanes %+v", lanes)
	}
	due, _ = s.Due(ctx, agentLane, t0.Add(time.Minute), 10)
	if len(due) != 1 || due[0].Attempts != 1 || due[0].LastError != "503" {
		t.Fatalf("retry state lost: %+v", due)
	}
	if err := s.FailToQuarantine(ctx, "a", "issues.opened", "delivery_failed", []byte(`{"q":1}`), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.FailToQuarantine(ctx, "a", "x", "y", nil, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	q, err := s.GetQuarantine(ctx, "a")
	if err != nil || q.Reason != "delivery_failed" || string(q.Envelope) != `{"q":1}` || q.Status != StatusHeld {
		t.Fatalf("quarantined %+v %v", q, err)
	}
	if n, _ := s.OutboxDepth(ctx); n != 0 {
		t.Fatal("outbox should be empty")
	}
}

func TestQuarantineReleaseAndDrop(t *testing.T) {
	s := open(t)
	c := commit("q1", "quarantine", "k1")
	c.Original = []byte("raw")
	if err := s.Commit(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(ctx, commit("q2", "quarantine", "k2")); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListQuarantine(ctx, StatusHeld, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("list %d %v", len(list), err)
	}
	got, _ := s.GetQuarantine(ctx, "q1")
	if string(got.Original) != "raw" {
		t.Fatal("original not retained")
	}
	if err := s.Release(ctx, "q1", agentLane, []byte(`{"released":true}`), t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(ctx, "q1", agentLane, nil, t0); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("double release: %v", err)
	}
	if err := s.Release(ctx, "missing", agentLane, nil, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	due, _ := s.Due(ctx, agentLane, t0.Add(time.Second), 10)
	if len(due) != 1 || string(due[0].Envelope) != `{"released":true}` {
		t.Fatalf("released envelope not queued: %+v", due)
	}
	if err := s.Drop(ctx, "q2", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Drop(ctx, "q2", t0); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("double drop: %v", err)
	}
	if err := s.Drop(ctx, "nope", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if held, _ := s.ListQuarantine(ctx, StatusHeld, 10); len(held) != 0 {
		t.Fatal("nothing should be held")
	}
	all, _ := s.ListQuarantine(ctx, "", 10)
	if len(all) != 2 {
		t.Fatal("records kept for audit")
	}
	if _, err := s.GetQuarantine(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing get")
	}
}

func TestUnknownAction(t *testing.T) {
	s := open(t)
	if err := s.Commit(ctx, commit("x", "explode", "k")); err == nil {
		t.Fatal("expected error")
	}
}

func TestInMemoryAndReopen(t *testing.T) {
	m, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	p := filepath.Join(t.TempDir(), "g.db")
	s1, _ := Open(p)
	_ = s1.Commit(ctx, commit("persist", "quarantine", "k"))
	_ = s1.Close()
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	if _, err := s2.GetQuarantine(ctx, "persist"); err != nil {
		t.Fatal("state must survive restart")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing-dir", "x", "g.db")); err == nil {
		t.Fatal("unopenable path should error")
	}
}

func TestQuarantineCounts(t *testing.T) {
	s := open(t)
	for _, id := range []string{"q1", "q2", "q3"} {
		if err := s.Commit(ctx, commit(id, "quarantine", "id:"+id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Drop(ctx, "q1", t0); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuarantineCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got[StatusHeld] != 2 || got[StatusDropped] != 1 || got[StatusReleased] != 0 {
		t.Fatalf("got %v", got)
	}
	if s.DB() == nil {
		t.Fatal("DB should be exposed")
	}
}

func TestLanesAreIndependentAndOrdered(t *testing.T) {
	s := open(t)
	add := func(id, dest, url string, at time.Time) {
		t.Helper()
		c := commit(id, "deliver", "k:"+id)
		c.Destination, c.URL, c.At = dest, url, at
		if err := s.Commit(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 200 {
		add(fmt.Sprintf("busy%03d", i), "", "http://a", t0)
	}
	add("late", "triage", "", t0.Add(time.Second))
	add("early", "triage", "", t0)
	add("other", "", "http://b", t0.Add(time.Minute))
	lanes, err := s.Lanes(ctx)
	want := []LaneDue{
		{Lane{URL: "http://a"}, time.UnixMilli(t0.UnixMilli())},
		{Lane{URL: "http://b"}, time.UnixMilli(t0.Add(time.Minute).UnixMilli())},
		{Lane{Destination: "triage"}, time.UnixMilli(t0.UnixMilli())},
	}
	if err != nil || !slices.Equal(lanes, want) {
		t.Fatalf("lanes %+v (%v)", lanes, err)
	}
	due, err := s.Due(ctx, Lane{Destination: "triage"}, t0.Add(time.Second), 50)
	if err != nil || len(due) != 2 || due[0].EnvelopeID != "early" || due[1].EnvelopeID != "late" || due[0].Destination != "triage" {
		t.Fatalf("a full lane hid or reordered another: %+v (%v)", due, err)
	}
	// Equal times keep the order of arrival.
	due, _ = s.Due(ctx, Lane{URL: "http://a"}, t0, 3)
	if due[0].EnvelopeID != "busy000" || due[1].EnvelopeID != "busy001" || due[2].EnvelopeID != "busy002" {
		t.Fatalf("%+v", due)
	}
}

// Finding work must stay an index lookup however long the queue is.
func TestLaneQueriesUseTheIndex(t *testing.T) {
	s := open(t)
	for _, q := range []string{
		`SELECT destination, url, next_attempt_at FROM outbox WHERE (destination, url) > ('a', 'b') ORDER BY destination, url, next_attempt_at LIMIT 1`,
		`SELECT envelope_id FROM outbox WHERE destination = '' AND url = 'b' AND next_attempt_at <= 5 ORDER BY next_attempt_at, created_at, rowid LIMIT 1`,
	} {
		rows, err := s.db.Query(`EXPLAIN QUERY PLAN ` + q)
		if err != nil {
			t.Fatal(err)
		}
		var plan string
		for rows.Next() {
			var a, b, c int
			var d string
			if err := rows.Scan(&a, &b, &c, &d); err != nil {
				t.Fatal(err)
			}
			plan += d + "\n"
		}
		_ = rows.Close()
		if !strings.Contains(plan, "SEARCH outbox USING") || !strings.Contains(plan, "outbox_lane_idx") || strings.Contains(plan, "TEMP B-TREE") {
			t.Errorf("%s\n%s", q, plan)
		}
	}
}

func TestReleaseToAnotherLaneSticks(t *testing.T) {
	s := open(t)
	if err := s.Commit(ctx, commit("q", "quarantine", "k")); err != nil {
		t.Fatal(err)
	}
	to := Lane{Destination: "restricted"}
	if err := s.Release(ctx, "q", to, []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.Due(ctx, to, t0, 5); len(due) != 1 {
		t.Fatalf("%+v", due)
	}
	if err := s.FailToQuarantine(ctx, "q", "t", "delivery_failed", []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	if q, _ := s.GetQuarantine(ctx, "q"); q.Destination != "restricted" || q.URL != "" || q.Status != StatusHeld {
		t.Fatalf("a failed release must stay bound to where it was sent: %+v", q)
	}
}

// oldSchema is a v0.1.0 database with one queued and one held event.
const oldSchema = `
CREATE TABLE seen (
	source_id TEXT NOT NULL,
	key       TEXT NOT NULL,
	seen_at   INTEGER NOT NULL,
	PRIMARY KEY (source_id, key)
);
CREATE INDEX seen_at_idx ON seen(seen_at);
CREATE TABLE outbox (
	envelope_id     TEXT PRIMARY KEY,
	source_id       TEXT NOT NULL,
	url             TEXT NOT NULL,
	envelope        BLOB NOT NULL,
	attempts        INTEGER NOT NULL DEFAULT 0,
	next_attempt_at INTEGER NOT NULL,
	last_error      TEXT NOT NULL DEFAULT '',
	created_at      INTEGER NOT NULL
);
CREATE INDEX outbox_due_idx ON outbox(next_attempt_at);
CREATE TABLE quarantine (
	envelope_id TEXT PRIMARY KEY,
	source_id   TEXT NOT NULL,
	event_type  TEXT NOT NULL,
	url         TEXT NOT NULL,
	reason      TEXT NOT NULL,
	envelope    BLOB NOT NULL,
	original    BLOB,
	status      TEXT NOT NULL DEFAULT 'held',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL
);
CREATE INDEX quarantine_status_idx ON quarantine(status, created_at);
INSERT INTO outbox(envelope_id, source_id, url, envelope, attempts, next_attempt_at, created_at) VALUES('o1', 'gh', 'http://agent', '{}', 3, 5, 5);
INSERT INTO quarantine(envelope_id, source_id, event_type, url, reason, envelope, created_at, updated_at) VALUES('q1', 'gh', 't', 'http://agent', 'r', CAST('{"policy":{"rule":"hidden"}}' AS BLOB), 5, 5);
`

func TestMigratesOldDatabase(t *testing.T) {
	for name, already := range map[string]string{
		"v0.1.0":            "",
		"has rule":          `ALTER TABLE quarantine ADD COLUMN rule TEXT NOT NULL DEFAULT ''; UPDATE quarantine SET rule = 'hidden'`,
		"half destinations": `ALTER TABLE quarantine ADD COLUMN destination TEXT NOT NULL DEFAULT ''`,
	} {
		t.Run(name, func(t *testing.T) { testMigration(t, already) })
	}
}

func testMigration(t *testing.T, already string) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(oldSchema + already); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	// The server and a CLI command may both be first to open it.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := Open(path)
			if err != nil {
				t.Errorf("concurrent migration: %v", err)
				return
			}
			_ = s.Close()
		}()
	}
	wg.Wait()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	due, err := s.Due(ctx, agentLane, t0, 5)
	if err != nil || len(due) != 1 || due[0].EnvelopeID != "o1" || due[0].Attempts != 3 {
		t.Fatalf("queued event lost: %+v (%v)", due, err)
	}
	q, err := s.GetQuarantine(ctx, "q1")
	if err != nil || q.Destination != "" || q.Rule != "hidden" || q.URL != "http://agent" {
		t.Fatalf("held event changed: %+v (%v)", q, err)
	}
	if err := s.Release(ctx, "q1", agentLane, []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	// An older gate can still insert after a downgrade.
	if _, err := s.db.Exec(`INSERT INTO outbox(envelope_id, source_id, url, envelope, next_attempt_at, created_at) VALUES('o2', 'gh', 'http://agent', '{}', 6, 6)`); err != nil {
		t.Fatal(err)
	}
	if due, _ := s.Due(ctx, agentLane, t0, 5); len(due) != 3 {
		t.Fatalf("%+v", due)
	}
}
