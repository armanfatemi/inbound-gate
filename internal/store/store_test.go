package store

import (
	"context"
	"errors"
	"path/filepath"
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
	if _, ok, _ := s.NextDue(ctx); ok {
		t.Fatal("empty outbox has no due time")
	}
	for _, id := range []string{"a", "b"} {
		if err := s.Commit(ctx, commit(id, "deliver", "k:"+id)); err != nil {
			t.Fatal(err)
		}
	}
	due, err := s.Due(ctx, t0, 10)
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
	if due, _ := s.Due(ctx, t0, 10); len(due) != 0 {
		t.Fatal("retried item should not be due yet")
	}
	next, ok, _ := s.NextDue(ctx)
	if !ok || !next.Equal(t0.Add(time.Minute)) {
		t.Fatalf("next due %v", next)
	}
	due, _ = s.Due(ctx, t0.Add(time.Minute), 10)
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
	if err := s.Release(ctx, "q1", []byte(`{"released":true}`), t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(ctx, "q1", nil, t0); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("double release: %v", err)
	}
	if err := s.Release(ctx, "missing", nil, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	due, _ := s.Due(ctx, t0.Add(time.Second), 10)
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
