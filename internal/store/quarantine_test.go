package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func hold(t *testing.T, s *Store, id string, at time.Time, edit func(*Commit)) {
	t.Helper()
	c := commit(id, "quarantine", "k:"+id)
	c.At, c.Rule, c.Original = at, "default", []byte("raw "+id)
	if edit != nil {
		edit(&c)
	}
	if err := s.Commit(ctx, c); err != nil {
		t.Fatal(err)
	}
}

func ids(qs []Quarantined) string {
	var out []string
	for _, q := range qs {
		out = append(out, q.EnvelopeID)
	}
	return strings.Join(out, ",")
}

// v010 is the quarantine table as v0.1.0 created it.
const v010 = `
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
CREATE INDEX quarantine_status_idx ON quarantine(status, created_at);`

func TestOldDatabaseIsUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	// v0.1.0 already used WAL. Switching to it can fail as "locked" when
	// several processes try at once, which is not what is tested here.
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(v010); err != nil {
		t.Fatal(err)
	}
	for id, env := range map[string]string{"good": `{"policy":{"rule":"hidden-content"}}`, "norule": `{}`, "broken": `not json`} {
		if _, err := db.Exec(`INSERT INTO quarantine(envelope_id, source_id, event_type, url, reason, envelope, created_at, updated_at) VALUES(?, 'gh', 'push', 'http://a', 'r', ?, 1, 1)`, id, []byte(env)); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	// The server and the CLI may both open an old file at once.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			s, err := Open(path)
			if err != nil {
				t.Error(err)
				return
			}
			_ = s.Close()
		})
	}
	wg.Wait()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for id, want := range map[string]string{"good": "hidden-content", "norule": "", "broken": ""} {
		q, err := s.GetQuarantine(ctx, id)
		if err != nil || q.Rule != want || q.Status != StatusHeld || len(q.Envelope) == 0 {
			t.Errorf("%s: %+v %v", id, q, err)
		}
	}
	if err := s.Release(ctx, "good", agentLane, []byte(`{}`), t0); err != nil {
		t.Fatal(err)
	}
	// An older binary sharing the file does not know the new column.
	if _, err := s.DB().Exec(`INSERT INTO quarantine(envelope_id, source_id, event_type, url, reason, envelope, created_at, updated_at) VALUES('later', 'gh', 'push', 'u', 'r', '{}', 1, 1)`); err != nil {
		t.Fatal(err)
	}
}

func TestFindQuarantine(t *testing.T) {
	s := open(t)
	hold(t, s, "a", t0, nil)
	hold(t, s, "b", t0.Add(time.Hour), func(c *Commit) { c.Source = "hd"; c.EventType = "ticket" })
	hold(t, s, "c", t0.Add(2*time.Hour), func(c *Commit) { c.Rule = "hidden" })
	hold(t, s, "d", t0.Add(3*time.Hour), nil)
	if err := s.Drop(ctx, "d", t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		f    QuarantineFilter
		want string
	}{
		{QuarantineFilter{}, "d,c,b,a"},
		{QuarantineFilter{Limit: 2}, "d,c"},
		{QuarantineFilter{Status: StatusHeld}, "c,b,a"},
		{QuarantineFilter{Source: "hd"}, "b"},
		{QuarantineFilter{EventType: "ticket"}, "b"},
		{QuarantineFilter{Rule: "hidden"}, "c"},
		{QuarantineFilter{HeldBefore: t0.Add(time.Hour)}, "a"},
		{QuarantineFilter{HeldAfter: t0.Add(time.Hour), Status: StatusHeld}, "c,b"},
		{QuarantineFilter{Source: "gh", Rule: "default", Status: StatusHeld}, "a"},
		{QuarantineFilter{Source: "x' OR 1=1 --"}, ""},
	} {
		got, err := s.FindQuarantine(ctx, c.f)
		if err != nil || ids(got) != c.want {
			t.Errorf("%+v: got %s (%v), want %s", c.f, ids(got), err, c.want)
		}
	}
}

func TestExpireQuarantine(t *testing.T) {
	s := open(t)
	hold(t, s, "old", t0, func(c *Commit) { c.Reason = `policy error: parsing "their words"` })
	hold(t, s, "older", t0.Add(-time.Hour), nil)
	hold(t, s, "fresh", t0.Add(2*time.Hour), nil)
	hold(t, s, "gone", t0, nil)
	if err := s.Drop(ctx, "gone", t0); err != nil {
		t.Fatal(err)
	}
	cut, now := t0.Add(time.Hour), t0.Add(3*time.Hour)
	first, err := s.ExpireQuarantine(ctx, cut, now, 1)
	if err != nil || ids(first) != "older" || first[0].SourceID != "gh" || first[0].EventType != "issues.opened" || first[0].Rule != "default" {
		t.Fatalf("oldest first, one at a time: %+v %v", first, err)
	}
	if rest, err := s.ExpireQuarantine(ctx, cut, now, 10); err != nil || ids(rest) != "old" {
		t.Fatalf("%s %v", ids(rest), err)
	}
	if again, _ := s.ExpireQuarantine(ctx, cut, now, 10); len(again) != 0 {
		t.Fatalf("expired twice: %s", ids(again))
	}
	q, err := s.GetQuarantine(ctx, "old")
	if err != nil || q.Status != StatusExpired || len(q.Envelope) != 0 || len(q.Original) != 0 || q.Reason != "policy error" || !q.UpdatedAt.Equal(now) {
		t.Fatalf("text must be gone and the record kept: %+v %v", q, err)
	}
	if err := s.Release(ctx, "old", agentLane, []byte("{}"), now); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("an expired event must not be releasable: %v", err)
	}
	if q, _ := s.GetQuarantine(ctx, "gone"); q.Status != StatusDropped {
		t.Fatalf("dropped event changed to %s", q.Status)
	}
}

// A released event whose delivery fails goes back to held. Its age counts
// from then, or a late failure would expire it before anyone saw it.
func TestExpiryCountsFromTheLastHold(t *testing.T) {
	s := open(t)
	hold(t, s, "a", t0, nil)
	if err := s.Release(ctx, "a", agentLane, []byte(`{}`), t0.Add(9*time.Hour)); err != nil {
		t.Fatal(err)
	}
	failed := t0.Add(10 * time.Hour)
	if err := s.FailToQuarantine(ctx, "a", "issues.opened", "delivery_failed", []byte(`{"policy":{"rule":"owners"}}`), failed); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ExpireQuarantine(ctx, t0.Add(9*time.Hour), failed, 10); len(got) != 0 {
		t.Fatal("expired by its first hold time")
	}
	n, oldest, err := s.HeldStats(ctx)
	if err != nil || n != 1 || !oldest.Equal(failed) {
		t.Fatalf("held stats %d %v %v", n, oldest, err)
	}
	if got, _ := s.FindQuarantine(ctx, QuarantineFilter{HeldBefore: failed}); len(got) != 0 {
		t.Fatal("age filter must use the last hold too")
	}
	if got, _ := s.ExpireQuarantine(ctx, failed.Add(time.Second), failed, 10); len(got) != 1 {
		t.Fatal("should expire once old enough")
	}
	if n, oldest, _ := s.HeldStats(ctx); n != 0 || !oldest.IsZero() {
		t.Fatalf("nothing held: %d %v", n, oldest)
	}
}

func TestFailedDeliveryRecordsItsRule(t *testing.T) {
	s := open(t)
	for id, env := range map[string]string{"a": `{"policy":{"rule":"owners"}}`, "b": "not json"} {
		if err := s.Commit(ctx, commit(id, "deliver", "k:"+id)); err != nil {
			t.Fatal(err)
		}
		if err := s.FailToQuarantine(ctx, id, "push", "delivery_failed", []byte(env), t0); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.FindQuarantine(ctx, QuarantineFilter{Rule: "owners"}); ids(got) != "a" {
		t.Fatalf("got %s", ids(got))
	}
}

func TestExpiryRacesWithRelease(t *testing.T) {
	s := open(t)
	const n = 60
	for i := range n {
		hold(t, s, fmt.Sprintf("e%02d", i), t0, nil)
	}
	var mu sync.Mutex
	released, expired := map[string]bool{}, map[string]bool{}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range n {
			id := fmt.Sprintf("e%02d", i)
			switch err := s.Release(ctx, id, agentLane, []byte(`{}`), t0); {
			case err == nil:
				mu.Lock()
				released[id] = true
				mu.Unlock()
			case !errors.Is(err, ErrNotHeld):
				t.Error(err)
			}
		}
	})
	wg.Go(func() {
		for {
			got, err := s.ExpireQuarantine(ctx, t0.Add(time.Hour), t0.Add(time.Hour), 3)
			if err != nil {
				t.Error(err)
			}
			if len(got) == 0 {
				return
			}
			mu.Lock()
			for _, q := range got {
				expired[q.EnvelopeID] = true
			}
			mu.Unlock()
		}
	})
	wg.Wait()
	for id := range released {
		if expired[id] {
			t.Errorf("%s was both released and expired", id)
		}
	}
	depth, _ := s.OutboxDepth(ctx)
	if len(released)+len(expired) != n || depth != len(released) {
		t.Fatalf("released %d, expired %d, queued %d of %d", len(released), len(expired), depth, n)
	}
}

func TestWipeFinished(t *testing.T) {
	s := open(t)
	for _, id := range []string{"rel", "drop", "held", "recent"} {
		hold(t, s, id, t0, nil)
	}
	_ = s.Release(ctx, "rel", agentLane, []byte(`{"text":"x"}`), t0)
	_ = s.Drop(ctx, "drop", t0)
	_ = s.Drop(ctx, "recent", t0.Add(2*time.Hour))
	n, err := s.WipeFinished(ctx, t0.Add(time.Hour), 10)
	if err != nil || n != 2 {
		t.Fatalf("wiped %d %v", n, err)
	}
	if n, _ := s.WipeFinished(ctx, t0.Add(time.Hour), 10); n != 0 {
		t.Fatal("already wiped rows are not touched again")
	}
	for id, kept := range map[string]bool{"rel": false, "drop": false, "held": true, "recent": true} {
		q, err := s.GetQuarantine(ctx, id)
		if err != nil || (len(q.Envelope) > 0) != kept || (len(q.Original) > 0) != kept {
			t.Errorf("%s: envelope %q original %q, want kept=%v (%v)", id, q.Envelope, q.Original, kept, err)
		}
	}
	// The release is still queued and its text is untouched there.
	due, _ := s.Due(ctx, agentLane, t0.Add(time.Hour), 10)
	if len(due) != 1 || !json.Valid(due[0].Envelope) || len(due[0].Envelope) == 0 {
		t.Fatalf("outbox %+v", due)
	}
}
