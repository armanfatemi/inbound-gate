package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st.DB()
}

func newRecorder(t *testing.T, opts Options) *Recorder {
	t.Helper()
	if opts.Retention == 0 {
		opts.Retention = 168 * time.Hour
	}
	if opts.MaxEvents == 0 {
		opts.MaxEvents = 1000
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return t0.Add(time.Hour) }
	}
	r, err := Open(context.Background(), openDB(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testEnvelope(id, action, text string) []byte {
	env := envelope.Envelope{
		EnvelopeID: id,
		ReceivedAt: t0,
		Source:     envelope.Source{ID: "github", Kind: "github", Verified: true, DeliveryID: "d-" + id},
		Event:      envelope.Event{Type: "issues.opened", Structural: map[string]any{"sender.login": "mallory", "issue.number": 42}},
		Untrusted: []envelope.Field{
			{Name: "issue.title", Author: envelope.Author{ID: "mallory", Trust: envelope.TrustExternal}, Text: "Typo"},
			{Name: "issue.body", Author: envelope.Author{ID: "mallory", Trust: envelope.TrustExternal}, Text: text,
				Modifications: []envelope.Modification{{Kind: "html_comments_removed", Count: 2}, {Kind: "unicode_normalized", Count: 1}}},
		},
		Policy: envelope.Decision{Rule: "r", Action: envelope.Action(action)},
	}
	b, _ := json.Marshal(env)
	return b
}

func decided(id, action string, at time.Time) audit.Record {
	v := true
	return audit.Record{
		Time: at, Stage: audit.StageDecided, Source: "github", EnvelopeID: id, DeliveryID: "d-" + id,
		EventType: "issues.opened", Verified: &v, Action: action, Rule: "outside-issues", HTTPStatus: 202,
		RemoteIP: "192.0.2.1", ContentSHA256: "abc123", BodyBytes: 900, LatencyMS: 2.5,
		Fields:   []audit.Field{{Name: "issue.body", Author: "mallory", Trust: envelope.TrustExternal, Text: "secret words"}},
		Envelope: testEnvelope(id, action, "secret words"),
	}
}

func write(t *testing.T, r *Recorder, recs ...audit.Record) {
	t.Helper()
	if err := r.Write(context.Background(), recs...); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, r *Recorder, ref string) *Detail {
	t.Helper()
	d, err := r.Get(context.Background(), ref)
	if err != nil {
		t.Fatalf("get %s: %v", ref, err)
	}
	return d
}

func stages(d *Detail) string {
	var s []string
	for _, st := range d.Stages {
		s = append(s, st.Stage)
	}
	return strings.Join(s, ",")
}

func TestDeliveredLifecycle(t *testing.T) {
	r := newRecorder(t, Options{StoreContent: true})
	write(t, r,
		decided("env_A", "deliver", t0),
		audit.Record{Time: t0.Add(time.Second), Stage: audit.StageDelivered, Source: "github", EnvelopeID: "env_A", Attempt: 1, HTTPStatus: 200},
	)
	d := get(t, r, "env_A")
	if d.Status != StatusDelivered || d.Action != "deliver" || d.Rule != "outside-issues" || d.Attempts != 1 {
		t.Fatalf("summary wrong: %+v", d.Event)
	}
	if d.Author != "mallory" || d.Trust != "external" || d.Fields != 2 || d.Removals != 2 {
		t.Fatalf("author, trust, fields or removals wrong: %+v", d.Event)
	}
	if !d.ReceivedAt.Equal(t0.Add(-2500*time.Microsecond).Truncate(time.Millisecond)) && !d.ReceivedAt.Equal(t0.Add(-2*time.Millisecond)) {
		t.Fatalf("received_at should be the decision time minus its latency, got %v", d.ReceivedAt)
	}
	if stages(d) != "decided,delivered" {
		t.Fatalf("stages %s", stages(d))
	}
	if !d.ContentStored || !strings.Contains(string(d.Envelope), "secret words") {
		t.Fatal("envelope not stored")
	}
	if d.Ref != "env_A" || d.RemoteIP != "192.0.2.1" || d.BodyBytes != 900 || d.Verified == nil || !*d.Verified {
		t.Fatalf("detail wrong: %+v", d)
	}
	if len(d.Untrusted) != 2 || d.Untrusted[1].Text != "" || d.Untrusted[1].Modifications[0].Kind != "html_comments_removed" {
		t.Fatalf("field summaries wrong: %+v", d.Untrusted)
	}
}

// An unmapped field has no author and unknown trust. The event shows the
// lowest trust but still names the person who wrote the mapped fields.
func TestAuthorSkipsUnnamedFields(t *testing.T) {
	r := newRecorder(t, Options{})
	rec := decided("env_U", "deliver", t0)
	rec.Envelope = nil
	rec.Fields = []audit.Field{
		{Name: "ticket.body", Author: "customer@example.com", Trust: envelope.TrustExternal},
		{Name: "type", Trust: envelope.TrustUnknown},
	}
	write(t, r, rec)
	d := get(t, r, "env_U")
	if d.Author != "customer@example.com" || d.Trust != "unknown" {
		t.Fatalf("author %q trust %q", d.Author, d.Trust)
	}
}

// The deliverer can log "delivered" before the gate logs "decided".
func TestOutOfOrderStagesKeepFinalStatus(t *testing.T) {
	r := newRecorder(t, Options{})
	write(t, r, audit.Record{Time: t0, Stage: audit.StageDelivered, Source: "github", EnvelopeID: "env_B", Attempt: 1})
	write(t, r, decided("env_B", "deliver", t0))
	d := get(t, r, "env_B")
	if d.Status != StatusDelivered || d.EventType != "issues.opened" {
		t.Fatalf("got %+v", d.Event)
	}
	page, _ := r.List(context.Background(), Filter{})
	if len(page.Events) != 1 {
		t.Fatalf("one event expected, got %d", len(page.Events))
	}
}

func TestQuarantineReleaseAndDrop(t *testing.T) {
	r := newRecorder(t, Options{StoreContent: true})
	write(t, r, decided("env_C", "quarantine", t0))
	if s := get(t, r, "env_C").Status; s != StatusHeld {
		t.Fatalf("status %s", s)
	}
	released := testEnvelope("env_C", "deliver", "released text")
	write(t, r,
		audit.Record{Time: t0.Add(time.Minute), Stage: audit.StageReleased, Source: "github", EnvelopeID: "env_C", Reason: "released by ui", Envelope: released},
	)
	d := get(t, r, "env_C")
	if d.Status != StatusReleased || d.StatusReason != "released by ui" || !strings.Contains(string(d.Envelope), "released text") {
		t.Fatalf("release not recorded: %+v", d.Event)
	}
	write(t, r, audit.Record{Time: t0.Add(2 * time.Minute), Stage: audit.StageDelivered, Source: "github", EnvelopeID: "env_C", Attempt: 1})
	if d := get(t, r, "env_C"); d.Status != StatusDelivered || stages(d) != "decided,released,delivered" {
		t.Fatalf("got %s %s", d.Status, stages(d))
	}

	write(t, r, decided("env_D", "quarantine", t0), audit.Record{Time: t0.Add(time.Minute), Stage: audit.StageDropped, EnvelopeID: "env_D", Reason: "dropped by ui"})
	if d := get(t, r, "env_D"); d.Status != StatusDropped {
		t.Fatalf("got %s", d.Status)
	}
	write(t, r, decided("env_E", "drop", t0))
	if d := get(t, r, "env_E"); d.Status != StatusDropped {
		t.Fatalf("got %s", d.Status)
	}
}

func TestRetryThenFail(t *testing.T) {
	r := newRecorder(t, Options{})
	write(t, r, decided("env_F", "deliver", t0))
	if s := get(t, r, "env_F").Status; s != StatusPending {
		t.Fatalf("status %s", s)
	}
	write(t, r, audit.Record{Time: t0.Add(time.Second), Stage: audit.StageDeliveryRetry, EnvelopeID: "env_F", Attempt: 1, Reason: "HTTP 500", HTTPStatus: 500})
	if d := get(t, r, "env_F"); d.Status != StatusRetrying || d.Attempts != 1 {
		t.Fatalf("got %+v", d.Event)
	}
	write(t, r, audit.Record{Time: t0.Add(3 * time.Second), Stage: audit.StageDeliveryFailed, EnvelopeID: "env_F", Attempt: 2, Reason: "delivery_failed: HTTP 500"})
	d := get(t, r, "env_F")
	if d.Status != StatusHeld || d.Attempts != 2 || d.StatusReason != "delivery_failed: HTTP 500" {
		t.Fatalf("got %+v", d.Event)
	}
	if d.Stages[1].HTTPStatus != 500 || d.Stages[1].Attempt != 1 {
		t.Fatalf("stage details lost: %+v", d.Stages[1])
	}
}

func TestRejectedAndDuplicateAreMetadataOnly(t *testing.T) {
	r := newRecorder(t, Options{StoreContent: true, Known: func(id string) bool { return id == "github" }})
	write(t, r,
		audit.Record{Time: t0, Stage: audit.StageRejected, Source: "github", HTTPStatus: 401, Reason: "authentication failed: signature does not match", RemoteIP: "203.0.113.9", BodyBytes: 77},
		audit.Record{Time: t0, Stage: audit.StageRejected, Source: "evil<script>" + strings.Repeat("x", 500), HTTPStatus: 404, Reason: "unknown source"},
		audit.Record{Time: t0, Stage: audit.StageDuplicate, Source: "github", DeliveryID: "d-1", HTTPStatus: 202, Reason: "already received"},
	)
	page, err := r.List(context.Background(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 3 {
		t.Fatalf("want 3, got %d", len(page.Events))
	}
	unknown := page.Events[1]
	if unknown.Source != "unknown" || !strings.HasPrefix(unknown.Reason, `unknown source "evil<script>`) || len(unknown.Reason) > 120 {
		t.Fatalf("unknown source not normalised: %+v", unknown)
	}
	rej := get(t, r, page.Events[2].Ref)
	if rej.Status != StatusRejected || rej.HTTPStatus != 401 || rej.ContentStored || rej.Envelope != nil || rej.EnvelopeID != "" {
		t.Fatalf("rejected wrong: %+v", rej)
	}
	if page.Events[0].Status != StatusDuplicate {
		t.Fatalf("got %s", page.Events[0].Status)
	}
}

// With store_content off, no authored text reaches the database at all.
func TestStoreContentOffStoresNoText(t *testing.T) {
	db := openDB(t)
	r, err := Open(context.Background(), db, Options{Retention: time.Hour * 1000, MaxEvents: 100, StoreContent: false, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	write(t, r, decided("env_G", "quarantine", t0),
		audit.Record{Time: t0, Stage: audit.StageReleased, EnvelopeID: "env_G", Envelope: testEnvelope("env_G", "deliver", "secret words")})
	for _, q := range []string{
		`SELECT COUNT(*) FROM ui_events WHERE CAST(envelope AS TEXT) LIKE '%secret%' OR CAST(summary AS TEXT) LIKE '%secret%' OR envelope IS NOT NULL`,
		`SELECT COUNT(*) FROM ui_stages WHERE reason LIKE '%secret%'`,
	} {
		var n int
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("authored text stored: %s", q)
		}
	}
	d := get(t, r, "env_G")
	if d.ContentStored || d.Envelope != nil || d.Author != "mallory" || d.Removals != 2 {
		t.Fatalf("metadata missing or content present: %+v", d)
	}
}

// Turning store_content off later clears envelopes already stored.
func TestOpenWithoutContentClearsOldEnvelopes(t *testing.T) {
	db := openDB(t)
	r, err := Open(context.Background(), db, Options{Retention: time.Hour, MaxEvents: 10, StoreContent: true})
	if err != nil {
		t.Fatal(err)
	}
	write(t, r, decided("env_H", "deliver", t0))
	if _, err := Open(context.Background(), db, Options{Retention: time.Hour, MaxEvents: 10, StoreContent: false}); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM ui_events WHERE envelope IS NOT NULL`).Scan(&n)
	if n != 0 {
		t.Fatal("old envelopes kept after store_content was turned off")
	}
	if err := Purge(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM ui_events`).Scan(&n); err == nil {
		t.Fatal("purge should remove the history tables")
	}
}

func TestPruneByRetentionAndCount(t *testing.T) {
	now := t0.Add(10 * 24 * time.Hour)
	r := newRecorder(t, Options{Retention: 24 * time.Hour, MaxEvents: 3, Now: func() time.Time { return now }})
	write(t, r, decided("env_old", "deliver", t0)) // older than retention
	for i := range 5 {
		write(t, r, decided(fmt.Sprintf("env_%d", i), "deliver", now.Add(-time.Duration(5-i)*time.Minute)))
	}
	// A flood of rejected requests must not push accepted events out.
	for i := range 10 {
		write(t, r, audit.Record{Time: now, Stage: audit.StageRejected, Source: "github", HTTPStatus: 401, Reason: fmt.Sprint(i)})
	}
	n, err := r.Prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1+2+7 {
		t.Fatalf("pruned %d, want 10", n)
	}
	page, _ := r.List(context.Background(), Filter{Limit: 100})
	var accepted, rejected []string
	for _, e := range page.Events {
		if e.EnvelopeID != "" {
			accepted = append(accepted, e.EnvelopeID)
		} else {
			rejected = append(rejected, e.Reason)
		}
	}
	if strings.Join(accepted, ",") != "env_4,env_3,env_2" || strings.Join(rejected, ",") != "9,8,7" {
		t.Fatalf("kept accepted %v rejected %v", accepted, rejected)
	}
	var orphans int
	_ = r.db.QueryRow(`SELECT COUNT(*) FROM ui_stages WHERE event_id NOT IN (SELECT id FROM ui_events)`).Scan(&orphans)
	if orphans != 0 {
		t.Fatalf("%d stage rows left behind", orphans)
	}
}

func TestListFiltersAndPagination(t *testing.T) {
	r := newRecorder(t, Options{})
	for i := range 7 {
		rec := decided(fmt.Sprintf("env_%02d", i), []string{"deliver", "quarantine", "drop"}[i%3], t0.Add(time.Duration(i)*time.Minute))
		if i == 6 {
			rec.Source, rec.EventType = "helpdesk", "ticket.created"
		}
		write(t, r, rec)
	}
	write(t, r, audit.Record{Time: t0.Add(10 * time.Minute), Stage: audit.StageRejected, Source: "github", HTTPStatus: 401})
	ctx := context.Background()
	cases := []struct {
		f    Filter
		want string
	}{
		{Filter{}, "-,env_06,env_05,env_04,env_03,env_02,env_01,env_00"},
		{Filter{Action: "quarantine"}, "env_04,env_01"},
		{Filter{Status: []string{StatusHeld, StatusDropped}}, "env_05,env_04,env_02,env_01"},
		{Filter{Status: []string{StatusRejected}}, "-"},
		{Filter{Source: "helpdesk"}, "env_06"},
		{Filter{EventType: "ticket.created"}, "env_06"},
		{Filter{Query: "ENV_03"}, "env_03"},
		{Filter{Query: "d-env_05"}, "env_05"},
		{Filter{Since: t0.Add(4*time.Minute - time.Second), Until: t0.Add(6*time.Minute - time.Second)}, "env_05,env_04"},
	}
	for _, c := range cases {
		page, err := r.List(ctx, c.f)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range page.Events {
			if e.EnvelopeID == "" {
				got = append(got, "-")
			} else {
				got = append(got, e.EnvelopeID)
			}
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%+v: got %v, want %s", c.f, got, c.want)
		}
	}
	if _, err := r.List(ctx, Filter{Status: []string{"bogus"}}); err == nil {
		t.Fatal("unknown status should be an error")
	}

	// Pages of three, following the cursor.
	var all []string
	f := Filter{Limit: 3}
	for {
		page, err := r.List(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Events {
			all = append(all, e.Ref)
		}
		if page.Next == "" {
			break
		}
		if f.Before, err = ParseCursor(page.Next); err != nil {
			t.Fatal(err)
		}
	}
	if len(all) != 8 {
		t.Fatalf("paged %d events: %v", len(all), all)
	}
	if _, err := ParseCursor("x"); err == nil {
		t.Fatal("bad cursor accepted")
	}
}

func TestLookup(t *testing.T) {
	r := newRecorder(t, Options{})
	write(t, r, decided("env_L1", "quarantine", t0), decided("env_L2", "deliver", t0))
	got, err := r.Lookup(context.Background(), []string{"env_L1", "env_missing"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["env_L1"].Status != StatusHeld {
		t.Fatalf("got %+v", got)
	}
	if got, _ := r.Lookup(context.Background(), nil); len(got) != 0 {
		t.Fatal("empty lookup")
	}
}

func TestGetUnknown(t *testing.T) {
	r := newRecorder(t, Options{})
	if _, ok, err := r.Oldest(context.Background()); ok || err != nil {
		t.Fatal("empty history has no oldest event")
	}
	for _, ref := range []string{"env_nope", "999", "abc"} {
		if _, err := r.Get(context.Background(), ref); err != ErrNotFound {
			t.Fatalf("%s: want ErrNotFound, got %v", ref, err)
		}
	}
}

func TestStatsAndFacets(t *testing.T) {
	r := newRecorder(t, Options{})
	write(t, r,
		decided("env_1", "deliver", t0.Add(1*time.Minute)),
		audit.Record{Time: t0.Add(2 * time.Minute), Stage: audit.StageDelivered, EnvelopeID: "env_1"},
		decided("env_2", "quarantine", t0.Add(11*time.Minute)),
		decided("env_3", "drop", t0.Add(12*time.Minute)),
		audit.Record{Time: t0.Add(25 * time.Minute), Stage: audit.StageRejected, Source: "github", HTTPStatus: 401},
		audit.Record{Time: t0.Add(26 * time.Minute), Stage: audit.StageDuplicate, Source: "github"},
		decided("env_out", "deliver", t0.Add(2*time.Hour)), // outside the window
	)
	s, err := r.Stats(context.Background(), t0, t0.Add(30*time.Minute), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Buckets) != 3 || s.BucketSeconds != 600 {
		t.Fatalf("buckets %d of %ds", len(s.Buckets), s.BucketSeconds)
	}
	if s.Buckets[0].Counts[StatusDelivered] != 1 || s.Buckets[1].Counts[StatusHeld] != 1 || s.Buckets[1].Counts[StatusDropped] != 1 ||
		s.Buckets[2].Counts[StatusRejected] != 1 || s.Buckets[2].Counts[StatusDuplicate] != 1 {
		t.Fatalf("bucket counts wrong: %+v", s.Buckets)
	}
	if s.Received != 3 || s.Totals[StatusDelivered] != 1 || s.Totals[StatusRejected] != 1 {
		t.Fatalf("totals wrong: received %d %v", s.Received, s.Totals)
	}
	if len(s.Sources) != 1 || s.Sources[0].Source != "github" || s.Sources[0].Total != 5 {
		t.Fatalf("sources wrong: %+v", s.Sources)
	}
	if s.LatencyP50MS != 2.5 {
		t.Fatalf("p50 %v", s.LatencyP50MS)
	}
	if old, ok, err := r.Oldest(context.Background()); err != nil || !ok || !old.Equal(t0.Add(time.Minute-2*time.Millisecond)) {
		t.Fatalf("oldest %v %v %v", old, ok, err)
	}
	f, err := r.Facets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.Sources, ",") != "github" || strings.Join(f.EventTypes, ",") != "issues.opened" {
		t.Fatalf("facets %+v", f)
	}
}

func TestRunFlushAndSubscribe(t *testing.T) {
	r := newRecorder(t, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	sub := r.Subscribe()
	r.Add(decided("env_S", "deliver", t0))
	if err := r.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-sub.C:
		if ev.EnvelopeID != "env_S" || ev.Status != StatusPending {
			t.Fatalf("got %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event published")
	}
	sub.Close()
	sub.Close() // twice is fine
	other := r.Subscribe()
	cancel()
	<-done
	if _, ok := <-other.C; ok {
		t.Fatal("subscriptions close when the recorder stops")
	}
	if err := r.Flush(context.Background()); err == nil {
		t.Fatal("flush after stop should fail")
	}
}

func TestSlowSubscriberIsMarkedLagged(t *testing.T) {
	r := newRecorder(t, Options{})
	sub := r.Subscribe()
	defer sub.Close()
	for i := range subBuffer + 5 {
		write(t, r, decided(fmt.Sprintf("env_%d", i), "deliver", t0))
	}
	if !sub.TakeLagged() || sub.TakeLagged() {
		t.Fatal("lag should be reported once")
	}
}

func TestFullQueueDropsInsteadOfBlocking(t *testing.T) {
	r := newRecorder(t, Options{Buffer: 2})
	for range 5 {
		r.Add(audit.Record{Stage: audit.StageRejected})
	}
	if r.Dropped() != 3 {
		t.Fatalf("dropped %d", r.Dropped())
	}
}

func TestExpiredEventLosesItsText(t *testing.T) {
	r := newRecorder(t, Options{StoreContent: true})
	write(t, r, decided("env_X", "quarantine", t0), audit.Record{Time: t0.Add(time.Hour), Stage: audit.StageExpired, Source: "github", EnvelopeID: "env_X", Reason: "held longer than quarantine.retention"})
	d := get(t, r, "env_X")
	if d.Status != StatusExpired || d.ContentStored || stages(d) != "decided,expired" || d.Author != "mallory" || !strings.Contains(d.StatusReason, "retention") {
		t.Fatalf("%+v", d)
	}
	page, err := r.List(context.Background(), Filter{Status: []string{StatusExpired}})
	if err != nil || len(page.Events) != 1 {
		t.Fatalf("%+v %v", page, err)
	}
}

// Endpoint checks are in the audit log but are not events.
func TestHandshakeIsNotAnEvent(t *testing.T) {
	r := &Recorder{in: make(chan item, 1)}
	r.Add(audit.Record{Stage: audit.StageHandshake, Source: "slack"})
	if len(r.in) != 0 || r.Dropped() != 0 {
		t.Fatal("handshake was recorded")
	}
}

// The error of a rule can quote the value it failed on. The quarantine cuts
// that when the event expires, and so must the history.
func TestExpiredEventLosesQuotedText(t *testing.T) {
	r := newRecorder(t, Options{StoreContent: true})
	held := decided("env_X", "quarantine", t0)
	held.Reason = "policy error: no such key: quoted words"
	write(t, r, held, audit.Record{Time: t0.Add(time.Hour), Stage: audit.StageExpired, Source: "github", EnvelopeID: "env_X", Reason: "held longer than quarantine.retention"})
	b, err := json.Marshal(get(t, r, "env_X"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "quoted words") || !strings.Contains(string(b), `"policy error"`) {
		t.Fatalf("%s", b)
	}
}
