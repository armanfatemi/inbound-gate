package deliver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

func static(s Settings) func() Settings { return func() Settings { return s } }

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func queue(t *testing.T, s *store.Store, id, url string) {
	t.Helper()
	queueTo(t, s, id, "", url)
}

func queueTo(t *testing.T, s *store.Store, id, dest, url string) {
	t.Helper()
	env, _ := json.Marshal(envelope.Envelope{EnvelopeID: id, Event: envelope.Event{Type: "issues.opened"}, Policy: envelope.Decision{Action: "deliver"}})
	if err := s.Commit(context.Background(), store.Commit{Source: "gh", Keys: []string{"k:" + id}, At: time.Now(), Action: "deliver",
		EnvelopeID: id, EventType: "issues.opened", Destination: dest, URL: url, Envelope: env}); err != nil {
		t.Fatal(err)
	}
}

func TestRunDeliversOnWakeAndStops(t *testing.T) {
	var hits atomic.Int32
	var sigOK atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sigOK.Store(envelope.Verify(b, r.Header.Get(envelope.SignatureHeader), time.Now(), time.Minute, []byte("k")) == nil &&
			strings.HasPrefix(r.Header.Get("User-Agent"), "inbound-gate/"))
		hits.Add(1)
	}))
	defer srv.Close()
	s := openStore(t)
	wake := make(chan struct{}, 1)
	var buf bytes.Buffer
	m := audit.NewMetrics()
	d := &Deliverer{Store: s, Settings: static(Settings{Keys: [][]byte{[]byte("k")}, MaxAttempts: 3}), Audit: audit.New(false, &buf), Metrics: m, Wake: wake, Poll: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()

	queue(t, s, "e1", srv.URL)
	wake <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 1 || !sigOK.Load() {
		t.Fatalf("hits %d sig %v", hits.Load(), sigOK.Load())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
	if !strings.Contains(buf.String(), `"stage":"delivered"`) {
		t.Fatal("delivery not audited")
	}
}

func TestRunWakesForScheduledRetry(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	s := openStore(t)
	queue(t, s, "e1", srv.URL)
	d := &Deliverer{Store: s, Settings: static(Settings{Keys: [][]byte{[]byte("k")}, MaxAttempts: 3}), Audit: audit.New(false),
		Backoff: func(int) time.Duration { return 50 * time.Millisecond }, Poll: time.Hour}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go d.Run(ctx)
	for hits.Load() < 2 && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 2 {
		t.Fatal("retry was not attempted at its due time")
	}
	time.Sleep(50 * time.Millisecond)
	if n, _ := s.OutboxDepth(context.Background()); n != 0 {
		t.Fatalf("outbox %d", n)
	}
}

func TestUnreachableAgentRetriesThenQuarantines(t *testing.T) {
	s := openStore(t)
	queue(t, s, "e1", "http://127.0.0.1:1/unreachable")
	var buf bytes.Buffer
	d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 2}), Audit: audit.New(false, &buf), Backoff: func(int) time.Duration { return 0 }}
	ctx := context.Background()
	if n, err := d.RunOnce(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := d.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	q, err := s.GetQuarantine(ctx, "e1")
	if err != nil || !strings.HasPrefix(q.Reason, "delivery_failed") || q.EventType != "issues.opened" {
		t.Fatalf("%+v %v", q, err)
	}
	if !strings.Contains(buf.String(), "delivery_retry") || !strings.Contains(buf.String(), "delivery_failed") {
		t.Fatal(buf.String())
	}
}

func TestBadURLAndCancelledContext(t *testing.T) {
	s := openStore(t)
	queue(t, s, "e1", "http://bad host/")
	d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 1}), Audit: audit.New(false)}
	if _, err := d.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetQuarantine(context.Background(), "e1"); err != nil {
		t.Fatal("an invalid URL fails every attempt")
	}
	queue(t, s, "e2", "http://127.0.0.1:1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.RunOnce(ctx); err == nil {
		t.Fatal("cancelled context should stop the batch")
	}
	_ = s.Close()
	if _, err := d.RunOnce(context.Background()); err == nil {
		t.Fatal("closed store should error")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	d.Run(ctx2) // logs the error and returns on cancel
}

func TestPermanent(t *testing.T) {
	for status, want := range map[int]bool{200: false, 301: false, 400: true, 401: true, 404: true, 408: false, 425: false, 429: false, 500: false, 503: false} {
		if permanent(status) != want {
			t.Errorf("%d", status)
		}
	}
}

func TestBackoff(t *testing.T) {
	for n, base := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 4: 8 * time.Second, 20: 5 * time.Minute} {
		for i := 0; i < 50; i++ {
			d := DefaultBackoff(n)
			if d < base-base/10 || d > base+base/10 {
				t.Fatalf("attempt %d: %v outside ±10%% of %v", n, d, base)
			}
		}
	}
}

func TestQuarantinedEnvelope(t *testing.T) {
	raw, typ := quarantinedEnvelope([]byte("not json"), "x")
	if string(raw) != "not json" || typ.eventType != "unknown" {
		t.Fatal("undecodable envelopes are kept as is")
	}
	in, _ := json.Marshal(envelope.Envelope{Event: envelope.Event{Type: "t"}, Policy: envelope.Decision{Action: "deliver"}})
	raw, typ = quarantinedEnvelope(in, "why")
	var e envelope.Envelope
	_ = json.Unmarshal(raw, &e)
	if typ.eventType != "t" || e.Policy.Action != "quarantine" || e.Policy.Reason != "why" {
		t.Fatalf("%+v", e.Policy)
	}
}

// Review finding 1: a released event that fails delivery again must go back
// to held, not retry in a tight loop.
func TestReleasedEventFailingAgainReturnsToQuarantine(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(400)
	}))
	defer srv.Close()
	s := openStore(t)
	ctx := context.Background()
	queue(t, s, "e1", srv.URL)
	d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 3}), Audit: audit.New(false)}
	if _, err := d.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(ctx, "e1", store.Lane{URL: srv.URL}, []byte(`{"released":true}`), time.Now()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := d.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("agent called %d times, want 2", hits.Load())
	}
	q, err := s.GetQuarantine(ctx, "e1")
	if err != nil || q.Status != store.StatusHeld || !strings.Contains(q.Reason, "HTTP 400") {
		t.Fatalf("%+v %v", q, err)
	}
	if n, _ := s.OutboxDepth(ctx); n != 0 {
		t.Fatalf("outbox %d", n)
	}
}

// The audit record of a failed delivery names the event's type, rule and
// trust, which quarantine alerts are built from.
func TestFailedDeliveryRecordDescribesTheEvent(t *testing.T) {
	s := openStore(t)
	env, _ := json.Marshal(envelope.Envelope{EnvelopeID: "e1", Event: envelope.Event{Type: "issues.opened"},
		Untrusted: []envelope.Field{{Author: envelope.Author{Trust: "owner"}}, {Author: envelope.Author{Trust: "external"}}},
		Policy:    envelope.Decision{Rule: "maintainers", Action: "deliver"}})
	if err := s.Commit(context.Background(), store.Commit{Source: "gh", Keys: []string{"k"}, At: time.Now(), Action: "deliver",
		EnvelopeID: "e1", URL: "http://127.0.0.1:1", Envelope: env}); err != nil {
		t.Fatal(err)
	}
	log := audit.New(false)
	var got audit.Record
	log.AddSink(func(r audit.Record) { got = r })
	d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 1}), Audit: log}
	if _, err := d.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Stage != audit.StageDeliveryFailed || got.EventType != "issues.opened" || got.Rule != "maintainers" || got.MinTrust != "external" {
		t.Fatalf("%+v", got)
	}
	if q, _ := s.GetQuarantine(context.Background(), "e1"); q.Rule != "maintainers" {
		t.Fatalf("stored rule %q", q.Rule)
	}
}
