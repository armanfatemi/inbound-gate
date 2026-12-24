package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
)

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestLogWritesJSONLines(t *testing.T) {
	var a, b bytes.Buffer
	l := New(false, failing{}, &a, &b)
	l.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	l.Log(Record{Stage: StageRejected, Source: "gh", Reason: "bad signature", HTTPStatus: 401})
	l.Log(Record{Stage: StageDecided, Time: time.Unix(1, 0)})
	if a.String() != b.String() {
		t.Fatal("all writers get the same lines")
	}
	lines := strings.Split(strings.TrimSpace(a.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d", len(lines))
	}
	var r Record
	if err := json.Unmarshal([]byte(lines[0]), &r); err != nil {
		t.Fatal(err)
	}
	if r.Stage != StageRejected || r.HTTPStatus != 401 || r.Time.Unix() != 1_800_000_000 {
		t.Fatalf("record wrong: %+v", r)
	}
	var nilLogger *Logger
	nilLogger.Log(Record{}) // must not panic
}

func TestFieldsOmitTextUnlessAsked(t *testing.T) {
	fs := []envelope.Field{{Name: "issue.body", Author: envelope.Author{ID: "u", Trust: envelope.TrustExternal}, Text: "secret text", OriginalSHA256: "h"}}
	if got := Fields(fs, false); got[0].Text != "" || got[0].Author != "u" || got[0].Trust != envelope.TrustExternal {
		t.Fatalf("got %+v", got)
	}
	if got := Fields(fs, true); got[0].Text != "secret text" {
		t.Fatal("include_content should add text")
	}
	var buf bytes.Buffer
	New(false, &buf).Log(Record{Stage: StageDecided, Fields: Fields(fs, false)})
	if strings.Contains(buf.String(), "secret text") {
		t.Fatal("payload text leaked into the audit log")
	}
}

// Sinks see every record in log order, with the time filled in and the
// envelope attached; the envelope never reaches the JSON log.
func TestSinksGetRecordsButEnvelopeStaysOutOfLog(t *testing.T) {
	var buf bytes.Buffer
	l := New(false, &buf)
	l.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	var got []Record
	l.AddSink(func(r Record) { got = append(got, r) })
	l.Log(Record{Stage: StageDecided, EnvelopeID: "env_1", Envelope: []byte(`{"secret":"text"}`)})
	l.Log(Record{Stage: StageDelivered, EnvelopeID: "env_1"})
	if len(got) != 2 || got[0].Stage != StageDecided || got[1].Stage != StageDelivered {
		t.Fatalf("sink got %+v", got)
	}
	if got[0].Time.Unix() != 1_800_000_000 || string(got[0].Envelope) != `{"secret":"text"}` {
		t.Fatalf("sink record incomplete: %+v", got[0])
	}
	if strings.Contains(buf.String(), "secret") {
		t.Fatal("envelope leaked into the audit log")
	}
	discard := New(false)
	discard.AddSink(func(r Record) { got = append(got, r) })
	discard.Log(Record{Stage: StageRejected})
	if len(got) != 3 {
		t.Fatal("a logger with no writers still feeds its sinks")
	}
}

func TestMetricsHandler(t *testing.T) {
	m := NewMetrics()
	m.Requests.WithLabelValues("gh", "accepted").Inc()
	m.Outbox.Set(3)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{`gate_requests_total{outcome="accepted",source="gh"} 1`, "gate_outbox_depth 3", "go_goroutines"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestQuarantineGauges(t *testing.T) {
	held, oldest, err := 3, time.Now().Add(-time.Hour), error(nil)
	m := NewMetrics()
	stats := func(context.Context) (int, time.Time, error) { return held, oldest, err }
	m.WatchQuarantine(stats)
	m.WatchQuarantine(stats) // a second registration is ignored
	scrape := func() string {
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if rec.Code != 200 {
			t.Fatalf("scrape: %d", rec.Code)
		}
		return rec.Body.String()
	}
	if b := scrape(); !strings.Contains(b, "gate_quarantine_held 3\n") || !strings.Contains(b, "gate_quarantine_oldest_age_seconds 360") {
		t.Fatal("gauges missing")
	}
	held, oldest = 0, time.Time{}
	if b := scrape(); !strings.Contains(b, "gate_quarantine_held 0\n") || !strings.Contains(b, "gate_quarantine_oldest_age_seconds 0\n") {
		t.Fatal("empty quarantine should read 0")
	}
	err = errors.New("locked")
	if b := scrape(); strings.Contains(b, "gate_quarantine_held ") || !strings.Contains(b, "gate_outbox_depth") {
		t.Fatal("an unreadable database must not read as an empty quarantine")
	}
}
