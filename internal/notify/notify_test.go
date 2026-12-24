package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

const secretPath = "/services/T000/B000/s3cr3t-token"

type received struct {
	body   []byte
	header http.Header
}

// receiver records alerts and answers with the given statuses in turn, then
// with 200.
type receiver struct {
	*httptest.Server
	mu       sync.Mutex
	got      []received
	statuses []int
}

func newReceiver(t *testing.T, statuses ...int) *receiver {
	r := &receiver{statuses: statuses}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.got = append(r.got, received{b, req.Header.Clone()})
		if n := len(r.got); n <= len(r.statuses) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(r.statuses[n-1])
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) all() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received(nil), r.got...)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type harness struct {
	*Notifier
	metrics *audit.Metrics
	log     *lockedBuffer
	stop    func()
}

// start runs a notifier with short waits for one target.
func start(t *testing.T, format, url string, interval time.Duration) *harness {
	t.Helper()
	h := &harness{metrics: audit.NewMetrics(), log: &lockedBuffer{}}
	h.Notifier = New(config.Notify{Interval: config.Duration(interval), Targets: []config.NotifyTarget{
		{Name: "ops", Format: format, URL: url, Key: []byte("alert-key")},
	}}, h.metrics, slog.New(slog.NewTextHandler(h.log, nil)))
	h.flush = 100 * time.Millisecond
	for _, tg := range h.targets {
		tg.collect = 30 * time.Millisecond
		tg.backoff = func(int) time.Duration { return time.Millisecond }
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	h.stop = func() { cancel(); <-done }
	t.Cleanup(h.stop)
	return h
}

func (h *harness) result(name string) float64 {
	w := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	prefix := `gate_notifications_total{result="` + name + `",target="ops"} `
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			n, _ := strconv.ParseFloat(v, 64)
			return n
		}
	}
	return 0
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

var at = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func held(id string) audit.Record {
	return audit.Record{Time: at, Stage: audit.StageDecided, Action: "quarantine", Source: "gh", EnvelopeID: id, EventType: "issues.opened",
		Rule: "default", Reason: "no rule matched", MinTrust: "external",
		Fields: []audit.Field{{Name: "issue.body", Text: "AUTHORED TEXT"}}, Envelope: []byte(`{"text":"AUTHORED TEXT"}`)}
}

func TestJSONAlertIsSignedMetadata(t *testing.T) {
	r := newReceiver(t)
	h := start(t, "json", r.URL+secretPath, time.Hour)
	h.Add(held("env_1"))
	eventually(t, "alert", func() bool { return len(r.all()) == 1 })
	got := r.all()[0]
	if err := envelope.Verify(got.body, got.header.Get(envelope.SignatureHeader), time.Now(), time.Minute, []byte("alert-key")); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if bytes.Contains(got.body, []byte("AUTHORED")) {
		t.Fatalf("authored text in alert: %s", got.body)
	}
	var a Alert
	if err := json.Unmarshal(got.body, &a); err != nil {
		t.Fatal(err)
	}
	want := Event{EnvelopeID: "env_1", Kind: KindPolicy, Source: "gh", EventType: "issues.opened", Rule: "default", Reason: "no rule matched", MinTrust: "external", Time: at}
	if a.Type != "quarantine.alert" || a.Count != 1 || a.Omitted != 0 || a.AlertID == "" || len(a.Events) != 1 || a.Events[0] != want {
		t.Fatalf("%+v", a)
	}
	// An agent that receives an alert by mistake must not accept it.
	if _, err := envelope.Decode(got.body); err == nil {
		t.Fatal("an alert must not decode as an envelope")
	}
}

func TestWhichRecordsAlert(t *testing.T) {
	failed := audit.Record{Stage: audit.StageDeliveryFailed, EnvelopeID: "e", Attempt: 8, Reason: `delivery_failed: Post "http://agent/?key=hunter2": EOF`}
	refused := failed
	refused.HTTPStatus, refused.Attempt = 401, 1
	det := held("e")
	det.Rule, det.Reason = "detector-error", "detector failed with on_error: quarantine: phrases"
	perr := held("e")
	perr.Reason = `policy error: strconv.ParseInt: parsing "AUTHORED TEXT"`
	dry := held("e")
	dry.DryRun = true
	for _, c := range []struct {
		name         string
		rec          audit.Record
		kind, reason string // empty kind: no alert
	}{
		{"hold", held("e"), KindPolicy, "no rule matched"},
		{"detector", det, KindDetector, "detector failed with on_error: quarantine: phrases"},
		{"unreachable", failed, KindDeliveryFailed, "delivery failed after 8 attempts; no answer from the agent"},
		{"refused", refused, KindDeliveryFailed, "delivery failed after 1 attempt; the agent answered HTTP 401"},
		{"policy error", perr, KindPolicy, "the rule failed to evaluate; see the event in quarantine"},
		{"dry run", dry, "", ""},
		{"delivered", audit.Record{Stage: audit.StageDecided, Action: "deliver"}, "", ""},
		{"rejected", audit.Record{Stage: audit.StageRejected}, "", ""},
		{"retry", audit.Record{Stage: audit.StageDeliveryRetry}, "", ""},
		{"expired", audit.Record{Stage: audit.StageExpired}, "", ""},
	} {
		ev, ok := eventOf(c.rec)
		if ok != (c.kind != "") || ev.Kind != c.kind || ev.Reason != c.reason {
			t.Errorf("%s: got %v %+v", c.name, ok, ev)
		}
	}
}

func TestFloodIsOneBoundedMessagePerInterval(t *testing.T) {
	r := newReceiver(t)
	h := start(t, "json", r.URL, 300*time.Millisecond)
	const n = 5000
	begin := time.Now()
	for i := range n {
		h.Add(held(fmt.Sprintf("env_%d", i)))
	}
	total := func() (sum int) {
		for _, g := range r.all() {
			var a Alert
			_ = json.Unmarshal(g.body, &a)
			if len(a.Events) > maxListed || a.Count != len(a.Events)+a.Omitted || a.Counts[KindPolicy] != a.Count {
				t.Errorf("count %d, listed %d, omitted %d", a.Count, len(a.Events), a.Omitted)
			}
			sum += a.Count
		}
		return sum
	}
	eventually(t, "every event to be counted", func() bool { return total() == n })
	if limit := 1 + int(time.Since(begin)/(300*time.Millisecond)) + 1; len(r.all()) > limit {
		t.Fatalf("%d messages, want at most %d", len(r.all()), limit)
	}
	// Later events wait for the interval and come as one message.
	before := len(r.all())
	h.Add(held("x"))
	h.Add(held("y"))
	eventually(t, "the next message", func() bool { return total() == n+2 })
	if got := len(r.all()); got != before+1 {
		t.Fatalf("%d messages for two events", got-before)
	}
}

func TestAddNeverWaitsForTheTarget(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close) // after the notifier has stopped
	t.Cleanup(func() { close(release) })
	h := start(t, "json", srv.URL, time.Millisecond)
	begin := time.Now()
	for range 200 {
		h.Add(held("e"))
		time.Sleep(time.Millisecond / 2)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Fatalf("Add blocked: %v", d)
	}
	// One message is stuck and another is waiting; stopping covers both in
	// one flush period.
	begin = time.Now()
	h.stop()
	if d := time.Since(begin); d > time.Second {
		t.Fatalf("stop took %v", d)
	}
}

func TestRetriesAndFailures(t *testing.T) {
	for _, c := range []struct {
		name                string
		statuses            []int
		posts               int
		sent, retry, failed float64
		log                 string
	}{
		{"recovers", []int{503, 429}, 3, 1, 2, 0, ""},
		{"gives up", []int{500, 500, 500, 500, 500}, maxAttempts, 0, maxAttempts - 1, 1, "HTTP 500"},
		{"refused", []int{404}, 1, 0, 0, 1, "HTTP 404"},
		{"redirect", []int{307}, 1, 0, 0, 1, "redirects are not followed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newReceiver(t, c.statuses...)
			h := start(t, "slack", r.URL+secretPath, time.Hour)
			h.Add(held("e"))
			eventually(t, "a result", func() bool { return h.result("sent")+h.result("failed") == 1 })
			if len(r.all()) != c.posts || h.result("sent") != c.sent || h.result("retry") != c.retry || h.result("failed") != c.failed {
				t.Fatalf("posts %d sent %v retry %v failed %v", len(r.all()), h.result("sent"), h.result("retry"), h.result("failed"))
			}
			if log := h.log.String(); !strings.Contains(log, c.log) || strings.Contains(log, "s3cr3t") || strings.Contains(log, "127.0.0.1") {
				t.Fatalf("log: %s", log)
			}
		})
	}
}

func TestErrorsNeverShowTheURL(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	tlsSrv.Config.ErrorLog = nil
	for url, want := range map[string]string{
		"http://127.0.0.1:1" + secretPath:              "connection refused",
		"http://s3cr3t.invalid" + secretPath:           "", // lookup failure; the words depend on the resolver
		tlsSrv.URL + secretPath:                        "TLS certificate not accepted",
		"http://bad host/s3cr3t":                       "not usable",
		"gopher://s3cr3t.example/s3cr3t":               "request failed",
		"http://user:s3cr3t@127.0.0.1:1/s3cr3t?s3cr3t": "connection refused",
	} {
		tg := New(config.Notify{Interval: config.Duration(time.Second), Targets: []config.NotifyTarget{{Name: "ops", Format: "slack", URL: url}}}, nil, nil).targets[0]
		_, err := tg.post(context.Background(), []byte("{}"))
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%s: %v", url, err)
		}
	}
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	tg := New(config.Notify{Targets: []config.NotifyTarget{{Name: "ops", Format: "slack", URL: slow.URL}}}, nil, nil).targets[0]
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := tg.post(ctx, []byte("{}")); err == nil || err.Error() != "timed out" {
		t.Errorf("timeout: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := tg.post(ctx, []byte("{}")); err == nil || err.Error() != "interrupted by shutdown or a reload" {
		t.Errorf("cancel: %v", err)
	}
}

func TestPendingAlertIsSentAtShutdown(t *testing.T) {
	r := newReceiver(t)
	h := start(t, "json", r.URL, time.Hour)
	h.Add(held("a"))
	eventually(t, "first alert", func() bool { return h.result("sent") == 1 })
	h.Add(held("b")) // would wait an hour
	h.stop()
	if len(r.all()) != 2 || h.result("sent") != 2 {
		t.Fatalf("%d alerts, %v sent", len(r.all()), h.result("sent"))
	}
}

// A target that is down does not hold up shutdown for its whole retry
// schedule.
func TestShutdownDuringRetries(t *testing.T) {
	h := start(t, "json", "http://127.0.0.1:1/", time.Hour)
	h.targets[0].backoff = func(int) time.Duration { return time.Hour }
	h.Add(held("a"))
	eventually(t, "a failed attempt", func() bool { return h.result("retry") == 1 })
	begin := time.Now()
	h.stop()
	if d := time.Since(begin); d > 2*time.Second || h.result("failed") != 1 {
		t.Fatalf("took %v, failed %v", d, h.result("failed"))
	}
}

func TestSlackTextIsInert(t *testing.T) {
	r := newReceiver(t)
	h := start(t, "slack", r.URL, time.Hour)
	rec := held("env_1")
	rec.EventType = "x<!channel> <@U123> <https://evil.example|click> `*bold*` @here\nhttps://evil.example www.evil.example\u202e\u200b"
	rec.Reason = "a & b </text> " + strings.Repeat("long ", 200)
	h.Add(rec)
	for range 60 {
		h.Add(held("env_n"))
	}
	eventually(t, "message", func() bool { return len(r.all()) == 1 })
	var msg map[string]string
	if err := json.Unmarshal(r.all()[0].body, &msg); err != nil || len(msg) != 1 {
		t.Fatalf("%v %v", msg, err)
	}
	text := msg["text"]
	if strings.ContainsAny(text, "<>@\u202e\u200b") || strings.Contains(text, "://") || strings.Contains(text, "www.") {
		t.Fatalf("active markup in:\n%s", text)
	}
	if regexp.MustCompile(`&(amp|lt|gt);`).ReplaceAllString(text, "") != strings.ReplaceAll(regexp.MustCompile(`&(amp|lt|gt);`).ReplaceAllString(text, ""), "&", "") {
		t.Fatalf("bare & in:\n%s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Count(line, "`")%2 != 0 {
			t.Errorf("a value left its code span: %s", line)
		}
	}
	if !strings.Contains(text, "61 events put in quarantine") || !strings.Contains(text, "…and 51 more") || strings.Contains(text, "AUTHORED") {
		t.Fatalf("%s", text)
	}
	if len(text) > 4000 {
		t.Fatalf("message is %d bytes", len(text))
	}
	if r.all()[0].header.Get(envelope.SignatureHeader) != "" {
		t.Fatal("slack messages are not signed")
	}
	if one := slackText(batch{count: 1, counts: map[string]int{KindDeliveryFailed: 1}, events: []Event{{Kind: KindDeliveryFailed}}}); !strings.Contains(one, "1 event put") || !strings.Contains(one, "`-`") {
		t.Fatal(one)
	}
}

func TestNoTargetsMeansNoNotifier(t *testing.T) {
	if New(config.Notify{}, nil, nil) != nil {
		t.Fatal("want nil")
	}
}

func TestNeverSentIsNotCalledAnAgentFailure(t *testing.T) {
	ev, ok := eventOf(audit.Record{Stage: audit.StageDeliveryFailed, Destination: "triage", Reason: `destination "triage" is no longer in the config`})
	if !ok || ev.Kind != KindDeliveryFailed || ev.Destination != "triage" || !strings.Contains(ev.Reason, "not sent") || strings.Contains(ev.Reason, "agent") {
		t.Fatalf("%+v", ev)
	}
	if got := slackText(batch{count: 1, counts: map[string]int{ev.Kind: 1}, events: []Event{ev}}); !strings.Contains(got, "to `triage`") {
		t.Fatal(got)
	}
}
