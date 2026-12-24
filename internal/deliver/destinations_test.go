package deliver

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

// recorder is an agent that notes which envelopes arrive, in order, and
// which key signed them.
type recorder struct {
	*httptest.Server
	mu   sync.Mutex
	ids  []string
	keys []string
}

func newRecorder(t *testing.T, answer http.HandlerFunc) *recorder {
	r := &recorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		key := "none"
		for _, k := range []string{"default-key", "triage-key", "main-key"} {
			if envelope.Verify(b, req.Header.Get(envelope.SignatureHeader), time.Now(), time.Minute, []byte(k)) == nil {
				key = k
			}
		}
		r.mu.Lock()
		r.ids, r.keys = append(r.ids, req.Header.Get(envelope.EnvelopeIDHeader)), append(r.keys, key)
		r.mu.Unlock()
		if answer != nil {
			answer(w, req)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ids)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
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

func scrape(m *audit.Metrics) string {
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Body.String()
}

func newLog(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

// start runs d and returns a function that stops it and waits.
func start(t *testing.T, d *Deliverer) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

// hang answers only when the client gives up or the test ends.
func hang(t *testing.T) http.HandlerFunc {
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	return func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-end:
		}
	}
}

func TestHangingAgentDoesNotDelayOthers(t *testing.T) {
	healthy, named := newRecorder(t, nil), newRecorder(t, nil)
	stuck := newRecorder(t, hang(t))
	s := openStore(t)
	// Far more due rows than any one batch, all older than the others.
	for i := range 300 {
		queue(t, s, fmt.Sprintf("s%03d", i), stuck.URL)
	}
	var want []string
	for i := range 20 {
		id := fmt.Sprintf("h%02d", i)
		want = append(want, id)
		queue(t, s, id, healthy.URL)
	}
	queueTo(t, s, "n1", "triage", "")
	d := &Deliverer{Store: s, Settings: static(Settings{Timeout: time.Minute, MaxAttempts: 3, Destinations: map[string]Destination{"triage": {URL: named.URL, Timeout: time.Second}}}), Grace: time.Millisecond, Audit: audit.New(false)}
	stop := start(t, d)
	eventually(t, "healthy agents get everything", func() bool { return len(healthy.got()) == 20 && len(named.got()) == 1 })
	if got := healthy.got(); !slices.Equal(got, want) {
		t.Fatalf("order within a destination: %v", got)
	}
	if n := len(stuck.got()); n != 1 {
		t.Fatalf("%d requests at the slow agent, want 1 at a time", n)
	}
	stop()
	if n, _ := s.OutboxDepth(context.Background()); n != 300 {
		t.Fatalf("%d left, want the 300 undelivered", n)
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	var now, peak atomic.Int32
	agent := newRecorder(t, func(http.ResponseWriter, *http.Request) {
		n := now.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		now.Add(-1)
	})
	s := openStore(t)
	for i := range 12 {
		queue(t, s, fmt.Sprintf("e%02d", i), agent.URL)
	}
	start(t, &Deliverer{Store: s, Settings: static(Settings{Concurrency: 3}), Audit: audit.New(false)})
	eventually(t, "all delivered", func() bool { n, _ := s.OutboxDepth(context.Background()); return n == 0 })
	ids := agent.got()
	slices.Sort(ids)
	if len(slices.Compact(ids)) != 12 || len(agent.got()) != 12 || peak.Load() != 3 {
		t.Fatalf("%d sent, peak %d", len(agent.got()), peak.Load())
	}
}

func TestEachDestinationSignsWithItsOwnKey(t *testing.T) {
	def, triage, maint := newRecorder(t, nil), newRecorder(t, nil), newRecorder(t, nil)
	s := openStore(t)
	queue(t, s, "e1", def.URL)
	queueTo(t, s, "e2", "triage", "")
	queueTo(t, s, "e3", "main", "")
	m := audit.NewMetrics()
	var buf bytes.Buffer
	// Nothing about keys is in the database, so this is also a restart.
	d := &Deliverer{Store: s, Settings: static(Settings{Keys: [][]byte{[]byte("default-key")}, Destinations: map[string]Destination{
		"triage": {URL: triage.URL, Keys: [][]byte{[]byte("triage-key")}, Timeout: time.Second},
		"main":   {URL: maint.URL, Keys: [][]byte{[]byte("main-key")}, Timeout: time.Second},
	}}), Audit: audit.New(false, &buf), Metrics: m}
	if n, err := d.RunOnce(context.Background()); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	for _, c := range []struct {
		r       *recorder
		id, key string
	}{{def, "e1", "default-key"}, {triage, "e2", "triage-key"}, {maint, "e3", "main-key"}} {
		if len(c.r.ids) != 1 || c.r.ids[0] != c.id || c.r.keys[0] != c.key {
			t.Errorf("%s: got %v signed with %v", c.id, c.r.ids, c.r.keys)
		}
	}
	for _, want := range []string{`"destination":"default"`, `"destination":"triage"`, `"destination":"main"`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	for _, want := range []string{`gate_delivery_attempts_total{result="delivered"} 3`, `gate_destination_attempts_total{destination="triage",result="delivered"} 1`} {
		if !strings.Contains(scrape(m), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

func TestRemovedDestinationGoesToQuarantine(t *testing.T) {
	def := newRecorder(t, nil)
	s := openStore(t)
	ctx := context.Background()
	queueTo(t, s, "e1", "gone", "")
	m := audit.NewMetrics()
	d := &Deliverer{Store: s, Settings: static(Settings{Keys: [][]byte{[]byte("default-key")}, MaxAttempts: 5, Destinations: map[string]Destination{"triage": {URL: def.URL, Timeout: time.Second}}}), Audit: audit.New(false), Metrics: m}
	if _, err := d.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	q, err := s.GetQuarantine(ctx, "e1")
	if err != nil || q.Destination != "gone" || !strings.Contains(q.Reason, `destination "gone" is no longer in the config`) {
		t.Fatalf("%+v %v", q, err)
	}
	if len(def.got()) != 0 {
		t.Fatal("sent somewhere else")
	}
	if !strings.Contains(scrape(m), `gate_destination_attempts_total{destination="unknown",result="failed"} 1`) {
		t.Fatal("removed names must not become label values")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	other := newRecorder(t, nil)
	for _, code := range []int{301, 302, 303, 307, 308} {
		agent := newRecorder(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, code) })
		s := openStore(t)
		queue(t, s, "e1", agent.URL)
		d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 1}), Client: &http.Client{}, Audit: audit.New(false)}
		if _, err := d.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		q, err := s.GetQuarantine(context.Background(), "e1")
		if err != nil || !strings.Contains(q.Reason, fmt.Sprintf("HTTP %d: redirects are not followed", code)) {
			t.Errorf("%d: %+v %v", code, q, err)
		}
	}
	if n := len(other.got()); n != 0 {
		t.Fatalf("%d requests reached the redirect target", n)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for in, want := range map[string]time.Duration{
		"": 0, "soon": 0, "-5": 0, "0": 0, "120": 2 * time.Minute, " 7 ": 7 * time.Second,
		"999999999": maxRetryAfter, "99999999999999999999999999": maxRetryAfter,
		now.Add(30 * time.Second).Format(http.TimeFormat): 30 * time.Second,
		now.Add(-time.Minute).Format(http.TimeFormat):     0,
		now.AddDate(50, 0, 0).Format(http.TimeFormat):     maxRetryAfter,
	} {
		if got := parseRetryAfter(in, now); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

func TestRetryAfterDelaysTheNextAttempt(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, c := range []struct {
		status int
		header string
		want   time.Duration
	}{{429, "90", 90 * time.Second}, {503, "864000", time.Hour}, {503, "1", 10 * time.Second}, {500, "90", 10 * time.Second}} {
		agent := newRecorder(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", c.header)
			w.WriteHeader(c.status)
		})
		s := openStore(t)
		queue(t, s, "e1", agent.URL)
		d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 3}), Audit: audit.New(false), Backoff: func(int) time.Duration { return 10 * time.Second },
			Now: func() time.Time { return now.Add(time.Minute) }}
		if _, err := d.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		lanes, _ := s.Lanes(context.Background())
		if len(lanes) != 1 || !lanes[0].Next.Equal(now.Add(time.Minute+c.want)) {
			t.Errorf("%d %s: %+v", c.status, c.header, lanes)
		}
	}
}

// If the agent accepted an envelope but the database cannot record that,
// the gate must neither send it again nor spin.
func TestAcceptedButUnrecordedIsNotSentAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	agent := newRecorder(t, nil)
	queue(t, s, "e1", agent.URL)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TRIGGER stuck BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT, 'disk trouble'); END`); err != nil {
		t.Fatal(err)
	}
	var log lockedBuffer
	start(t, &Deliverer{Store: s, Audit: audit.New(false), Log: newLog(&log), Poll: 10 * time.Millisecond})
	eventually(t, "a second try at recording", func() bool { return strings.Count(log.String(), "disk trouble") >= 2 })
	if n := strings.Count(log.String(), "disk trouble"); n > 3 {
		t.Fatalf("spinning: %d errors", n)
	}
	if _, err := db.Exec(`DROP TRIGGER stuck`); err != nil {
		t.Fatal(err)
	}
	eventually(t, "recorded once the database works", func() bool { n, _ := s.OutboxDepth(context.Background()); return n == 0 })
	if n := len(agent.got()); n != 1 {
		t.Fatalf("sent %d times", n)
	}
}

func TestShutdownLetsARequestFinish(t *testing.T) {
	arrived := make(chan struct{})
	agent := newRecorder(t, func(http.ResponseWriter, *http.Request) {
		close(arrived)
		time.Sleep(200 * time.Millisecond)
	})
	s := openStore(t)
	queue(t, s, "e1", agent.URL)
	queue(t, s, "e2", agent.URL)
	stop := start(t, &Deliverer{Store: s, Audit: audit.New(false)})
	<-arrived
	stop()
	if n, _ := s.OutboxDepth(context.Background()); n != 1 || len(agent.got()) != 1 {
		t.Fatalf("outbox %d, sent %d: want the open request recorded and no new one", n, len(agent.got()))
	}
}

func TestShutdownCutOffIsNotAnAttempt(t *testing.T) {
	agent := newRecorder(t, hang(t))
	s := openStore(t)
	queue(t, s, "e1", agent.URL)
	stop := start(t, &Deliverer{Store: s, Settings: static(Settings{Timeout: time.Minute}), Audit: audit.New(false), Grace: 10 * time.Millisecond})
	eventually(t, "request open", func() bool { return len(agent.got()) == 1 })
	stop()
	due, err := s.Due(context.Background(), store.Lane{URL: agent.URL}, time.Now(), 5)
	if err != nil || len(due) != 1 || due[0].Attempts != 0 {
		t.Fatalf("%+v %v", due, err)
	}
}

func TestErrorsDoNotShowTheURL(t *testing.T) {
	stuck := newRecorder(t, hang(t))
	for _, c := range []struct{ url, want string }{
		{"http://user:hunter2@127.0.0.1:1/?token=hunter3", "refused"},
		{strings.Replace(stuck.URL, "http://", "http://user:hunter2@", 1) + "/?token=hunter3", "no answer within 50ms"},
		{"http://bad host/?token=hunter3", "invalid"},
	} {
		s := openStore(t)
		queue(t, s, "e1", c.url)
		d := &Deliverer{Store: s, Settings: static(Settings{MaxAttempts: 1, Timeout: 50 * time.Millisecond}), Audit: audit.New(false)}
		if _, err := d.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		q, err := s.GetQuarantine(context.Background(), "e1")
		if err != nil || strings.Contains(q.Reason, "hunter") || !strings.Contains(q.Reason, c.want) {
			t.Errorf("%s: %+v %v", c.url, q, err)
		}
	}
}

// An address that left the config is a removed destination too.
func TestChangedDefaultAddressGoesToQuarantine(t *testing.T) {
	old, current := newRecorder(t, nil), newRecorder(t, nil)
	s := openStore(t)
	ctx := context.Background()
	queue(t, s, "e1", strings.Replace(old.URL, "http://", "http://user:hunter2@", 1))
	queue(t, s, "e2", current.URL)
	d := &Deliverer{Store: s, Settings: static(Settings{DefaultURL: func(string, string) (string, bool) { return current.URL, true }}), Audit: audit.New(false)}
	if _, err := d.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	q, err := s.GetQuarantine(ctx, "e1")
	if err != nil || !strings.Contains(q.Reason, "delivery address") || strings.Contains(q.Reason, "hunter2") {
		t.Fatalf("%+v %v", q, err)
	}
	if len(old.got()) != 0 || !slices.Equal(current.got(), []string{"e2"}) {
		t.Fatalf("old %v, current %v", old.got(), current.got())
	}
}

// Webhooks, releases and expiry write while many destinations deliver. No
// event may be lost, sent twice, or both expired and sent.
func TestNothingLostOrDoubledUnderContention(t *testing.T) {
	const agents, each = 8, 30
	s := openStore(t)
	ctx := context.Background()
	named, seen := map[string]Destination{}, map[string]*recorder{}
	for a := range agents {
		name := fmt.Sprintf("a%d", a)
		seen[name] = newRecorder(t, nil)
		named[name] = Destination{URL: seen[name].URL, Timeout: 5 * time.Second}
	}
	wake := make(chan struct{}, 1)
	stop := start(t, &Deliverer{Store: s, Settings: static(Settings{Destinations: named}), Audit: audit.New(false), Wake: wake, Poll: 20 * time.Millisecond})
	var wg sync.WaitGroup
	var expired sync.Map
	for name := range named {
		wg.Go(func() {
			for i := range each {
				id := fmt.Sprintf("%s-%02d", name, i)
				c := store.Commit{Source: "gh", Keys: []string{id}, At: time.Now(), Action: "deliver", EnvelopeID: id, EventType: "t", Destination: name, Envelope: []byte(`{}`)}
				if i%3 == 0 {
					c.Action = "quarantine"
				}
				if err := s.Commit(ctx, c); err != nil {
					t.Error(err)
				}
				if c.Action == "quarantine" {
					// Two operators and the expiry all act on it.
					var act sync.WaitGroup
					for range 2 {
						act.Go(func() {
							err := s.Release(ctx, id, store.Lane{Destination: name}, []byte(`{}`), time.Now())
							if err != nil && !errors.Is(err, store.ErrNotHeld) {
								t.Error(err)
							}
						})
					}
					act.Go(func() {
						gone, err := s.ExpireQuarantine(ctx, time.Now().Add(time.Second), time.Now(), 1)
						if err != nil {
							t.Error(err)
						}
						for _, q := range gone {
							expired.Store(q.EnvelopeID, true)
						}
					})
					act.Wait()
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		})
	}
	wg.Wait()
	eventually(t, "outbox drained", func() bool { n, err := s.OutboxDepth(ctx); return err == nil && n == 0 })
	stop()
	for name, r := range seen {
		sent := map[string]int{}
		for _, id := range r.got() {
			sent[id]++
		}
		for i := range each {
			id := fmt.Sprintf("%s-%02d", name, i)
			want := 1
			if _, ok := expired.Load(id); ok {
				want = 0
			}
			if sent[id] != want {
				t.Errorf("%s sent %d times, want %d", id, sent[id], want)
			}
			delete(sent, id)
		}
		if len(sent) > 0 {
			t.Errorf("%s got others' events: %v", name, sent)
		}
	}
}

// Settings that change between attempts apply to the next attempt, and an
// attempt in progress keeps the ones it started with.
func TestSettingsChangeBetweenAttempts(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		for _, k := range []string{"old", "new"} {
			if envelope.Verify(b, r.Header.Get(envelope.SignatureHeader), time.Now(), time.Minute, []byte(k)) == nil {
				keys = append(keys, k)
			}
		}
		if len(keys) == 1 {
			entered <- struct{}{}
			<-release
		}
	}))
	defer srv.Close()
	s := openStore(t)
	var live atomic.Pointer[Settings]
	set := func(key string, dests ...string) {
		c := &Settings{Keys: [][]byte{[]byte(key)}, Destinations: map[string]Destination{}}
		for _, d := range dests {
			c.Destinations[d] = Destination{URL: srv.URL, Keys: c.Keys, Timeout: time.Minute}
		}
		live.Store(c)
	}
	set("old", "one", "two")
	d := &Deliverer{Store: s, Settings: func() Settings { return *live.Load() }, Audit: audit.New(false)}
	queueTo(t, s, "e1", "one", "")
	done := make(chan error)
	go func() { _, err := d.RunOnce(context.Background()); done <- err }()
	<-entered
	set("new", "one") // while e1 is being sent
	queueTo(t, s, "e2", "one", "")
	queueTo(t, s, "e3", "two", "")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := d.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(keys, ",") != "old,new" {
		t.Fatalf("signed with %v", keys)
	}
	if q, err := s.GetQuarantine(context.Background(), "e3"); err != nil || !strings.Contains(q.Reason, "no longer in the config") {
		t.Fatalf("%+v %v", q, err)
	}
}

// The agent has it; only the bookkeeping is missing. Removing the
// destination meanwhile must not put it in quarantine, from where a release
// would send it a second time.
func TestAcceptedEnvelopeOfARemovedDestination(t *testing.T) {
	s := openStore(t)
	queueTo(t, s, "e1", "gone", "")
	d := &Deliverer{Store: s, Audit: audit.New(false)}
	d.unrecorded.Store("e1", true)
	if _, err := d.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetQuarantine(context.Background(), "e1"); err == nil {
		t.Fatal("a delivered envelope went to quarantine")
	}
	if n, _ := s.OutboxDepth(context.Background()); n != 0 {
		t.Fatal("still queued")
	}
}
