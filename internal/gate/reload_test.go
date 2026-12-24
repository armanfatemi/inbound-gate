package gate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

// parseLike parses a variation of the harness's config.
func (h *harness) parse(edit func(string) string) *config.Config {
	h.t.Helper()
	env := map[string]string{"GH": ghSecret, "OUT": deliverySecret, "ADMIN": "admintok"}
	c, err := config.Parse([]byte(edit(testConfig(h.agent.server.URL, ""))), func(k string) string { return env[k] })
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func TestReloadIsAllOrNothing(t *testing.T) {
	h := newHarness(t, "")
	before := h.g.live.Load()
	next := h.parse(func(y string) string { return strings.Replace(y, "when: hidden_content", "when: hidden_contnet", 1) })
	next.Server.Listen = ":1"
	next.Storage.Path = "elsewhere.db"
	err := h.g.Reload(next)
	var ce *config.Error
	if !errors.As(err, &ce) || len(ce.Problems) != 3 {
		t.Fatalf("want every problem at once, got %v", err)
	}
	for _, want := range []string{"server.listen", "storage.path", "undeclared reference"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	if h.g.live.Load() != before {
		t.Fatal("a rejected config changed the running one")
	}
	if _, out := h.github("issues", "d1", issueBody("t", "<!-- x -->", "OWNER")); out["id"] == "" {
		t.Fatal("the old config should still decide")
	}
	if r := h.lastRecord(); r.Rule != "hidden" {
		t.Fatalf("%+v", r)
	}
}

func TestReloadChangesTheDecision(t *testing.T) {
	h := newHarness(t, "")
	next := h.parse(func(y string) string { return y })
	next.Policy = config.Policy{Default: "drop"}
	if err := h.g.Reload(next); err != nil {
		t.Fatal(err)
	}
	h.github("issues", "d1", issueBody("t", "b", "OWNER"))
	if r := h.lastRecord(); r.Action != "drop" || r.Rule != "default" {
		t.Fatalf("%+v", r)
	}
	next = h.parse(func(y string) string { return y })
	next.Sources[0].Secrets = [][]byte{[]byte("rotated")}
	if err := h.g.Reload(next); err != nil {
		t.Fatal(err)
	}
	if resp, _ := h.github("issues", "d2", issueBody("t", "b2", "OWNER")); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the old secret still works: %d", resp.StatusCode)
	}
}

// Every part of a decision must come from the same config, while configs
// change under load. The configs differ in the rule name, the delivery URL
// and the sanitizer, which are used at different points of the pipeline.
func TestNoWebhookSeesTwoConfigs(t *testing.T) {
	h := newHarness(t, "")
	variant := func(n string, strip bool) *config.Config {
		c := h.parse(func(y string) string { return y })
		c.Policy = config.Policy{Default: "quarantine", Rules: []config.Rule{{Name: n, Action: "deliver"}}}
		c.Sources[0].DeliverURL = "http://agent-" + n + ".test/"
		c.Sources[0].Sanitize.HTML = strip
		return c
	}
	if err := h.g.Reload(variant("a", true)); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var reloads, senders sync.WaitGroup
	reloads.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := h.g.Reload(variant([]string{"a", "b"}[i%2], i%2 == 0)); err != nil {
				t.Error(err)
				return
			}
		}
	})
	var mu sync.Mutex
	rules := map[string]int{}
	for w := range 4 {
		senders.Go(func() {
			for i := range 60 {
				body := issueBody("t", fmt.Sprintf("x <!-- %d-%d -->", w, i), "OWNER")
				out := h.g.Process(context.Background(), Input{SourceID: "gh", Body: body, SkipVerify: true, Header: http.Header{
					"Content-Type": {"application/json"}, "X-Github-Event": {"issues"}, "X-Github-Delivery": {fmt.Sprintf("%d-%d", w, i)}}})
				if out.Envelope == nil {
					t.Errorf("%+v", out)
					return
				}
				rule, stripped := out.Envelope.Policy.Rule, false
				for _, f := range out.Envelope.Untrusted {
					stripped = stripped || !strings.Contains(f.Text, "<!--") && strings.HasPrefix(f.Text, "x")
				}
				if stripped != (rule == "a") {
					t.Errorf("rule %s with the other config's sanitizer", rule)
				}
				mu.Lock()
				rules[out.Envelope.EnvelopeID] = int(rule[0])
				mu.Unlock()
			}
		})
	}
	senders.Wait()
	close(stop)
	reloads.Wait()

	seen := map[int]int{}
	for _, n := range []string{"a", "b"} {
		due, err := h.st.Due(context.Background(), store.Lane{URL: "http://agent-" + n + ".test/"}, h.now.Add(time.Hour), 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range due {
			seen[rules[it.EnvelopeID]]++
			if rules[it.EnvelopeID] != int(n[0]) {
				t.Errorf("%s queued for agent %s", it.EnvelopeID, n)
			}
		}
	}
	if seen['a']+seen['b'] != 240 {
		t.Fatalf("queued %v, want 240", seen)
	}
	t.Logf("decided by a: %d, by b: %d", seen['a'], seen['b'])
}

// A reload must not hand a flooding client a fresh burst, and new limits
// apply to addresses already known.
func TestReloadKeepsRateLimitState(t *testing.T) {
	h := newHarness(t, "")
	limits := func(perSecond float64, burst int) {
		c := h.parse(func(y string) string { return y })
		c.Sources[0].RateLimit = config.RateLimit{PerSecond: perSecond, Burst: burst}
		if err := h.g.Reload(c); err != nil {
			t.Fatal(err)
		}
	}
	handler := h.g.Handler()
	send := func() int {
		r := httptest.NewRequest(http.MethodPost, "/in/gh", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	limits(1, 3)
	for range 3 {
		if c := send(); c != 401 {
			t.Fatal(c)
		}
	}
	if send() != 429 {
		t.Fatal("not limited")
	}
	for _, burst := range []int{3, 50, 3} { // the same limits, higher ones, and back
		limits(1, burst)
		if send() != 429 {
			t.Fatalf("a reload to burst %d gave the client new budget", burst)
		}
	}
	limits(10, 50)
	send() // the new limits count from an address's next request
	h.now = h.now.Add(time.Second)
	for i := range 10 {
		if c := send(); c != 401 {
			t.Fatalf("request %d under the new rate: %d", i, c)
		}
	}
	if send() != 429 {
		t.Fatal("the new rate is not applied")
	}
}

func TestReloadTurnsExpiryOnAndOff(t *testing.T) {
	h := newHarness(t, "")
	h.github("issues", "d", issueBody("t", "<!-- x -->", "NONE"))
	h.now = h.now.Add(48 * time.Hour)
	expire := func(retention time.Duration, want int) {
		t.Helper()
		c := h.parse(func(y string) string { return y })
		c.Quarantine.Retention = config.Duration(retention)
		if err := h.g.Reload(c); err != nil {
			t.Fatal(err)
		}
		if n, err := h.g.ExpireQuarantine(context.Background()); n != want || err != nil {
			t.Fatalf("retention %s: %d %v", retention, n, err)
		}
	}
	expire(0, 0)
	expire(72*time.Hour, 0)
	expire(24*time.Hour, 1)
}
