package gate

import (
	"context"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/auth"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

// slackHeaders signs body as Slack does, at a given time.
func slackHeaders(secret string, body []byte, at time.Time) map[string]string {
	v := auth.ForSource(&config.Source{Kind: config.KindSlack, Secrets: [][]byte{[]byte(secret)}}).(*auth.HMAC)
	ts := strconv.FormatInt(at.Unix(), 10)
	return map[string]string{v.TimestampHeader: ts, v.Header: v.Sign(body, ts)}
}

const slackSources = `
  - id: slack
    kind: slack
    secret_env: GH
    slack:
      team_trust: {T0HOME0001: member}
  - id: slackopen
    kind: slack
    insecure_allow_unsigned: true
`

const slackRules = `
    - name: own-messages
      when: source.kind == "slack" && event.structural["event.from_this_app"] == true
      action: drop
`

func newSlackHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessYAML(t, func(y string) string {
		y = strings.Replace(y, "max_body_bytes: 4096", "max_body_bytes: 65536", 1)
		y = strings.Replace(y, "\npolicy:", slackSources+"policy:", 1)
		return strings.Replace(y, "  rules:\n", "  rules:"+slackRules, 1)
	})
}

func slackPayload(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../adapter/testdata/slack/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// raw posts body and returns the whole response body.
func (h *harness) raw(path string, headers map[string]string, body []byte) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (h *harness) stored() int {
	h.t.Helper()
	n := 0
	for _, table := range []string{"seen", "outbox", "quarantine"} {
		var c int
		if err := h.st.DB().QueryRow("SELECT COUNT(*) FROM " + table).Scan(&c); err != nil {
			h.t.Fatal(err)
		}
		n += c
	}
	return n
}

func TestSlackHandshake(t *testing.T) {
	h := newSlackHarness(t)
	body := slackPayload(t, "url_verification")
	const challenge = "3eZbrw1aBm2rZgRNFdxV2595E9CY3gmdALWMmHkvFXO7tYXAYM8P"

	for i := 0; i < 2; i++ { // Slack may check again; it is never a duplicate
		resp, got := h.raw("/in/slack", slackHeaders(ghSecret, body, h.now), body)
		if resp.StatusCode != 200 || got != challenge {
			t.Fatalf("%d %q", resp.StatusCode, got)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("headers: %v", resp.Header)
		}
	}
	if r := h.lastRecord(); r.Stage != audit.StageHandshake || r.HTTPStatus != 200 || r.EventType != "url_verification" || r.EnvelopeID != "" {
		t.Fatalf("audit: %+v", r)
	}
	if strings.Contains(h.audit.String(), challenge) {
		t.Error("the challenge is in the audit log")
	}

	// Without a good signature the challenge is never echoed, also when the
	// source accepts unsigned events.
	for path, headers := range map[string]map[string]string{
		"/in/slack":     slackHeaders("wrong", body, h.now),
		"/in/slack?old": slackHeaders(ghSecret, body, h.now.Add(-6*time.Minute)),
		"/in/slackopen": nil,
	} {
		if resp, got := h.raw(path, headers, body); resp.StatusCode != 401 || strings.Contains(got, challenge) {
			t.Errorf("%s: %d %q", path, resp.StatusCode, got)
		}
	}
	markup := []byte(`{"type":"url_verification","challenge":"<script>alert(1)</script>"}`)
	if resp, got := h.raw("/in/slack", slackHeaders(ghSecret, markup, h.now), markup); resp.StatusCode != 400 || strings.Contains(got, "script") {
		t.Errorf("%d %q", resp.StatusCode, got)
	}
	if n := h.stored(); n != 0 {
		t.Errorf("handshakes stored %d rows", n)
	}
}

func TestSlackEvents(t *testing.T) {
	h := newSlackHarness(t)
	body := slackPayload(t, "app_mention")
	resp, out := h.post("/in/slack", slackHeaders(ghSecret, body, h.now), body)
	if resp.StatusCode != 202 || out["status"] != "accepted" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}

	// Slack retries after 1 and 5 minutes with a new timestamp and
	// signature; event_id stays the same.
	first := h.now
	for i, after := range []time.Duration{0, time.Minute, 6 * time.Minute} {
		h.now = first.Add(after)
		headers := slackHeaders(ghSecret, body, h.now)
		headers["X-Slack-Retry-Num"] = strconv.Itoa(i + 1)
		headers["X-Slack-Retry-Reason"] = "http_timeout"
		if resp, out := h.post("/in/slack", headers, body); resp.StatusCode != 202 || out["status"] != "duplicate" {
			t.Fatalf("retry %d: %d %v", i+1, resp.StatusCode, out)
		}
	}
	if _, err := h.deliver.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := h.agent.received()
	if len(got) != 1 {
		t.Fatalf("agent received %d envelopes", len(got))
	}
	if e := got[0]; e.Source.Kind != "slack" || !e.Source.Verified || e.Source.DeliveryID != "Ev0MENTION1" || e.Event.Type != "app_mention" || e.Policy.Rule != "owners" {
		t.Fatalf("%+v", e)
	}

	// The agent's own reply is dropped by one rule.
	own := []byte(strings.ReplaceAll(string(slackPayload(t, "message.bot")), "A0CIBOT001", "A0AGENT001"))
	h.post("/in/slack", slackHeaders(ghSecret, own, h.now), own)
	if r := h.lastRecord(); r.Action != "drop" || r.Rule != "own-messages" {
		t.Fatalf("%+v", r)
	}
	// Someone from another organisation is not delivered by the trust rule.
	ext := slackPayload(t, "message.connect")
	h.post("/in/slack", slackHeaders(ghSecret, ext, h.now), ext)
	if r := h.lastRecord(); r.Action != "quarantine" || r.Rule != "default" {
		t.Fatalf("%+v", r)
	}
}

// Slash commands and interactive payloads are form-encoded.
func TestSlackFormsAreRefused(t *testing.T) {
	h := newSlackHarness(t)
	body := []byte("command=%2Fdeploy&text=now")
	headers := slackHeaders(ghSecret, body, h.now)
	headers["Content-Type"] = "application/x-www-form-urlencoded"
	if resp, _ := h.post("/in/slack", headers, body); resp.StatusCode != 415 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if n := h.stored(); n != 0 {
		t.Errorf("stored %d rows", n)
	}
}
