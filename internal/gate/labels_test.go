package gate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

func TestCleanLabel(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"ticket.comments[3].body", "ticket.comments[3].body"},
		{`a["x.y"][0].Vec<Item>`, `a["x.y"][0].Vec<Item>`},
		{"José <jose@example.com>", "José <jose@example.com>"},
		{"dependabot[bot]", "dependabot[bot]"},
		{"ticket.bo\u200bdy", "ticket.body~"},
		{"ad<!-- x -->min", "admin~"},
		{"a\r\nb\tc", "a b c~"},
		{"\u200b", "~"},
	} {
		var mods []envelope.Modification
		if got := cleanLabel(c.in, maxNameChars, &mods); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
	var mods []envelope.Modification
	if got := cleanLabel(strings.Repeat("a", 5000), 256, &mods); len(got) != 257 || len(mods) != 1 || mods[0].Kind != "truncated" {
		t.Errorf("%d %v", len(got), mods)
	}
}

// JSON keys and author ids are written by strangers too. They must not carry
// hidden text, or pass for the name of another field.
func TestPayloadLabelsAreCleaned(t *testing.T) {
	cfg, err := config.Parse([]byte(`
deliver: {url: "http://agent.test/", secret_env: OUT}
sources:
  - id: desk
    kind: generic
    secret_env: IN
    signature: {header: X-Signature}
    event_type: {header: X-Event}
    unmapped: untrusted
    fields:
      - {path: ticket.body, class: authored, author_path: ticket.email, trust: member}
policy:
  default: deliver
  rules: [{name: hidden, when: hidden_content, action: quarantine}]
`), func(string) string { return "secret" })
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, openStore(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"ticket":{"body":"hi","email":"a@b.test","<!-- HIDDEN -->x":"y"}}`,
		`{"ticket":{"body":"hi","email":"a@b.test","bo\u200bdy":"spoof"}}`,
		`{"ticket":{"body":"hi","email":"a<!-- HIDDEN -->\u202e@b.test"}}`,
	} {
		out := g.Process(context.Background(), Input{SourceID: "desk", SkipVerify: true, Body: []byte(body),
			Header: http.Header{"X-Event": {"ticket"}, "Content-Type": {"application/json"}}})
		if out.Envelope == nil || out.Envelope.Policy.Rule != "hidden" {
			t.Fatalf("%s: must count as hidden content: %+v", body, out)
		}
		raw, _ := json.Marshal(out.Envelope)
		for _, bad := range []string{"HIDDEN", "\u200b", "\u202e"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s: %q got through: %s", body, bad, raw)
			}
		}
		n := 0
		for _, f := range out.Envelope.Untrusted {
			if f.Name == "ticket.body" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d fields are called ticket.body", body, n)
		}
	}
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// A detector failure turns a delivery into a hold. The text the rule wanted
// removed must not come back when the event is released.
func TestDetectorFailureKeepsRedactions(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer down.Close()
	cfg, err := config.Parse([]byte(`
deliver: {url: "http://agent.test/", secret_env: OUT}
sources: [{id: gh, kind: github, secret_env: IN}]
detectors: [{name: guard, http: {url: "`+down.URL+`"}, on_error: quarantine}]
policy:
  rules: [{name: all, action: deliver, redact: ["issue.body"]}]
`), func(string) string { return "secret" })
	if err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	g, err := New(cfg, st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := g.Process(context.Background(), Input{SourceID: "gh", SkipVerify: true, Body: issueBody("t", "SECRET WORDS", "NONE"),
		Header: http.Header{"X-Github-Event": {"issues"}, "Content-Type": {"application/json"}}})
	if out.Envelope == nil || out.Envelope.Policy.Rule != "detector-error" {
		t.Fatalf("%+v", out)
	}
	if err := g.Release(context.Background(), out.Envelope.EnvelopeID, "me"); err != nil {
		t.Fatal(err)
	}
	q, err := st.GetQuarantine(context.Background(), out.Envelope.EnvelopeID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(q.Envelope), "SECRET WORDS") || !strings.Contains(string(q.Envelope), `"released":true`) {
		t.Fatalf("%s", q.Envelope)
	}
}
