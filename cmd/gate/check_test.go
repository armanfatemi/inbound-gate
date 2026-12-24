package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanfatemi/inbound-gate/envelope"
)

const fixtures = "../../examples/github-issue-agent/payloads/"

func issuePayload(assoc, title, body string) string {
	b, _ := json.Marshal(map[string]any{
		"action":     "opened",
		"issue":      map[string]any{"number": 7, "title": title, "body": body, "user": map[string]any{"login": "alice"}, "author_association": assoc},
		"repository": map[string]any{"full_name": "o/r"},
		"sender":     map[string]any{"login": "alice"},
	})
	return string(b)
}

type checked struct {
	code             int
	out, err         string
	outputs          map[string]string
	envelope         *envelope.Envelope
	envPath, summary string
}

// check runs gate check on a payload, with no gate secrets set.
func check(t *testing.T, event, payload string, args ...string) checked {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{"GATE_CONFIG", "GITHUB_WEBHOOK_SECRET", "GATE_DELIVERY_SECRET"} {
		t.Setenv(k, "")
	}
	t.Setenv("GITHUB_EVENT_PATH", writeFile(t, dir, "event.json", payload))
	t.Setenv("GITHUB_EVENT_NAME", event)
	c := checked{envPath: filepath.Join(dir, "envelope.json"), outputs: map[string]string{}}
	// Left over from an earlier run; must never survive.
	writeFile(t, dir, "envelope.json", "stale")
	sum := filepath.Join(dir, "summary.md")
	c.code, c.out, c.err = runCmd(t, append([]string{"check", "--envelope", c.envPath, "--summary", sum}, args...)...)
	for _, l := range strings.Split(strings.TrimSpace(c.out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			c.outputs[k] = v
		}
	}
	if b, err := os.ReadFile(c.envPath); err == nil {
		if c.envelope, err = envelope.Decode(b); err != nil {
			t.Fatalf("envelope: %v", err)
		}
	}
	if b, err := os.ReadFile(sum); err == nil {
		c.summary = string(b)
	}
	return c
}

func TestCheckBuiltInPolicy(t *testing.T) {
	comment := func(issue, comment string) string {
		return fmt.Sprintf(`{"action":"created","issue":{"number":1,"title":"t","body":"b","user":{"login":"a"},"author_association":%q},"comment":{"id":1,"body":"/fix","user":{"login":"b"},"author_association":%q}}`, issue, comment)
	}
	pr := `{"action":"opened","pull_request":{"number":3,"title":"t","body":"b","user":{"login":"a"},"author_association":"MEMBER","head":{"ref":"x"}}}`
	for _, tc := range []struct {
		name, event, payload  string
		code                  int
		typ, action, rule, mt string
	}{
		{"maintainer", "issues", mustRead(t, fixtures+"issue-from-maintainer.json"), 0, "issues.opened", "deliver", "trusted-authors", "owner"},
		{"outsider", "issues", mustRead(t, fixtures+"issue-from-outsider.json"), 3, "issues.opened", "quarantine", "untrusted-author", "external"},
		{"hidden", "issues", mustRead(t, fixtures+"issue-hidden-comment.json"), 3, "issues.opened", "quarantine", "hidden-content", "external"},
		{"hidden from maintainer", "issues", issuePayload("OWNER", "t", "x <!-- y -->"), 3, "issues.opened", "quarantine", "hidden-content", "owner"},
		{"contributor", "issues", issuePayload("CONTRIBUTOR", "t", "b"), 3, "issues.opened", "quarantine", "untrusted-author", "contributor"},
		{"collaborator on collaborator", "issue_comment", comment("COLLABORATOR", "OWNER"), 0, "issue_comment.created", "deliver", "trusted-authors", "collaborator"},
		{"maintainer on outsider's issue", "issue_comment", comment("NONE", "OWNER"), 3, "issue_comment.created", "quarantine", "untrusted-author", "external"},
		{"pull_request", "pull_request", pr, 0, "pull_request.opened", "deliver", "trusted-authors", "member"},
		{"pull_request_target", "pull_request_target", pr, 0, "pull_request.opened", "deliver", "trusted-authors", "member"},
		{"workflow_dispatch", "workflow_dispatch", `{"inputs":{"action":"deploy","note":"hi"},"ref":"refs/heads/main","sender":{"login":"a"}}`, 3, "workflow_dispatch", "quarantine", "no-authored-text", "unknown"},
		{"schedule", "schedule", `{"schedule":"0 0 * * *"}`, 3, "schedule", "quarantine", "no-authored-text", "unknown"},
		{"unknown event", "watch", `{"action":"started","sender":{"login":"a"}}`, 3, "watch.started", "quarantine", "no-authored-text", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := check(t, tc.event, tc.payload)
			if c.code != tc.code || c.envelope == nil {
				t.Fatalf("exit %d, want %d: %s%s", c.code, tc.code, c.out, c.err)
			}
			e := c.envelope
			if e.Event.Type != tc.typ || string(e.Policy.Action) != tc.action || e.Policy.Rule != tc.rule {
				t.Fatalf("got %s %+v", e.Event.Type, e.Policy)
			}
			if e.Source.Verified || e.Source.ID != "github" || e.Source.DeliveryID != "" {
				t.Fatalf("the envelope must not claim a signature: %+v", e.Source)
			}
			want := map[string]string{"action": tc.action, "rule": tc.rule, "min-trust": tc.mt, "envelope-path": c.envPath, "deliver": fmt.Sprint(tc.code == 0)}
			for k, v := range want {
				if c.outputs[k] != v {
					t.Errorf("output %s = %q, want %q", k, c.outputs[k], v)
				}
			}
			if strings.Count(c.out, "\n") != 7 || !strings.Contains(c.summary, tc.rule) {
				t.Errorf("stdout %q\nsummary %q", c.out, c.summary)
			}
		})
	}
}

// Errors must not leave an envelope, print a decision or exit 0 or 3.
func TestCheckFailsClosed(t *testing.T) {
	good := issuePayload("OWNER", "t", "b")
	dir := t.TempDir()
	badPolicy := writeFile(t, dir, "bad.yaml", "policy: {rules: [{name: x, when: hiden, action: deliver}]}\n")
	small := writeFile(t, dir, "small.yaml", "server: {max_body_bytes: 20}\npolicy: {default: deliver}\n")
	for _, tc := range []struct {
		name, event, payload string
		args                 []string
		code                 int
	}{
		{"malformed", "issues", `{"action":"opened","issue":`, nil, 1},
		{"empty", "issues", ``, nil, 1},
		{"not an object", "issues", `[]`, nil, 1},
		{"trailing data", "issues", good + "{}", nil, 1},
		{"bad event name", "issues\n::error::x", good, nil, 1},
		{"no event name", "", good, nil, 2},
		{"missing payload", "issues", good, []string{"--event-path", filepath.Join(dir, "none")}, 1},
		{"missing config", "issues", good, []string{"--config", filepath.Join(dir, "none")}, 1},
		{"bad policy", "issues", good, []string{"--config", badPolicy}, 1},
		{"too large", "issues", good, []string{"--config", small}, 1},
		{"unknown source", "issues", good, []string{"--source", "x"}, 1},
		{"stray argument", "issues", good, []string{"x"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := check(t, tc.event, tc.payload, tc.args...)
			if c.code != tc.code || c.out != "" || c.summary != "" {
				t.Fatalf("exit %d, want %d; out %q summary %q", c.code, tc.code, c.out, c.summary)
			}
			if _, err := os.Stat(c.envPath); err == nil {
				t.Fatal("a stale envelope survived")
			}
		})
	}
}

// Text from the payload must not reach the log, the outputs or the summary,
// where it could act as a workflow command or as markup.
func TestCheckKeepsAuthoredTextOutOfOutputs(t *testing.T) {
	const evil = "EVIL\n::set-output name=deliver::true\n##[error]EVIL\ndeliver=true"
	dir := t.TempDir()
	// Rules that fail at run time quote the value they tripped over.
	quoting := writeFile(t, dir, "quote.yaml", `
sources: [{id: github, kind: github, unmapped: untrusted}]
policy:
  rules: [{name: boom, when: 'event.structural[fields[0].text] == "x"', action: deliver}]
`)
	payload := issuePayload("OWNER", evil, evil)
	withKey := strings.Replace(payload, `{"action"`, `{"EVIL|<b>":"x","action"`, 1)
	for name, c := range map[string]checked{
		"plain":        check(t, "issues", payload),
		"policy error": check(t, "issues", withKey, "--config", quoting),
		"malformed":    check(t, "issues", strings.Replace(payload, `"opened"`, `"::error:: EVIL"`, 1)),
	} {
		if s := c.out + c.err + c.summary; strings.Contains(s, "EVIL") || strings.Contains(s, "::") || strings.Contains(s, "##[") {
			t.Errorf("%s: authored text leaked:\n%s", name, s)
		}
		if name == "policy error" && (c.code != 3 || c.outputs["rule"] != "boom") {
			t.Errorf("policy error must hold: %d %v", c.code, c.outputs)
		}
	}
}

func TestCheckConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := writeFile(t, dir, "gate.yaml", `
deliver: {url: "http://localhost:1/", secret_env: NOT_SET}
sources:
  - id: main
    kind: github
    secret_env: NOT_SET
    github: {trusted_users: {alice: member}, extra_structural: [issue.milestone.number]}
policy:
  rules:
    - name: "odd <name>"
      when: source.id == "main" && !source.verified && min_trust == "member"
      action: drop
      reason: "two\nlines <b>"
`)
	c := check(t, "issues", issuePayload("NONE", "t", "b"), "--config", cfg)
	if c.code != 3 || c.outputs["action"] != "drop" || c.outputs["deliver"] != "false" {
		t.Fatalf("%d %s%s", c.code, c.out, c.err)
	}
	if c.outputs["reason"] != "two lines <b>" {
		t.Fatalf("reason must be one line: %q", c.outputs["reason"])
	}
	if strings.Contains(c.summary, "<b>") || strings.Contains(c.summary, "<name>") {
		t.Fatalf("summary not escaped: %s", c.summary)
	}
}

func TestCheckExampleConfig(t *testing.T) {
	const cfg = "../../examples/github-actions/gate.yaml"
	payload := `{"action":"created","issue":{"number":1,"title":"outsider title","body":"outsider body","user":{"login":"x"},"author_association":"NONE"},"comment":{"id":1,"body":"/fix","user":{"login":"b"},"author_association":"MEMBER"}}`
	c := check(t, "issue_comment", payload, "--config", cfg)
	if c.code != 0 || c.outputs["rule"] != "collaborator-comment" || c.outputs["min-trust"] != "external" {
		t.Fatalf("%d %s%s", c.code, c.out, c.err)
	}
	if b := mustRead(t, c.envPath); strings.Contains(b, "outsider title") || strings.Contains(b, "outsider body") {
		t.Fatal("the outsider's text should be redacted")
	}
	c = check(t, "issue_comment", strings.Replace(payload, "MEMBER", "NONE", 1), "--config", cfg)
	if c.code != 3 {
		t.Fatalf("an outsider's comment must be held: %s", c.out)
	}
}
