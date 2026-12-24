package gate

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/auth"
)

// Keys as the config resolves them, and as GitLab shows them.
const (
	glKey     = "gitlab-signing-key-0123456789abc"
	glSigning = "whsec_Z2l0bGFiLXNpZ25pbmcta2V5LTAxMjM0NTY3ODlhYmM="
	glToken   = "gitlab-secret-token"
)

// gitlabHeaders are what GitLab 19 sends when both a signing token and a
// secret token are set on the webhook.
func gitlabHeaders(key, id string, body []byte, at time.Time) map[string]string {
	h := http.Header{}
	(&auth.StandardWebhooks{Secrets: [][]byte{[]byte(key)}}).SignRequest(h, body, id, at)
	return map[string]string{
		"webhook-id": id, "webhook-timestamp": h.Get("webhook-timestamp"), "webhook-signature": h.Get("webhook-signature"),
		"Idempotency-Key": id, "X-Gitlab-Token": glToken, "X-Gitlab-Event": "Issue Hook",
		"X-Gitlab-Event-UUID": "13792a34-cac6-4fda-95a8-c58e00a3954e", "X-Gitlab-Instance": "https://gitlab.example.com",
	}
}

func newGitLabHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	for name, v := range map[string]string{"sign": glSigning, "token": glToken, "old": "whsec_b2xkLXNlY3JldC1vbGQtc2VjcmV0LW9sZC0wMDAwMDA="} {
		if err := os.WriteFile(dir+"/"+name, []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sources := strings.ReplaceAll(`
  - id: gitlab
    kind: gitlab
    secret_file: DIR/sign
    previous_secret_file: DIR/old
    signature: {scheme: standard-webhooks}
    gitlab: {trusted_users: {101: member, 102: collaborator}, agent_users: [500]}
  - id: gitlabtoken
    kind: gitlab
    secret_file: DIR/token
    signature: {scheme: token}
    gitlab: {trusted_users: {101: member}}
`, "DIR", dir)
	const rules = `
    - name: own-actions
      when: source.kind == "gitlab" && event.structural["actor.is_agent"] == true
      action: drop
`
	return newHarnessYAML(t, func(y string) string {
		y = strings.Replace(y, "max_body_bytes: 4096", "max_body_bytes: 65536", 1)
		y = strings.Replace(y, "\npolicy:", sources+"policy:", 1)
		return strings.Replace(y, "  rules:\n", "  rules:"+rules, 1)
	})
}

func gitlabPayload(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../adapter/testdata/gitlab/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGitLabSigned(t *testing.T) {
	h := newGitLabHarness(t)
	body := gitlabPayload(t, "confidential_issue.open") // by a member
	const id = "f5e5f430-f57b-4e6e-9fac-d9128cd7232f"
	resp, out := h.post("/in/gitlab", gitlabHeaders(glKey, id, body, h.now), body)
	if resp.StatusCode != 202 || out["status"] != "accepted" {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	// A retry has the same id, with a new timestamp and signature.
	h.now = h.now.Add(10 * time.Minute)
	if _, out = h.post("/in/gitlab", gitlabHeaders(glKey, id, body, h.now), body); out["status"] != "duplicate" {
		t.Fatalf("retry: %v", out)
	}
	if _, err := h.deliver.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := h.agent.received()
	if len(got) != 1 {
		t.Fatalf("agent received %d envelopes", len(got))
	}
	if e := got[0]; e.Source.Kind != "gitlab" || !e.Source.Verified || e.Source.Auth != "" || e.Source.DeliveryID != id || e.Event.Type != "confidential_issue.open" || e.Policy.Rule != "owners" {
		t.Fatalf("%+v", e)
	}

	// The previous signing token is accepted while it is configured.
	note := gitlabPayload(t, "note.issue")
	if resp, out = h.post("/in/gitlab", gitlabHeaders("old-secret-old-secret-old-000000", "n1", note, h.now), note); resp.StatusCode != 202 {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	own := []byte(strings.Replace(string(note), `"author_id": 102`, `"author_id": 500`, 1))
	h.post("/in/gitlab", gitlabHeaders(glKey, "n2", own, h.now), own)
	if r := h.lastRecord(); r.Action != "drop" || r.Rule != "own-actions" {
		t.Fatalf("%+v", r)
	}
}

// A source set to signing accepts nothing less, whatever else is sent.
func TestGitLabNeverFallsBackToTheToken(t *testing.T) {
	h := newGitLabHarness(t)
	body := gitlabPayload(t, "issue.open")
	for name, change := range map[string]func(m map[string]string){
		"token only": func(m map[string]string) { delete(m, "webhook-signature") },
		"no standard headers": func(m map[string]string) {
			for _, k := range []string{"id", "timestamp", "signature"} {
				delete(m, "webhook-"+k)
			}
		},
		"wrong signature":        func(m map[string]string) { m["webhook-signature"] = "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
		"token as signature":     func(m map[string]string) { m["webhook-signature"] = glToken },
		"other id than signed":   func(m map[string]string) { m["webhook-id"] = "other" },
		"other time than signed": func(m map[string]string) { m["webhook-timestamp"] = "1" },
	} {
		m := gitlabHeaders(glKey, "d1", body, h.now)
		change(m)
		if resp, out := h.post("/in/gitlab", m, body); resp.StatusCode != 401 {
			t.Errorf("%s: %d %v", name, resp.StatusCode, out)
		}
	}
	if resp, _ := h.post("/in/gitlab", gitlabHeaders(glKey, "d1", body, h.now.Add(-6*time.Minute)), body); resp.StatusCode != 401 {
		t.Errorf("old request: %d", resp.StatusCode)
	}
	if n := h.stored(); n != 0 {
		t.Errorf("stored %d rows", n)
	}
}

func TestGitLabToken(t *testing.T) {
	h := newGitLabHarness(t)
	body := gitlabPayload(t, "issue.open")
	headers := map[string]string{"X-Gitlab-Token": glToken, "Idempotency-Key": "k1", "X-Gitlab-Event": "Issue Hook"}
	resp, out := h.post("/in/gitlabtoken", headers, body)
	if resp.StatusCode != 202 {
		t.Fatalf("%d %v", resp.StatusCode, out)
	}
	if r := h.lastRecord(); r.Verified == nil || *r.Verified || r.Auth != "token" || r.DeliveryID != "k1" {
		t.Fatalf("%+v", r)
	}
	// The id is what makes a retry a duplicate, even if the body changed.
	if _, out = h.post("/in/gitlabtoken", headers, append(body, ' ')); out["status"] != "duplicate" {
		t.Fatalf("%v", out)
	}
	headers["X-Gitlab-Token"] = "wrong"
	if resp, _ = h.post("/in/gitlabtoken", headers, body); resp.StatusCode != 401 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if strings.Contains(h.audit.String(), glToken) {
		t.Error("the token is in the audit log")
	}
}
