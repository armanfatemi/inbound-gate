package gate

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/auth"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

// linearRequest stamps and signs body as Linear does, at a given time.
func linearRequest(secret string, body []byte, delivery string, at time.Time) ([]byte, map[string]string) {
	v := auth.ForSource(&config.Source{Kind: config.KindLinear, Secrets: [][]byte{[]byte(secret)}}).(*auth.Linear)
	body = v.Stamp(body, at)
	h := map[string][]string{}
	v.SignRequest(h, body, "", at)
	return body, map[string]string{"Linear-Signature": h["Linear-Signature"][0], "Linear-Delivery": delivery, "Linear-Event": "ignored"}
}

const linearSource = `
  - id: linear
    kind: linear
    secret_env: GH
    linear:
      trusted_users: {a11ce000-1111-4111-8111-111111111111: owner}
      own_app: [a9e47000-1111-4111-8111-111111111111]
`

const linearRules = `
    - name: own-events
      when: source.kind == "linear" && event.structural["event.from_this_app"] == true
      action: drop
    - name: linear-comments
      when: event.type == "comment.create" && fields.exists(f, f.name == "data.body" && trust_at_least(f.trust, "member"))
      action: deliver
`

func newLinearHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessYAML(t, func(y string) string {
		y = strings.Replace(y, "max_body_bytes: 4096", "max_body_bytes: 65536", 1)
		y = strings.Replace(y, "\npolicy:", linearSource+"policy:", 1)
		return strings.Replace(y, "  rules:\n", "  rules:"+linearRules, 1)
	})
}

func linearPayload(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../adapter/testdata/linear/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLinearEvents(t *testing.T) {
	h := newLinearHarness(t)
	send := func(name, delivery string, at time.Time) (int, string) {
		t.Helper()
		body, headers := linearRequest(ghSecret, linearPayload(t, name), delivery, at)
		resp, out := h.post("/in/linear", headers, body)
		return resp.StatusCode, out["status"]
	}
	// Linear counts anything but 200 as a failure and sends again.
	if code, status := send("Comment.create", "d-1", h.now); code != 200 || status != "accepted" {
		t.Fatalf("%d %s", code, status)
	}
	if r := h.lastRecord(); r.HTTPStatus != 200 || r.Rule != "linear-comments" {
		t.Fatalf("%+v", r)
	}

	// A retry is recognised whichever of the delivery id and the time is new.
	first := h.now
	body, headers := linearRequest(ghSecret, linearPayload(t, "Comment.create"), "d-forged", first)
	if resp, out := h.post("/in/linear", headers, body); resp.StatusCode != 200 || out["status"] != "duplicate" {
		t.Fatalf("replay: %d %v", resp.StatusCode, out)
	}
	for i, after := range []time.Duration{time.Minute, time.Hour, 7 * time.Hour} {
		h.now = first.Add(after)
		for _, id := range []string{"d-1", "d-new-" + string(rune('a'+i))} {
			if code, status := send("Comment.create", id, h.now); code != 200 || status != "duplicate" {
				t.Fatalf("retry after %s with id %s: %d %s", after, id, code, status)
			}
		}
	}
	if r := h.lastRecord(); r.HTTPStatus != 200 {
		t.Fatalf("%+v", r)
	}
	if code, _ := send("Issue.create", "d-2", h.now.Add(-61*time.Second)); code != 401 {
		t.Fatalf("stale: %d", code)
	}

	if _, err := h.deliver.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := h.agent.received()
	if len(got) != 1 || got[0].Source.Kind != "linear" || !got[0].Source.Verified || got[0].Source.DeliveryID != "d-1" {
		t.Fatalf("%+v", got)
	}

	if code, _ := send("Comment.create.agent", "d-3", h.now); code != 200 {
		t.Fatal(code)
	}
	if r := h.lastRecord(); r.Action != "drop" || r.Rule != "own-events" {
		t.Fatalf("%+v", r)
	}
	if code, _ := send("Comment.create.external", "d-4", h.now); code != 200 {
		t.Fatal(code)
	}
	if r := h.lastRecord(); r.Action != "quarantine" {
		t.Fatalf("%+v", r)
	}
	// An ordinary agent session has nothing the sanitizer calls hidden.
	send("AgentSessionEvent.created", "d-5", h.now)
	if r := h.lastRecord(); r.Rule == "hidden" || r.EventType != "agent_session.created" {
		t.Fatalf("%+v", r)
	}
	for _, f := range h.lastRecord().Fields {
		if len(f.Modifications) != 0 {
			t.Errorf("%s was changed: %+v", f.Name, f.Modifications)
		}
	}
}
