package gate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

const splitConfig = `
server: {admin_token_env: ADMIN}
deliver: {url: "http://default.test/events", secret_env: OUT}
destinations:
  maintainer: {url: "http://maintainer.test/", secret_env: K1}
  triage: {url: "http://triage.test/", secret_env: K2}
sources:
  - {id: gh, kind: github, secret_env: GH}
detectors:
  - name: guard
    http: {url: "DETECTOR"}
    on_error: quarantine
policy:
  rules:
    - {name: hidden, when: hidden_content, action: quarantine}
    - {name: maintainers, when: 'trust_at_least(min_trust, "collaborator")', action: deliver, to: maintainer}
    - {name: outside, when: 'event.type == "issues.opened"', action: deliver, to: triage}
    - {name: rest, action: deliver}
`

func splitGate(t *testing.T, st *store.Store, cfgText string, detectorUp bool) *Gate {
	t.Helper()
	det := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !detectorUp {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"score":0}`))
	}))
	t.Cleanup(det.Close)
	env := map[string]string{"GH": ghSecret, "OUT": "k0", "K1": "k1", "K2": "k2", "ADMIN": "admintok"}
	cfg, err := config.Parse([]byte(strings.Replace(cfgText, "DETECTOR", det.URL, 1)), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, st, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return g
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

func process(g *Gate, event string, body []byte) Outcome {
	return g.Process(context.Background(), Input{SourceID: "gh", Body: body, SkipVerify: true,
		Header: http.Header{"Content-Type": {"application/json"}, "X-Github-Event": {event}}})
}

func lanes(t *testing.T, st *store.Store) []store.Lane {
	t.Helper()
	due, err := st.Lanes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Lane
	for _, l := range due {
		out = append(out, l.Lane)
	}
	return out
}

var defaultLane = store.Lane{URL: "http://default.test/events"}

func TestPolicyPicksTheDestination(t *testing.T) {
	for _, c := range []struct {
		event, assoc, dest string
		lane               store.Lane
	}{
		{"issues", "OWNER", "maintainer", store.Lane{Destination: "maintainer"}},
		{"issues", "NONE", "triage", store.Lane{Destination: "triage"}},
		{"star", "NONE", config.DefaultDestination, defaultLane},
	} {
		st := openStore(t)
		g := splitGate(t, st, splitConfig, true)
		var rec audit.Record
		g.audit.AddSink(func(r audit.Record) { rec = r })
		out := process(g, c.event, issueBody("t", "b", c.assoc))
		if out.Destination != c.dest || rec.Destination != c.dest {
			t.Errorf("%s: outcome %q, audit %q, want %q", c.dest, out.Destination, rec.Destination, c.dest)
		}
		if got := lanes(t, st); len(got) != 1 || got[0] != c.lane {
			t.Errorf("%s: queued for %+v", c.dest, got)
		}
		// The envelope is a public contract and strict consumers refuse
		// unknown fields, so the destination is not in it.
		if raw, _ := json.Marshal(out.Envelope); strings.Contains(string(raw), `"destination"`) {
			t.Error("envelope changed")
		}
	}
}

func TestReleaseDestination(t *testing.T) {
	ctx := context.Background()
	hidden := issueBody("t", "b <!-- x -->", "NONE")
	plain := issueBody("t", "b", "NONE")

	t.Run("held by a rule goes to the default", func(t *testing.T) {
		st := openStore(t)
		g := splitGate(t, st, splitConfig, true)
		out := process(g, "issues", hidden)
		if out.Destination != "" {
			t.Fatalf("held events have no destination yet: %q", out.Destination)
		}
		if err := g.Release(ctx, out.Envelope.EnvelopeID, "me"); err != nil {
			t.Fatal(err)
		}
		if got := lanes(t, st); len(got) != 1 || got[0] != defaultLane {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("operator picks another", func(t *testing.T) {
		st := openStore(t)
		g := splitGate(t, st, splitConfig, true)
		id := process(g, "issues", hidden).Envelope.EnvelopeID
		if _, err := g.ReleaseTo(ctx, id, "me", "nope"); !errors.Is(err, config.ErrNoDestination) {
			t.Fatalf("unknown name: %v", err)
		}
		if _, err := g.ReleaseTo(ctx, id, "me", "triage"); err != nil {
			t.Fatal(err)
		}
		if got := lanes(t, st); len(got) != 1 || got[0].Destination != "triage" {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("detector failure keeps the policy's choice", func(t *testing.T) {
		st := openStore(t)
		g := splitGate(t, st, splitConfig, false)
		out := process(g, "issues", plain)
		if out.Envelope.Policy.Rule != "detector-error" {
			t.Fatalf("%+v", out.Envelope.Policy)
		}
		if err := g.Release(ctx, out.Envelope.EnvelopeID, "me"); err != nil {
			t.Fatal(err)
		}
		if got := lanes(t, st); len(got) != 1 || got[0].Destination != "triage" {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("destination removed from the config", func(t *testing.T) {
		st := openStore(t)
		id := process(splitGate(t, st, splitConfig, false), "issues", plain).Envelope.EnvelopeID
		g := splitGate(t, st, strings.NewReplacer("  triage: {", "  renamed: {", "to: triage", "to: renamed").Replace(splitConfig), true)

		req := httptest.NewRequest(http.MethodPost, "/admin/quarantine/"+id+"/release", nil)
		req.Header.Set("Authorization", "Bearer admintok")
		w := httptest.NewRecorder()
		g.AdminHandler().ServeHTTP(w, req)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "triage") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if q, _ := st.GetQuarantine(ctx, id); q.Status != store.StatusHeld || len(lanes(t, st)) != 0 {
			t.Fatalf("must stay held: %+v", q)
		}
		if _, err := g.ReleaseTo(ctx, id, "me", config.DefaultDestination); err != nil {
			t.Fatal(err)
		}
		if got := lanes(t, st); len(got) != 1 || got[0] != defaultLane {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("default of a source that is gone", func(t *testing.T) {
		st := openStore(t)
		id := process(splitGate(t, st, splitConfig, false), "issues", plain).Envelope.EnvelopeID
		g := splitGate(t, st, strings.Replace(splitConfig, "{id: gh,", "{id: gh2,", 1), true)
		if _, err := g.ReleaseTo(ctx, id, "me", config.DefaultDestination); !errors.Is(err, config.ErrNoDestination) {
			t.Fatalf("got %v", err)
		}
	})
}

// A default is its source's address in the config in use, not the one that
// was there when the event was held: that host may belong to anyone by now.
func TestReleaseToDefaultUsesTheCurrentAddress(t *testing.T) {
	ctx := context.Background()
	hidden := issueBody("t", "b <!-- x -->", "NONE")
	moved := strings.Replace(splitConfig, "http://default.test/events", "http://moved.test/events", 1)
	st := openStore(t)
	id := process(splitGate(t, st, splitConfig, true), "issues", hidden).Envelope.EnvelopeID
	if name, err := splitGate(t, st, moved, true).ReleaseTo(ctx, id, "me", ""); err != nil || name != config.DefaultDestination {
		t.Fatal(name, err)
	}
	if got := lanes(t, st); len(got) != 1 || got[0].URL != "http://moved.test/events" {
		t.Fatalf("%+v", got)
	}

	// With the source gone too, there is no address to trust.
	st = openStore(t)
	id = process(splitGate(t, st, splitConfig, true), "issues", hidden).Envelope.EnvelopeID
	g := splitGate(t, st, strings.Replace(moved, "{id: gh,", "{id: gh2,", 1), true)
	if err := g.Release(ctx, id, "me"); !errors.Is(err, config.ErrNoDestination) {
		t.Fatalf("got %v", err)
	}
	if _, err := g.ReleaseTo(ctx, id, "me", "triage"); err != nil {
		t.Fatal(err)
	}
}

// A detector failure turns a delivery into a hold. The text the rule wanted
// removed must not come back when the event is released.
func TestDetectorFailureKeepsRedactions(t *testing.T) {
	st := openStore(t)
	g := splitGate(t, st, strings.Replace(splitConfig, "to: triage", `to: triage, redact: ["issue.body"]`, 1), false)
	out := process(g, "issues", issueBody("t", "SECRET WORDS", "NONE"))
	if p := out.Envelope.Policy; p.Rule != "detector-error" || len(p.Redacted) != 1 || p.Redacted[0] != "issue.body" {
		t.Fatalf("%+v", p)
	}
	id := out.Envelope.EnvelopeID
	if err := g.Release(context.Background(), id, "me"); err != nil {
		t.Fatal(err)
	}
	q, err := st.GetQuarantine(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(q.Envelope), "SECRET WORDS") || !strings.Contains(string(q.Envelope), `"released":true`) {
		t.Fatalf("%s", q.Envelope)
	}
}
