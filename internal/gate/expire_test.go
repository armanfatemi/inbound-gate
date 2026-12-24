package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

func (h *harness) metric(name string) string {
	h.t.Helper()
	resp, err := http.Get(h.admin.URL + "/metrics")
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, name+" "); ok {
			return v
		}
	}
	return ""
}

func TestExpireQuarantine(t *testing.T) {
	h := newHarness(t, "quarantine: {retention: 24h}")
	ctx := context.Background()
	send := func(n int) string {
		_, out := h.github("issues", fmt.Sprintf("d-%d", n), issueBody(fmt.Sprintf("t%d", n), "<!-- x -->", "NONE"))
		return out["id"]
	}
	if got := h.metric("gate_quarantine_held"); got != "0" {
		t.Fatalf("held %q", got)
	}
	old, released := send(1), send(2)
	if r := h.lastRecord(); r.MinTrust != "external" {
		t.Fatalf("min_trust %q", r.MinTrust)
	}
	if err := h.g.Release(ctx, released, "test"); err != nil {
		t.Fatal(err)
	}
	if n, err := h.g.ExpireQuarantine(ctx); n != 0 || err != nil {
		t.Fatalf("too early: %d %v", n, err)
	}
	h.now = h.now.Add(25 * time.Hour)
	fresh := send(3)
	if got := h.metric("gate_quarantine_held"); got != "2" {
		t.Fatalf("held %q", got)
	}
	if n, err := h.g.ExpireQuarantine(ctx); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	r := h.lastRecord()
	if r.Stage != audit.StageExpired || r.EnvelopeID != old || r.Source != "gh" || r.EventType != "issues.opened" || r.Rule != "hidden" || !strings.Contains(r.Reason, "24h") {
		t.Fatalf("audit record %+v", r)
	}
	if err := h.g.Release(ctx, old, "test"); !errors.Is(err, store.ErrNotHeld) {
		t.Fatalf("release after expiry: %v", err)
	}
	for id, want := range map[string]string{old: store.StatusExpired, released: store.StatusReleased, fresh: store.StatusHeld} {
		q, err := h.st.GetQuarantine(ctx, id)
		if err != nil || q.Status != want || (len(q.Envelope) > 0) != (id == fresh) {
			t.Errorf("%s: %+v %v", want, q, err)
		}
	}
	if got := h.metric("gate_quarantine_held"); got != "1" {
		t.Fatalf("held %q", got)
	}
}

// More than one batch, and the background loop.
func TestRunExpiryClearsABacklog(t *testing.T) {
	h := newHarness(t, "quarantine: {retention: 1h}")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := range expireBatch + 5 {
		id := fmt.Sprintf("env_%d", i)
		if err := h.st.Commit(ctx, store.Commit{Source: "gh", Keys: []string{id}, At: h.now.Add(-2 * time.Hour), Action: "quarantine", EnvelopeID: id, EventType: "push", Envelope: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() { h.g.RunExpiry(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n, _, _ := h.st.HeldStats(ctx); n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("backlog not expired")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestNoRetentionExpiresNothing(t *testing.T) {
	h := newHarness(t, "")
	_, out := h.github("issues", "d", issueBody("t", "<!-- x -->", "NONE"))
	h.now = h.now.Add(10000 * time.Hour)
	if n, err := h.g.ExpireQuarantine(context.Background()); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	h.g.RunExpiry(context.Background(), nil) // returns at once
	if q, _ := h.st.GetQuarantine(context.Background(), out["id"]); q.Status != store.StatusHeld || len(q.Envelope) == 0 {
		t.Fatalf("%+v", q)
	}
}
