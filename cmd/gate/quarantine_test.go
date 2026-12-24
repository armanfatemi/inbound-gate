package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/store"
)

// seedQuarantine holds five events:
//
//	env_0 github   issues.opened  hidden-content  5h old
//	env_1 github   push           default         4h
//	env_2 github   issues.opened  default         3h
//	env_3 helpdesk ticket         default         2h
//	env_4 github   issues.opened  hidden-content  1h
func seedQuarantine(t *testing.T) (path string, st *store.Store) {
	t.Helper()
	dir, path := writeConfig(t, "http://localhost:3000/events")
	st, err := store.Open(filepath.Join(dir, "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for i, e := range [][3]string{
		{"github", "issues.opened", "hidden-content"}, {"github", "push", "default"}, {"github", "issues.opened", "default"},
		{"helpdesk", "ticket", "default"}, {"github", "issues.opened", "hidden-content"},
	} {
		id := fmt.Sprintf("env_%d", i)
		if err := st.Commit(context.Background(), store.Commit{Source: e[0], Keys: []string{id}, At: time.Now().Add(-time.Duration(5-i) * time.Hour), Action: "quarantine",
			EnvelopeID: id, EventType: e[1], Rule: e[2], Reason: "because\x1b[31m", URL: "http://a", Envelope: []byte(`{"envelope_id":"` + id + `"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	return path, st
}

// statuses is the status of env_0 to env_4, by first letter.
func statuses(t *testing.T, st *store.Store) string {
	t.Helper()
	var s string
	for i := range 5 {
		q, err := st.GetQuarantine(context.Background(), fmt.Sprintf("env_%d", i))
		if err != nil {
			t.Fatal(err)
		}
		s += q.Status[:1]
	}
	return s
}

func TestQuarantineListFilters(t *testing.T) {
	path, _ := seedQuarantine(t)
	for _, c := range []struct {
		args, want string
	}{
		{"", "43210"},
		{"--source github", "4210"},
		{"--type issues.opened", "420"},
		{"--rule default", "321"},
		{"--older-than 150m", "210"},
		{"--newer-than 150m", "43"},
		{"--source github --rule default --older-than 210m", "1"},
		{"--status all --limit 2", "43"},
		{"--status dropped", ""},
		{"--rule nope", ""},
	} {
		code, out, errOut := runCmd(t, append(strings.Fields("quarantine list --json "+c.args), "--config", path)...)
		var res struct {
			Items []store.Quarantined `json:"items"`
			More  bool                `json:"more"`
		}
		if err := json.Unmarshal([]byte(out), &res); code != 0 || err != nil || res.Items == nil {
			t.Fatalf("%s: %d %v %q %q", c.args, code, err, out, errOut)
		}
		got := ""
		for _, q := range res.Items {
			got += strings.TrimPrefix(q.EnvelopeID, "env_")
		}
		if got != c.want || res.More != strings.Contains(c.args, "--limit") {
			t.Errorf("%s: got %s more=%v, want %s", c.args, got, res.More, c.want)
		}
	}
	code, out, _ := runCmd(t, "quarantine", "list", "--limit", "2", "--config", path)
	if code != 0 || !strings.Contains(out, "hidden-content") || !strings.Contains(out, "raise --limit") || strings.Contains(out, "\x1b") {
		t.Fatalf("%q", out)
	}
	if _, out, _ := runCmd(t, "quarantine", "list", "--rule", "nope", "--config", path); !strings.Contains(out, "No events match") {
		t.Fatalf("%q", out)
	}
}

func TestQuarantineBulk(t *testing.T) {
	path, st := seedQuarantine(t)
	q := func(args string) (int, string, string) {
		return runCmd(t, append(strings.Fields("quarantine "+args), "--config", path)...)
	}
	// Without --yes nothing changes.
	code, out, _ := q("release --rule hidden-content")
	if code != 0 || !strings.Contains(out, "Would release 2 events") || !strings.Contains(out, "env_0") || !strings.Contains(out, "--yes") || statuses(t, st) != "hhhhh" {
		t.Fatalf("%d %q %s", code, out, statuses(t, st))
	}
	// A limit takes the oldest first.
	if code, out, _ := q("release --rule hidden-content --limit 1 --yes"); code != 0 || !strings.Contains(out, "Released env_0") || statuses(t, st) != "rhhhh" {
		t.Fatalf("%d %q %s", code, out, statuses(t, st))
	}
	if code, _, _ := q("drop --source helpdesk --yes"); code != 0 || statuses(t, st) != "rhhdh" {
		t.Fatal(statuses(t, st))
	}
	if code, out, _ := q("drop --source helpdesk --yes"); code != 0 || !strings.Contains(out, "No held events match") {
		t.Fatalf("%d %q", code, out)
	}
	// Several ids, some of them not possible: the rest is done and the exit
	// code says so.
	code, out, errOut := q("drop env_1 env_0 env_1 env_none")
	if code != 3 || !strings.Contains(out, "Dropped env_1") || !strings.Contains(errOut, "env_0 was already released") || !strings.Contains(errOut, "no quarantined event env_none") ||
		!strings.Contains(errOut, "dropped 1 of 3 events; 2 failed") || statuses(t, st) != "rdhdh" {
		t.Fatalf("%d %q %q %s", code, out, errOut, statuses(t, st))
	}
	if code, _, errOut := q("release env_0 env_1"); code != 1 || !strings.Contains(errOut, "released 0 of 2") {
		t.Fatalf("nothing done is exit 1: %d %q", code, errOut)
	}
	if code, _, _ := q("release --all --yes"); code != 0 || statuses(t, st) != "rdrdr" {
		t.Fatal(statuses(t, st))
	}
	// Released events are queued oldest first.
	lanes, err := st.Lanes(context.Background())
	if err != nil || len(lanes) != 1 {
		t.Fatalf("%+v %v", lanes, err)
	}
	due, err := st.Due(context.Background(), lanes[0].Lane, time.Now().Add(time.Second), 10)
	if err != nil || len(due) != 3 || due[0].EnvelopeID != "env_0" || due[1].EnvelopeID != "env_2" || due[2].EnvelopeID != "env_4" {
		t.Fatalf("%+v %v", due, err)
	}
}

func TestQuarantineInterrupted(t *testing.T) {
	path, st := seedQuarantine(t)
	ctx, cancel := context.WithCancel(context.Background())
	stdout := writerFunc(func(p []byte) (int, error) { cancel(); return len(p), nil }) // Ctrl-C after the first result
	var stderr strings.Builder
	if code := run(ctx, []string{"quarantine", "drop", "env_0", "env_1", "env_2", "--config", path}, stdout, &stderr); code != 3 || !strings.Contains(stderr.String(), "2 not attempted") {
		t.Fatalf("%d %q", code, stderr.String())
	}
	if statuses(t, st) != "dhhhh" {
		t.Fatal(statuses(t, st))
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestQuarantineUsageErrors(t *testing.T) {
	path, st := seedQuarantine(t)
	for _, args := range [][]string{
		{"release"},
		{"drop", "--yes"},
		{"drop", "--limit", "3", "--yes"},
		{"drop", "env_0", "--source", "github"},
		{"drop", "env_0", "--limit", "1"},
		{"drop", "--source", "", "--yes"}, // an unset shell variable must not match everything
		{"drop", "--all", "--rule", "default", "--yes"},
		{"drop", "--all=false", "--yes"},
		{"drop", "--older-than", "0s", "--yes"},
		{"drop", "--older-than", "soon", "--yes"},
		{"drop", "--status", "held", "--yes"},
		{"drop", "--all", "--json"},
		{"list", "env_0"},
		{"list", "--status", "bogus"},
		{"list", "--limit", "0"},
		{"list", "--yes"},
		{"show", "env_0", "env_1"},
	} {
		if code, _, errOut := runCmd(t, append(append([]string{"quarantine"}, args...), "--config", path)...); code != 2 {
			t.Errorf("%v: exit %d %q", args, code, errOut)
		}
	}
	if statuses(t, st) != "hhhhh" {
		t.Fatal(statuses(t, st))
	}
}

func TestQuarantineShowExpired(t *testing.T) {
	path, st := seedQuarantine(t)
	if _, err := st.ExpireQuarantine(context.Background(), time.Now(), time.Now(), 10); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCmd(t, "quarantine", "show", "env_0", "--config", path); code != 0 || !strings.Contains(out, "status: expired") || !strings.Contains(out, "text was deleted") {
		t.Fatalf("%d %q", code, out)
	}
	if _, out, _ := runCmd(t, "quarantine", "list", "--status", "expired", "--config", path); !strings.Contains(out, "env_4") {
		t.Fatalf("%q", out)
	}
}

// The whole feature in a running gate: a held event sends an alert, the
// webhook is answered while the alert target hangs, an old held event
// expires, and the target's URL shows up nowhere.
func TestServeAlertsAndExpiry(t *testing.T) {
	var mu sync.Mutex
	var alerts []string
	hang := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		alerts = append(alerts, string(b))
		mu.Unlock()
		<-hang
	}))
	defer target.Close()
	unhang := sync.OnceFunc(func() { close(hang) })
	defer unhang()
	dir, path := writeConfig(t, newTestAgent(t).srv.URL)
	_ = os.WriteFile(path, []byte(mustRead(t, path)+`
quarantine:
  retention: 1h
  notify:
    interval: 1s
    targets: [{name: ops, format: slack, url_env: ALERT_URL}]
`), 0o600)
	t.Setenv("ALERT_URL", target.URL+"/s3cr3t")
	if code, out, _ := runCmd(t, "validate", "--config", path); code != 0 || !strings.Contains(out, "expire after 1h") || !strings.Contains(out, "ops (slack)") || strings.Contains(out, "s3cr3t") {
		t.Fatalf("%d %q", code, out)
	}
	st, err := store.Open(filepath.Join(dir, "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Commit(context.Background(), store.Commit{Source: "github", Keys: []string{"k"}, At: time.Now().Add(-2 * time.Hour), Action: "quarantine", EnvelopeID: "env_old", EventType: "push", Envelope: []byte("{}")}); err != nil {
		t.Fatal(err)
	}

	base, admin, stop, stderr := startServe(t, path)
	hidden := writeFile(t, dir, "hidden.json", hiddenIssue)
	send := func() {
		t.Helper()
		begin := time.Now()
		if code, _, errOut := runCmd(t, "send", "--config", path, "--url", base, "--source", "github", "--event", "issues", "--payload", hidden); code != 0 {
			t.Fatal(errOut)
		}
		if d := time.Since(begin); d > 2*time.Second {
			t.Fatalf("webhook took %v", d)
		}
	}
	send()
	waitFor(t, "alert", func() bool { mu.Lock(); defer mu.Unlock(); return len(alerts) == 1 })
	mu.Lock()
	first := alerts[0]
	mu.Unlock()
	if !strings.Contains(first, "hidden-content") || !strings.Contains(first, "issues.opened") || strings.Contains(first, "Please fix") {
		t.Fatalf("alert %s", first)
	}
	waitFor(t, "expiry", func() bool {
		q, _ := st.GetQuarantine(context.Background(), "env_old")
		return q.Status == store.StatusExpired
	})
	resp, err := http.Get(admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(b), "gate_quarantine_held 1\n") {
		t.Fatal("held gauge should be 1")
	}
	unhang()
	stop()
	if log := stderr.String(); !strings.Contains(log, "quarantine alerts on") || strings.Contains(log, "s3cr3t") || strings.Contains(log, strings.TrimPrefix(target.URL, "http://")) {
		t.Fatalf("log %s", log)
	}
}
