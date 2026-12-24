package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/store"
)

func splitConfig(t *testing.T, defaultURL, triageURL string) (dir, path string) {
	t.Helper()
	dir, path = writeConfig(t, defaultURL)
	t.Setenv("TRIAGE_SECRET", "triage-secret")
	text := strings.NewReplacer(
		"\nsources:\n", "\ndestinations:\n  triage: {url: \""+triageURL+"\", secret_env: TRIAGE_SECRET}\n  helper: {url: \"http://u:hunter2@helper.test/?k=hunter3\"}\n\nsources:\n",
		"\"issue_comment.created\"]\n      action: deliver\n", "\"issue_comment.created\"]\n      action: deliver\n      to: triage\n",
	).Replace(mustRead(t, path))
	if !strings.Contains(text, "to: triage") {
		t.Fatal("starter config changed; adjust this test")
	}
	return dir, writeFile(t, dir, "gate.yaml", text)
}

func TestValidateAndTestShowDestinations(t *testing.T) {
	dir, path := splitConfig(t, "http://localhost:3000/events", "http://triage.test/in")
	code, out, errOut := runCmd(t, "validate", "--config", path)
	if code != 0 {
		t.Fatal(errOut)
	}
	for _, want := range []string{"http://triage.test/in (own signing secret)", "SHARES a signing secret with default", "-> triage"} {
		if !strings.Contains(out, want) {
			t.Errorf("validate lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "hunter") {
		t.Errorf("validate shows URL credentials:\n%s", out)
	}
	plain := writeFile(t, dir, "p.json", plainIssue)
	for assoc, want := range map[string]string{"NONE": "triage (http://triage.test/in)", "OWNER": "default (http://localhost:3000/events)"} {
		body := writeFile(t, dir, "b.json", strings.Replace(mustRead(t, plain), `"NONE"`, `"`+assoc+`"`, 1))
		if code, out, errOut := runCmd(t, "test", "--config", path, "--source", "github", "--event", "issues", "--payload", body); code != 0 || !strings.Contains(out, want) {
			t.Errorf("test: want %q in %s%s", want, out, errOut)
		}
	}
}

// A held event is released to another destination, whose agent has its own
// secret, across a restart that removes and restores that destination.
func TestReleaseToDestination(t *testing.T) {
	def, triage := newTestAgent(t), newTestAgent(t) // both accept only "dsec"
	dir, path := splitConfig(t, def.srv.URL, triage.srv.URL)
	hidden := writeFile(t, dir, "hidden.json", hiddenIssue)
	base, _, stop, stderr := startServe(t, path)
	if code, _, errOut := runCmd(t, "send", "--config", path, "--url", base, "--source", "github", "--event", "issues", "--payload", hidden); code != 0 {
		t.Fatal(errOut)
	}
	_, out, _ := runCmd(t, "quarantine", "list", "--config", path)
	id := regexp.MustCompile(`env_[0-9A-Z]{26}`).FindString(out)
	if code, _, errOut := runCmd(t, "quarantine", "release", id, "--to", "nope", "--config", path); code != 1 || !strings.Contains(errOut, "nope") {
		t.Fatalf("%d %q", code, errOut)
	}
	if code, _, _ := runCmd(t, "quarantine", "drop", id, "--to", "triage", "--config", path); code != 2 {
		t.Fatal("--to with drop is a usage error")
	}
	if code, _, errOut := runCmd(t, "quarantine", "release", "--to", "triage", id, "--config", path); code != 0 {
		t.Fatal(errOut)
	}
	// The agent expects another secret than triage's, so it refuses the
	// signature: proof that the default key was not used.
	waitFor(t, "refused delivery", func() bool {
		_, out, _ := runCmd(t, "quarantine", "show", id, "--config", path)
		return strings.Contains(out, "HTTP 401") && strings.Contains(out, "destination: triage")
	})
	if !strings.Contains(stderr.String(), "shares its signing secret") {
		t.Error("no warning about helper's shared secret")
	}
	stop()

	// Fix the secret and restart: a plain release goes back to triage.
	t.Setenv("TRIAGE_SECRET", "dsec")
	_, _, _, _ = startServe(t, path)
	if code, _, errOut := runCmd(t, "quarantine", "release", id, "--config", filepath.Join(dir, "gate.yaml")); code != 0 {
		t.Fatal(errOut)
	}
	waitFor(t, "delivery to triage", func() bool { return triage.count() == 1 })
	if def.count() != 0 {
		t.Fatal("the default agent got it")
	}
}

func TestBulkReleaseDestinations(t *testing.T) {
	path, st := seedQuarantine(t)
	t.Setenv("TRIAGE_SECRET", "triage-secret")
	base := mustRead(t, path)
	writeFile(t, filepath.Dir(path), "gate.yaml", base+"\ndestinations: {triage: {url: \"http://triage.test/\", secret_env: TRIAGE_SECRET}}\n")
	// env_5 failed at triage, env_6 at a destination that is gone since.
	for id, dest := range map[string]string{"env_5": "triage", "env_6": "gone"} {
		c := store.Commit{Source: "github", Keys: []string{id}, At: time.Now(), Action: "deliver", EnvelopeID: id, Destination: dest, Envelope: []byte(`{"policy":{"rule":"outside"}}`)}
		if err := st.Commit(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		if err := st.FailToQuarantine(t.Context(), id, "issues.opened", "delivery_failed: HTTP 500", c.Envelope, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	queued := func(l store.Lane) (ids string) {
		due, err := st.Due(t.Context(), l, time.Now().Add(time.Second), 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range due {
			ids += it.EnvelopeID[4:]
		}
		return ids
	}
	q := func(args string) (int, string, string) {
		return runCmd(t, append([]string{"quarantine", "--config", path}, strings.Fields(args)...)...)
	}

	if _, out, _ := q("list --rule outside"); !strings.Contains(out, "DESTINATION") || !strings.Contains(out, "triage") || !strings.Contains(out, "gone") {
		t.Fatal(out)
	}
	if _, out, _ := q("list --json --rule outside"); !strings.Contains(out, `"destination": "triage"`) {
		t.Fatal(out)
	}
	for _, args := range []string{"release --all --to nope --yes", "release env_0 --to nope"} {
		if code, _, errOut := q(args); code != 1 || !strings.Contains(errOut, `no destination "nope"`) {
			t.Fatalf("%s: %d %q", args, code, errOut)
		}
	}
	for _, args := range []string{"drop --all --to triage", "release env_0 --to="} {
		if code, _, _ := q(args); code != 2 {
			t.Fatalf("%s: %d", args, code)
		}
	}
	if code, out, _ := q("release --rule hidden-content --to triage"); code != 0 || !strings.Contains(out, "Would release 2 events to triage") || queued(store.Lane{Destination: "triage"}) != "" {
		t.Fatal(code, out)
	}
	// Each goes back where it was bound for; one has nowhere to go.
	code, out, errOut := q("release --rule outside --yes")
	if code != 3 || !strings.Contains(out, "Released env_5 to triage") || !strings.Contains(errOut, `"gone" is not in destinations`) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if code, _, errOut := q("release --rule outside --to triage --yes"); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := q("release --rule hidden-content --to triage --yes"); code != 0 {
		t.Fatal(errOut)
	}
	if got := queued(store.Lane{Destination: "triage"}); got != "5604" {
		t.Fatalf("queued %q", got)
	}
}

// What the agent answers while the gate stops belongs in the history.
func TestHistoryRecordsDeliveryDuringShutdown(t *testing.T) {
	arrived := make(chan struct{})
	agent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(arrived)
		time.Sleep(300 * time.Millisecond)
	}))
	defer agent.Close()
	dir, path := writeConfig(t, agent.URL)
	writeFile(t, dir, "gate.yaml", mustRead(t, path)+"\nui:\n  enabled: true\n")
	base, _, stop, _ := startServe(t, path)
	plain := writeFile(t, dir, "plain.json", plainIssue)
	if code, _, errOut := runCmd(t, "send", "--config", path, "--url", base, "--source", "github", "--event", "issues", "--payload", plain); code != 0 {
		t.Fatal(errOut)
	}
	<-arrived
	stop()
	st, err := store.Open(filepath.Join(dir, "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var status string
	if err := st.DB().QueryRow(`SELECT status FROM ui_events`).Scan(&status); err != nil || status != "delivered" {
		t.Fatalf("history says %q (%v)", status, err)
	}
}

func TestStartUpDoesNotShowURLCredentials(t *testing.T) {
	_, path := writeConfig(t, "http://user:hunter2@agent.example/?token=hunter3")
	_, _, stop, stderr := startServe(t, path)
	stop()
	_, out, _ := runCmd(t, "validate", "--config", path)
	for _, text := range []string{stderr.String(), out} {
		if strings.Contains(text, "hunter") || !strings.Contains(text, "agent.example") {
			t.Errorf("shows URL credentials:\n%s", text)
		}
	}
}

func TestCheckReportsTheDestination(t *testing.T) {
	dir := t.TempDir()
	cfg := writeFile(t, dir, "gate.yaml", `
destinations: {maintainer: {url: "http://m.test/", secret_env: NOT_SET_HERE}}
policy:
  rules:
    - {name: maintainers, when: 'trust_at_least(min_trust, "collaborator")', action: deliver, to: maintainer}
    - {name: outside, when: 'event.type == "issues.opened"', action: deliver}
`)
	for assoc, want := range map[string]string{"OWNER": "maintainer", "NONE": "default"} {
		ev := writeFile(t, dir, "e.json", strings.Replace(plainIssue, `"NONE"`, `"`+assoc+`"`, 1))
		code, out, errOut := runCmd(t, "check", "--config", cfg, "--event-name", "issues", "--event-path", ev, "--envelope", filepath.Join(dir, "env.json"), "--summary", filepath.Join(dir, "sum"))
		if code != 0 || !strings.Contains(out, "\ndestination="+want+"\n") {
			t.Errorf("%s: %d %s%s", assoc, code, out, errOut)
		}
		if !strings.Contains(mustRead(t, filepath.Join(dir, "sum")), "<td>"+want+"</td>") {
			t.Error("summary lacks the destination")
		}
	}
	ev := writeFile(t, dir, "e.json", strings.Replace(plainIssue, "opened", "closed", 1))
	if code, out, _ := runCmd(t, "check", "--config", cfg, "--event-name", "issues", "--event-path", ev, "--envelope", filepath.Join(dir, "env.json")); code != exitNotDelivered || !strings.Contains(out, "\ndestination=\n") {
		t.Errorf("held: %d %s", code, out)
	}
}
