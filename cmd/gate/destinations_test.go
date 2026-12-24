package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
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
