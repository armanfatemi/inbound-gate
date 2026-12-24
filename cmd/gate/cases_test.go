package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exampleDir = "../../examples/github-issue-agent/"

// oneCase is a cases file with a single case on an outsider's plain issue,
// or on the given body.
func oneCase(body, expect string) string {
	return "cases:\n  - name: one\n    source: github\n    event: issues\n    json: '" + body + "'\n    expect: " + expect + "\n"
}

func TestExampleCases(t *testing.T) {
	t.Setenv("GITHUB_WEBHOOK_SECRET", "x")
	t.Setenv("GATE_DELIVERY_SECRET", "y")
	for _, cfg := range []string{"gate.yaml", "gate.compose.yaml"} {
		code, out, errOut := runCmd(t, "test", "--config", exampleDir+cfg, "--cases", exampleDir+"gate-tests.yaml")
		if code != 0 || !strings.Contains(out, "5 cases: 5 passed, 0 failed") {
			t.Errorf("%s: %d\n%s%s", cfg, code, out, errOut)
		}
	}

	// Changes to the policy, the trust and the sanitizer each fail the case
	// that covers them, and only that one.
	original := mustRead(t, exampleDir+"gate.yaml")
	for name, tc := range map[string]struct{ old, new, want string }{
		"policy": {"when: hidden_content", "when: false",
			"FAIL  an HTML comment is removed and the issue held\n        action:\n          got:  deliver\n          want: quarantine\n        rule:\n          got:  outside-issues\n          want: hidden-content\n"},
		"trust": {"secret_env: GITHUB_WEBHOOK_SECRET", "secret_env: GITHUB_WEBHOOK_SECRET\n    github: {trusted_users: {octocat: external}}",
			"min_trust:\n          got:  external\n          want: owner\n"},
		"sanitizer": {"policy:", "sanitize: {html: false}\npolicy:",
			"modifications:\n          got:  none\n          want: html_comments_removed\n"},
	} {
		changed := strings.Replace(original, tc.old, tc.new, 1)
		path := writeFile(t, t.TempDir(), "gate.yaml", changed)
		code, out, errOut := runCmd(t, "test", "--config", path, "--cases", exampleDir+"gate-tests.yaml")
		if changed == original || code != exitCasesFailed || errOut != "" || !strings.Contains(out, tc.want) || !strings.Contains(out, "5 cases: 4 passed, 1 failed") {
			t.Errorf("%s: %d\n%s%s", name, code, out, errOut)
		}
	}
}

func TestCasesExpectations(t *testing.T) {
	dir, path := writeConfig(t, "http://localhost:3000/events")
	cfg := strings.Replace(mustRead(t, path), "  rules:\n", `  rules:
    - {name: to-triage, when: 'event.type == "issues.reopened"', action: deliver, to: triage, redact: [issue.body]}
`, 1) + "\ndestinations:\n  triage: {url: 'http://localhost:3001/'}\n"
	path = writeFile(t, dir, "gate.yaml", cfg)
	reopened := strings.Replace(hiddenIssue, "opened", "reopened", 1)

	for _, tc := range []struct{ name, body, expect, want string }{
		{"everything", reopened, "{action: deliver, rule: to-triage, destination: triage, min_trust: external, redacted: [issue.body], modifications: [html_comments_removed], trust: {issue.title: external, issue.body: external}}", ""},
		{"destination", reopened, "{destination: default}", "destination: got triage, want default"},
		{"redacted more", reopened, "{redacted: []}", "redacted: got issue.body, want none"},
		{"redacted less", plainIssue, "{redacted: [issue.body]}", "redacted: got none, want issue.body"},
		{"kinds are the whole set", hiddenIssue, "{modifications: []}", "modifications: got html_comments_removed, want none"},
		{"no destination when held", hiddenIssue, "{destination: default}", "destination: got none, want default"},
		{"trust", plainIssue, "{trust: {issue.body: owner}}", "trust of issue.body: got external, want owner"},
		{"missing field", plainIssue, "{trust: {issue.bdoy: external}}", "trust of issue.bdoy: got no such field, want external"},
		{"structural changes count", strings.Replace(plainIssue, `"o/r"`, `"o/\u202er"`, 1), "{modifications: [bidi_controls_removed]}", ""},
		{"rejected", "{", "{action: rejected}", ""},
		{"rejected meets nothing else", "{", "{redacted: [], modifications: []}", "redacted: got no decision, want none; modifications: got no decision, want none"},
	} {
		cases := writeFile(t, dir, "cases.yaml", oneCase(tc.body, tc.expect))
		code, out, errOut := runCmd(t, "test", "--config", path, "--cases", cases, "--json")
		var res struct {
			Passed, Failed int
			Cases          []caseResult
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("%s: %v\n%s%s", tc.name, err, out, errOut)
		}
		var got []string
		for _, f := range res.Cases[0].Failures {
			got = append(got, fmt.Sprintf("%s: got %s, want %s", f.Expectation, f.Got, f.Want))
		}
		wantCode, wantPassed := 0, 1
		if tc.want != "" {
			wantCode, wantPassed = exitCasesFailed, 0
		}
		if g := strings.Join(got, "; "); g != tc.want || code != wantCode || res.Passed != wantPassed || res.Failed != 1-wantPassed {
			t.Errorf("%s: %d %+v\ngot  %s\nwant %s", tc.name, code, res, g, tc.want)
		}
	}
	// The database the config names was not even created.
	if _, err := os.Stat(filepath.Join(dir, "gate.db")); !os.IsNotExist(err) {
		t.Errorf("gate.db: %v", err)
	}
}

func TestCasesHeaders(t *testing.T) {
	dir, path := writeConfig(t, "http://localhost:3000/events")
	writeFile(t, dir, "h.txt", "X-GitHub-Event: issues\n")
	for _, headers := range []string{"h.txt", "{X-GitHub-Event: issues}"} {
		cases := writeFile(t, dir, "cases.yaml", strings.Replace(oneCase(plainIssue, "{rule: outside-issues}"), "event: issues", "headers: "+headers, 1))
		if code, out, errOut := runCmd(t, "test", "--config", path, "--cases", cases); code != 0 {
			t.Errorf("%s: %d %s%s", headers, code, out, errOut)
		}
	}
}

// Problems in the file are errors, not failed cases, and nothing runs.
func TestCasesFileProblems(t *testing.T) {
	dir, path := writeConfig(t, "http://localhost:3000/events")
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := writeFile(t, dir, "outside.json", plainIssue)
	if err := os.Symlink(outside, filepath.Join(sub, "link.json")); err != nil {
		t.Skip(err)
	}
	writeFile(t, sub, "big.json", strings.Repeat(" ", 1<<20+1))
	ok := oneCase(plainIssue, "{action: deliver}")

	for name, tc := range map[string]struct {
		file string
		want []string
	}{
		"empty file":      {"", []string{"tests nothing"}},
		"no cases":        {"cases: []", []string{"tests nothing"}},
		"not YAML":        {"cases: [", []string{"yaml:"}},
		"unknown keys":    {strings.Replace(ok, "action:", "acton:", 1) + "    paylod: x\n", []string{"acton", "paylod"}},
		"second document": {ok + "---\n" + ok, []string{"one YAML document"}},
		"null value":      {oneCase(plainIssue, "{action: deliver, rule: }"), []string{`"rule" has no value`}},
		"empty value":     {oneCase(plainIssue, `{action: deliver, rule: ""}`), []string{`"rule" has no value`}},
		"empty alias": {`cases:
  - {name: a, source: github, event: issues, json: "{}", expect: {action: deliver, redacted: [&none ~]}}
  - {name: b, source: github, event: issues, json: "{}", expect: {action: deliver, rule: *none}}
`, []string{"2 problem(s)", "line 2: empty list item", `line 3: "rule" has no value`}},
		"empty case":     {ok + "  -\n", []string{"empty list item"}},
		"header twice":   {strings.Replace(ok, "event: issues", "event: issues\n    headers: {X-Kind: a, x-kind: b}", 1), []string{`"X-Kind" and "x-kind" are the same header`}},
		"no expectation": {oneCase(plainIssue, "{}"), []string{"at least one of"}},
		"all at once": {`cases:
  - {source: nope, json: "{}", expect: {action: delivr, min_trust: admin, trust: {}}}
  - {name: a, source: github, payload: missing.json, expect: {trust: {f: boss}}}
  - {name: a, source: github, event: issues, payload: ../outside.json, json: "{}", headers: nope.txt, expect: {action: drop}}
`, []string{"11 problem(s)", "case 1: name is required", `no source "nope"`, `"delivr"`, `"admin"`, "names no field",
			"need event", `payload: "missing.json"`, `expect.trust[f]: "boss"`, "duplicate name", `headers: "nope.txt"`, "either payload"}},
		"paths": {`cases:
  - {name: up, source: github, event: issues, payload: ../outside.json, expect: {action: drop}}
  - {name: absolute, source: github, event: issues, payload: "` + filepath.ToSlash(outside) + `", expect: {action: drop}}
  - {name: link, source: github, event: issues, payload: link.json, expect: {action: drop}}
  - {name: folder, source: github, event: issues, payload: ., expect: {action: drop}}
  - {name: big, source: github, event: issues, payload: big.json, expect: {action: drop}}
`, []string{"5 problem(s)", `case "up": payload: "../outside.json" is not a path inside`, `case "absolute"`, `case "link"`, "not a regular file", "max_body_bytes"}},
	} {
		cases := writeFile(t, sub, "cases.yaml", tc.file)
		code, out, errOut := runCmd(t, "test", "--config", path, "--cases", cases)
		if code != 1 || out != "" {
			t.Errorf("%s: exit %d, out %q, err %s", name, code, out, errOut)
		}
		for _, want := range tc.want {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s: no %q in\n%s", name, want, errOut)
			}
		}
	}
}

func TestCasesUsage(t *testing.T) {
	dir, path := writeConfig(t, "http://localhost:3000/events")
	cases := writeFile(t, dir, "cases.yaml", oneCase(plainIssue, "{action: deliver}"))
	for _, args := range [][]string{
		{"--cases", cases, "--source", "github"},
		{"--cases", cases, "--expect", "deliver"},
		{"--cases", cases, "--verify"},
		{"--cases", cases, cases},
		{"--cases", ""},
	} {
		if code, out, _ := runCmd(t, append([]string{"test", "--config", path}, args...)...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, %q", args, code, out)
		}
	}
	if code, _, errOut := runCmd(t, "test", "--config", path, "--cases", filepath.Join(dir, "nope.yaml")); code != 1 || !strings.Contains(errOut, "nope.yaml") {
		t.Errorf("missing file: %d %q", code, errOut)
	}
	// As for the other commands, the config needs its secrets.
	t.Setenv("GITHUB_WEBHOOK_SECRET", "")
	if code, _, errOut := runCmd(t, "test", "--config", path, "--cases", cases); code != 1 || !strings.Contains(errOut, "GITHUB_WEBHOOK_SECRET") {
		t.Errorf("unset secret: %d %q", code, errOut)
	}
}

// Text from a payload or the cases file cannot drive the terminal, and two
// values that differ do not look the same.
func TestCasesEscapeOutput(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OUT", "dsec")
	path := writeFile(t, dir, "g.yaml", `
deliver: {url: "http://localhost:3000/", secret_env: OUT}
sources: [{id: tickets, kind: generic, insecure_allow_unsigned: true}]
policy: {rules: [{name: all, action: deliver, redact: ["*"]}]}
`)
	cases := writeFile(t, dir, "cases.yaml", `
cases:
  - name: "bad\e[2Jname\n::error::x"
    source: tickets
    json: '{"a\u001b[31m\u202e": "text"}'
    expect: {redacted: ["a[31m"]}
`)
	code, out, errOut := runCmd(t, "test", "--config", path, "--cases", cases)
	if code != exitCasesFailed || strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "\n::") || !strings.Contains(out, `\x1b`) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	writeFile(t, dir, "cases.yaml", "cases: [{name: \"a\\e[2J\", source: \"\\e[2J\", payload: \"x\\e[2J\", expect: {action: \"\\e[2J\"}}]")
	if code, _, errOut := runCmd(t, "test", "--config", path, "--cases", cases); code != 1 || strings.Contains(errOut, "\x1b") {
		t.Fatalf("%d %q", code, errOut)
	}
}

// Detectors are really called, and a case decided without one says so.
func TestCasesDetectors(t *testing.T) {
	up := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"score": 0.9}`)
	}))
	defer srv.Close()
	dir, path := writeConfig(t, "http://localhost:3000/events")
	path = writeFile(t, dir, "gate.yaml", strings.Replace(mustRead(t, path), "  rules:\n", "  rules:\n    - {name: scored, when: detectors.phrases.score > 0.5, action: drop}\n", 1)+
		"\ndetectors: [{name: phrases, http: {url: '"+srv.URL+"'}}]\n")
	cases := writeFile(t, dir, "cases.yaml", oneCase(plainIssue, "{rule: scored}"))
	if code, out, errOut := runCmd(t, "test", "--config", path, "--cases", cases); code != 0 || strings.Contains(out, "detectors failed") {
		t.Fatalf("%d %s%s", code, out, errOut)
	}
	up = false
	if code, out, errOut := runCmd(t, "test", "--config", path, "--cases", cases); code != exitCasesFailed || !strings.Contains(out, "FAIL  one  (detectors failed: phrases)") {
		t.Fatalf("%d %s%s", code, out, errOut)
	}
	// An interrupted run reports no results.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errOut strings.Builder
	if code := run(ctx, []string{"test", "--config", path, "--cases", cases}, &out, &errOut); code != 1 || out.String() != "" {
		t.Fatalf("%d %s%s", code, out.String(), errOut.String())
	}
}
