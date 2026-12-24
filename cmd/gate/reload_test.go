package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/armanfatemi/inbound-gate/internal/config"
)

const reloadToken = "reload-admin-token"

// reloadConfig is a config with every secret in a file, except for the admin
// token. rules is the policy.
func reloadConfig(dir, agent, rules, extra string) string {
	return `
server: {listen: "127.0.0.1:0", admin_listen: "127.0.0.1:0", admin_token_env: RELOAD_TOKEN}
storage: {path: "` + filepath.Join(dir, "gate.db") + `"}
deliver: {url: "` + agent + `", secret_file: "` + filepath.Join(dir, "deliver.key") + `"}
sources:
  - {id: github, kind: github, secret_file: "` + filepath.Join(dir, "github.key") + `"}
policy: {default: quarantine, rules: [` + rules + `]}
` + extra
}

const deliverAll = `{name: all, action: deliver}`

func startReloadable(t *testing.T, agent string) (dir, path, base, admin string, stderr *syncBuffer) {
	t.Helper()
	t.Setenv("RELOAD_TOKEN", reloadToken)
	dir = t.TempDir()
	writeFile(t, dir, "deliver.key", "dsec")
	writeFile(t, dir, "github.key", "whsec")
	path = writeFile(t, dir, "gate.yaml", reloadConfig(dir, agent, deliverAll, ""))
	base, admin, _, stderr = startServe(t, path)
	return dir, path, base, admin, stderr
}

func reload(t *testing.T, admin, token string) (int, reloadResult) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, admin+"/admin/reload", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var res reloadResult
	_ = json.NewDecoder(resp.Body).Decode(&res)
	return resp.StatusCode, res
}

func mustReload(t *testing.T, admin string) {
	t.Helper()
	if code, res := reload(t, admin, reloadToken); code != 200 || res.Status != "success" {
		t.Fatalf("%d %+v", code, res)
	}
}

func metric(t *testing.T, admin, line string) string {
	t.Helper()
	resp, err := http.Get(admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, line+" "); ok {
			return v
		}
	}
	return ""
}

// send posts an issue signed with the secret in the config at path.
func send(t *testing.T, path, base, payload string) int {
	t.Helper()
	p := writeFile(t, t.TempDir(), "p.json", payload)
	_, out, errOut := runCmd(t, "send", "--config", path, "--url", base, "--source", "github", "--event", "issues", "--payload", p)
	for code, s := range map[int]string{202: "202", 401: "401"} {
		if strings.Contains(out+errOut, s) {
			return code
		}
	}
	t.Fatalf("send: %q %q", out, errOut)
	return 0
}

func TestReloadOverTheAdminAPI(t *testing.T) {
	agent := newTestAgent(t)
	dir, path, base, admin, stderr := startReloadable(t, agent.srv.URL)

	if code, _ := reload(t, admin, ""); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := reload(t, admin, "wrong"); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, res := reload(t, admin, reloadToken); code != 200 || res.Status != "unchanged" {
		t.Fatalf("%d %+v", code, res)
	}
	if !strings.Contains(stderr.String(), "nothing changed") {
		t.Fatal("no warning that nothing changed")
	}

	// A new webhook secret in the same file.
	writeFile(t, dir, "github.key", "whsec-2")
	if code := send(t, path, base, plainIssue); code != 401 {
		t.Fatalf("the new secret works before the reload: %d", code)
	}
	mustReload(t, admin)
	if code := send(t, path, base, plainIssue); code != 202 {
		t.Fatalf("the new secret does not work: %d", code)
	}
	waitFor(t, "delivery", func() bool { return agent.count() == 1 })

	// Several problems, and a secret nearby: all are named, none leaks.
	good := mustRead(t, path)
	writeFile(t, dir, "github.key", "whsec-3-unused")
	writeFile(t, dir, "gate.yaml", strings.Replace(reloadConfig(dir, agent.srv.URL, `{name: r, action: deliver, when: "nonsense =="}`, ""),
		`listen: "127.0.0.1:0"`, `listen: "127.0.0.1:1"`, 1))
	code, res := reload(t, admin, reloadToken)
	if code != 422 || res.Status != "failed" || len(res.Problems) != 2 || res.Hash != config.Fingerprint([]byte(mustRead(t, path))) {
		t.Fatalf("%d %+v", code, res)
	}
	for _, p := range res.Problems {
		if !strings.Contains(p, "server.listen") && !strings.Contains(p, "policy.rules[0]") {
			t.Errorf("problem %q", p)
		}
	}
	writeFile(t, dir, "gate.yaml", "sources: [")
	if code, _ := reload(t, admin, reloadToken); code != 422 {
		t.Fatal(code)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if code, _ := reload(t, admin, reloadToken); code != 422 {
		t.Fatal(code)
	}
	if n, ok := metric(t, admin, `gate_config_reloads_total{result="failed"}`), metric(t, admin, `gate_config_reloads_total{result="success"}`); n != "3" || ok != "1" {
		t.Fatalf("failed %q success %q", n, ok)
	}
	if v := metric(t, admin, "gate_config_last_load_success_timestamp_seconds"); v == "" || v == "0" {
		t.Fatalf("timestamp %q", v)
	}
	// Still running on the last good config, second secret included.
	writeFile(t, dir, "gate.yaml", good)
	writeFile(t, dir, "github.key", "whsec-2")
	if code := send(t, path, base, hiddenIssue); code != 202 {
		t.Fatal(code)
	}
	for _, secret := range []string{"whsec", "dsec", reloadToken} {
		if strings.Contains(stderr.String(), secret) {
			t.Errorf("%q is in the log:\n%s", secret, stderr.String())
		}
	}
}

func TestReloadNeedsAnAdminToken(t *testing.T) {
	_, path := writeConfig(t, "http://127.0.0.1:1")
	_, admin, _, _ := startServe(t, path)
	if code, _ := reload(t, admin, ""); code != 404 {
		t.Fatalf("%d", code)
	}
}

func TestReloadOnSIGHUP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("there is no SIGHUP")
	}
	agent := newTestAgent(t)
	dir, _, _, admin, stderr := startReloadable(t, agent.srv.URL)
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	hup := func(result string) {
		t.Helper()
		if err := self.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		waitFor(t, result, func() bool { return metric(t, admin, `gate_config_reloads_total{result="`+result+`"}`) == "1" })
	}
	writeFile(t, dir, "gate.yaml", reloadConfig(dir, agent.srv.URL, "", ""))
	hup("success")
	writeFile(t, dir, "gate.yaml", "{")
	hup("failed")
	if !strings.Contains(stderr.String(), "by=SIGHUP") {
		t.Fatal(stderr.String())
	}
}

// Alerts, the UI's config view and its list of sources follow a reload, and
// a reload is not an event.
func TestReloadReachesAlertsAndUI(t *testing.T) {
	var oldHits, newHits atomic.Int32
	target := func(n *atomic.Int32) string {
		s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
		t.Cleanup(s.Close)
		return s.URL
	}
	t.Setenv("RELOAD_TOKEN", reloadToken)
	dir := t.TempDir()
	writeFile(t, dir, "deliver.key", "dsec")
	writeFile(t, dir, "github.key", "whsec")
	hook := writeFile(t, dir, "hook", target(&oldHits))
	const uiOn = "ui: {enabled: true}\n"
	notify := uiOn + `quarantine: {notify: {interval: 1s, targets: [{name: ops, format: slack, url_file: "` + hook + `"}]}}` + "\n"
	path := writeFile(t, dir, "gate.yaml", reloadConfig(dir, "http://127.0.0.1:1", "", uiOn)) // no alerts yet
	base, admin, _, _ := startServe(t, path)

	uiGet := func(route string) string {
		req, _ := http.NewRequest(http.MethodGet, admin+"/ui/api/v1/"+route, nil)
		req.Header.Set("Authorization", "Bearer "+reloadToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	writeFile(t, dir, "gate.yaml", reloadConfig(dir, "http://127.0.0.1:1", "", notify))
	mustReload(t, admin)
	send(t, path, base, plainIssue)
	// Counted by the notifier that is about to be replaced: it still sends it.
	writeFile(t, dir, "hook", target(&newHits))
	mustReload(t, admin)
	waitFor(t, "the alert already counted", func() bool { return oldHits.Load() == 1 })

	writeFile(t, dir, "gate.yaml", strings.Replace(reloadConfig(dir, "http://127.0.0.1:1", "", notify), "id: github,", "id: renamed,", 1))
	mustReload(t, admin)
	if v := uiGet("config"); !strings.Contains(v, `"id":"renamed"`) || !strings.Contains(v, config.Fingerprint([]byte(mustRead(t, path)))) || !strings.Contains(v, `"loaded_at"`) {
		t.Fatalf("config view: %s", v)
	}
	p := writeFile(t, dir, "p.json", hiddenIssue)
	if code, _, errOut := runCmd(t, "send", "--config", path, "--url", base, "--source", "renamed", "--event", "issues", "--payload", p); code != 0 {
		t.Fatal(errOut)
	}
	waitFor(t, "an alert at the new target", func() bool { return newHits.Load() == 1 })
	waitFor(t, "the event under its new source", func() bool { return strings.Contains(uiGet("events"), `"renamed"`) })
	if ev := uiGet("events"); strings.Contains(ev, "reload") || oldHits.Load() != 1 {
		t.Fatalf("old target %d, events %s", oldHits.Load(), ev)
	}

	// Many reloads, each replacing the notifier, leave nothing running.
	http.DefaultClient.CloseIdleConnections()
	before := runtime.NumGoroutine()
	for i := range 60 {
		writeFile(t, dir, "gate.yaml", strings.Replace(mustRead(t, path), "interval: "+[]string{"1s", "2s"}[i%2], "interval: "+[]string{"2s", "1s"}[i%2], 1))
		mustReload(t, admin)
	}
	waitFor(t, "goroutines to end", func() bool {
		http.DefaultClient.CloseIdleConnections()
		return runtime.NumGoroutine() <= before+2
	})
}
