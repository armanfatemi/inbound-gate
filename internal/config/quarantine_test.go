package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseQuarantine(t *testing.T, block string, vars map[string]string) (*Config, error) {
	t.Helper()
	return Parse([]byte(minimal+"\n"+block), func(k string) string {
		if v, ok := vars[k]; ok {
			return v
		}
		return baseEnv(k)
	})
}

func TestQuarantineIsOffByDefault(t *testing.T) {
	c, err := parseQuarantine(t, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Quarantine.Retention != 0 || len(c.Quarantine.Notify.Targets) != 0 {
		t.Fatalf("an upgrade must not delete or send anything: %+v", c.Quarantine)
	}
}

func TestQuarantineConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(file, []byte("http://alerts.example/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := parseQuarantine(t, `
quarantine:
  retention: 720h
  notify:
    targets:
      - {name: ops, format: slack, url_env: SLACK}
      - {name: pager, format: json, url_file: `+file+`, secret_env: ALERT}
`, map[string]string{"SLACK": " https://hooks.example/services/x\n", "ALERT": "k"})
	if err != nil {
		t.Fatal(err)
	}
	q := c.Quarantine
	if q.Retention.D() != 720*time.Hour || q.Notify.Interval.D() != time.Minute {
		t.Fatalf("%+v", q)
	}
	if q.Notify.Targets[0].URL != "https://hooks.example/services/x" || q.Notify.Targets[1].URL != "http://alerts.example/x" || string(q.Notify.Targets[1].Key) != "k" {
		t.Fatalf("%+v", q.Notify.Targets)
	}
}

func TestQuarantineProblems(t *testing.T) {
	const secretURL = "https://hooks.example/s3cr3t"
	vars := map[string]string{"U": secretURL, "BAD": "hooks.example/s3cr3t", "WORSE": "http://%zz/s3cr3t", "SAME": "outsecret"}
	for block, want := range map[string]string{
		"retention: 10s":                         "retention must be at least 1m",
		"retention: -1h":                         "retention must be at least 1m",
		"notify: {interval: 5ms}":                "interval must be at least 1s",
		"{name: Ops, format: slack, url_env: U}": "name must be lowercase",
		"{name: a, format: slack, url_env: U}, {name: a, format: slack, url_env: U}": "duplicate name",
		"{name: a, format: teams, url_env: U}":                                       "format must be json or slack",
		"{name: a, format: slack}":                                                   "set url_env or url_file",
		"{name: a, format: slack, url_env: U, url_file: f}":                          "url_env or url_file, not both",
		"{name: a, format: slack, url_env: NOPE}":                                    "NOPE is empty or unset",
		"{name: a, format: slack, url_file: /does/not/exist}":                        "url_file:",
		"{name: a, format: slack, url_env: BAD}":                                     "not an http:// or https:// URL",
		"{name: a, format: slack, url_env: WORSE}":                                   "not an http:// or https:// URL",
		"{name: a, format: slack, url_env: '" + secretURL + "'}":                     "not the URL itself",
		"{name: a, format: slack, url_file: '" + secretURL + "'}":                    "not the URL itself",
		"{name: a, format: slack, url: '" + secretURL + "'}":                         "field url not found",
		"{name: a, format: slack, url_env: U, secret_env: U}":                        "not signed",
		"{name: a, format: json, url_env: U}":                                        "set secret_env or secret_file",
		"{name: a, format: json, url_env: U, secret_env: NOPE}":                      "NOPE is empty or unset",
		"{name: a, format: json, url_env: U, secret_env: SAME}":                      "different secret from deliver's",
	} {
		if strings.HasPrefix(block, "{") {
			block = "notify: {targets: [" + block + "]}"
		}
		_, err := parseQuarantine(t, "quarantine:\n  "+block+"\n", vars)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", block, err, want)
		} else if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: error shows the URL: %v", block, err)
		}
	}
}

// Whoever receives alerts must not be able to sign envelopes for any agent,
// not just for the default one.
func TestAlertSecretIsNotADestinationSecret(t *testing.T) {
	vars := map[string]string{"U": "https://alerts.example/x", "D": "agent-new", "DOLD": "agent-old", "OWN": "alerts-only"}
	for secret, ok := range map[string]bool{"D": false, "DOLD": false, "OWN": true} {
		_, err := parseQuarantine(t, `
destinations:
  maintainer: {url: "http://m.example/", secret_env: D, previous_secret_env: DOLD}
quarantine: {notify: {targets: [{name: a, format: json, url_env: U, secret_env: `+secret+`}]}}
`, vars)
		if ok && err != nil {
			t.Errorf("%s: %v", secret, err)
		}
		if !ok && (err == nil || !strings.Contains(err.Error(), `destination "maintainer"`)) {
			t.Errorf("%s: got %v", secret, err)
		}
	}
}
