package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustParse(t *testing.T, y string) *Config {
	t.Helper()
	c, err := Parse([]byte(y), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNeedsRestart(t *testing.T) {
	base := minimal + "policy: {default: drop}\n"
	for extra, want := range map[string]string{
		"":                                    "",
		"server: {max_body_bytes: 5}\n":       "",
		"storage: {dedupe_window: 5h}\n":      "",
		"quarantine: {retention: 5h}\n":       "",
		"server: {listen: ':1'}\n":            "server.listen",
		"server: {admin_listen: 'x:1'}\n":     "server.admin_listen",
		"server: {admin_token_env: TOK}\n":    "server.admin_token_env",
		"storage: {path: other.db}\n":         "storage.path",
		"audit: {include_content: true}\n":    "audit",
		"audit: {stdout: false}\n":            "audit",
		"audit: {stdout: true}\n":             "", // the default, spelled out
		"ui: {enabled: true}\n":               "ui",
		"ui: {store_content: false}\n":        "ui",
		"ui: {retention: 168h}\nserver: {}\n": "",
	} {
		got := NeedsRestart(mustParse(t, base), mustParse(t, base+extra))
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], want+" changed")) {
			t.Errorf("%q: got %q, want %q", extra, got, want)
		}
		if strings.Contains(strings.Join(got, ""), "admintoken") {
			t.Error("the admin token is in a message")
		}
	}
}

func TestSame(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(key, "one")
	y := minimal + "  - {id: f, kind: github, secret_file: '" + key + "', sanitize: {links: defang}}\n"
	a := mustParse(t, y)
	if !Same(a, mustParse(t, "# a comment\n\n"+y)) {
		t.Error("a comment is not a change")
	}
	if Same(a, mustParse(t, strings.Replace(y, "defang", "remove", 1))) {
		t.Error("a source's sanitize override is a change")
	}
	write(key, "two")
	if Same(a, mustParse(t, y)) {
		t.Error("a new secret in the same file is a change")
	}
}

func TestLoadRecordsWhatItRead(t *testing.T) {
	t.Setenv("X", "x")
	p := filepath.Join(t.TempDir(), "g.yaml")
	raw := []byte("deliver: {url: 'http://a', secret_env: X}\nsources: [{id: s, kind: github, secret_env: X}]\n")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || c.Path != p || c.Hash != Fingerprint(raw) || len(c.Hash) != 12 || c.LoadedAt.IsZero() {
		t.Fatalf("%+v %v", c, err)
	}
	if got := Problems(errors.New("plain")); len(got) != 1 || got[0] != "plain" {
		t.Fatal(got)
	}
}

// Without this, a delivery secret could not be rotated by a reload: the
// environment of a running process is fixed.
func TestPreviousDeliverySecretFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "old")
	if err := os.WriteFile(p, []byte("fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	y := strings.Replace(minimal, "deliver:", "deliver:\n  previous_secret_file: '"+p+"'", 1)
	c := mustParse(t, y+"destinations:\n  d: {url: 'http://d', secret_env: TOK, previous_secret_file: '"+p+"'}\n")
	for name, keys := range map[string][][]byte{"deliver": c.Deliver.Keys, "destination": c.Destinations["d"].Keys} {
		if len(keys) != 2 || string(keys[1]) != "fromfile" {
			t.Errorf("%s: %q", name, keys)
		}
	}
	_, err := Parse([]byte(strings.Replace(y, "deliver:", "deliver:\n  previous_secret_env: OLD", 1)), baseEnv)
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatal(err)
	}
}
