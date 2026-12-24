package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const serverConfig = `
server: {max_body_bytes: 5000, admin_token_env: UNSET_TOKEN}
deliver: {url: "http://localhost:3000/events", secret_env: UNSET_DELIVERY}
ui: {enabled: true}
sanitize: {links: defang}
sources:
  - id: main
    kind: github
    secret_env: UNSET_WEBHOOK
    sanitize: {images: remove}
    github: {trusted_users: {robot: member}}
  - id: desk
    kind: generic
    secret_env: UNSET_DESK
    signature: {header: X-Sig}
policy:
  rules: [{name: all, action: drop}]
`

func TestParseCheckNeedsNoSecrets(t *testing.T) {
	c, err := ParseCheck([]byte(serverConfig), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Sources) != 1 {
		t.Fatalf("only the github source should be kept: %+v", c.Sources)
	}
	s := c.Sources[0]
	if s.ID != "main" || len(s.Secrets) != 0 || s.GitHub.TrustedUsers["robot"] != "member" {
		t.Fatalf("source wrong: %+v", s)
	}
	if s.Sanitize.Links != "defang" || s.Sanitize.Images != "remove" {
		t.Fatalf("sanitize not applied: %+v", s.Sanitize)
	}
	if c.Server.MaxBodyBytes != 5000 || c.UI.Enabled || c.Policy.Rules[0].Name != "all" {
		t.Fatalf("wrong parts kept: %+v", c)
	}
	if c.Deliver.URL != "" || len(c.Deliver.Keys) != 0 || s.DeliverURL != "" {
		t.Fatalf("delivery placeholder leaked: %+v", c.Deliver)
	}
}

func TestParseCheckMinimalHoldsEverything(t *testing.T) {
	c, err := ParseCheck([]byte("sanitize: {links: remove}\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Sources[0].ID != DefaultCheckSource || c.Policy.Default != "quarantine" || len(c.Policy.Rules) != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestParseCheckErrors(t *testing.T) {
	two := "sources: [{id: a, kind: github}, {id: b, kind: github}]\n"
	for _, tc := range []struct{ name, yaml, source, want string }{
		{"empty", "", "", "invalid YAML"},
		{"typo", "polcy: {}\n", "", "polcy"},
		{"ambiguous", two, "", "--source"},
		{"unknown source", two, "c", `no github source "c"`},
		{"generic source", serverConfig, "desk", `no github source "desk"`},
		{"unknown destination", "destinations: {t: {url: 'http://t'}}\npolicy: {rules: [{name: r, action: deliver, to: other}]}\n", "", `no destination "other"`},
		{"bad action", "policy: {default: allow}\n", "", "policy.default"},
		{"bad trust", "sources: [{id: a, kind: github, github: {trusted_users: {x: boss}}}]\n", "", "trust level"},
	} {
		if _, err := ParseCheck([]byte(tc.yaml), tc.source); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
	if c, err := ParseCheck([]byte(two), "b"); err != nil || c.Sources[0].ID != "b" {
		t.Errorf("--source should pick one: %v", err)
	}
}

func TestLoadCheck(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gate.yaml")
	if _, err := LoadCheck(p, ""); err == nil {
		t.Fatal("missing file must fail")
	}
	if err := os.WriteFile(p, []byte("nope: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheck(p, ""); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("error should name the file: %v", err)
	}
	if err := os.WriteFile(p, []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadCheck(p, "main"); err != nil || c.Path != p {
		t.Fatalf("%v", err)
	}
}

// A gate in the middle of a secret rotation shares its config with
// gate check, which needs neither secret.
func TestParseCheckDuringRotation(t *testing.T) {
	c, err := ParseCheck([]byte("sources:\n  - {id: main, kind: github, secret_env: NEW, previous_secret_env: OLD}\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Sources[0].Secrets) != 0 {
		t.Fatal("gate check must not read secrets")
	}
}

func TestParseCheckAcceptsDestinations(t *testing.T) {
	c, err := ParseCheck([]byte("destinations: {t: {url: 'http://t', secret_env: UNSET, previous_secret_env: UNSET2}}\npolicy: {rules: [{name: r, action: deliver, to: t}]}\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Destinations != nil || c.Policy.Rules[0].To != "t" {
		t.Fatalf("%+v", c)
	}
}
