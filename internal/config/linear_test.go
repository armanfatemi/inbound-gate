package config

import (
	"strings"
	"testing"
	"time"
)

func TestLinearSource(t *testing.T) {
	const id = "b5ea5f1f-8adc-4f52-b4bd-ab4e84cf51ba"
	parse := func(source, more string) (*Config, error) {
		return Parse([]byte("deliver: {url: \"http://a\", secret_env: X}\n"+more+"sources:\n  - "+source), func(string) string { return "s" })
	}
	c, err := parse(`{id: l, kind: linear, secret_env: X, linear: {trusted_users: {`+id+`: member}, workspace_trust: {`+id+`: contributor}, own_app: [`+id+`, 0123456789abcdef0123456789abcdef]}}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Sources[0]; s.Unmapped != "drop" || s.Linear.Tolerance.D() != time.Minute || s.AcceptedStatus() != 200 {
		t.Fatalf("%+v", s)
	}
	if c, err = parse(`{id: l, kind: linear, secret_env: X, linear: {tolerance: 7h15m}}`, ""); err != nil || c.Sources[0].Linear.Tolerance.D() != 7*time.Hour+15*time.Minute {
		t.Fatalf("%v", err)
	}
	if (&Source{Kind: KindGitHub}).AcceptedStatus() != 202 {
		t.Error("other kinds keep 202")
	}
	for source, want := range map[string]string{
		`{id: l, kind: linear, secret_env: X, linear: {trusted_users: {alice: member}}}`:      `linear.trusted_users: "alice" is not a user id`,
		`{id: l, kind: linear, secret_env: X, linear: {trusted_users: {` + id + `: boss}}}`:   `"boss" is not a trust level`,
		`{id: l, kind: linear, secret_env: X, linear: {workspace_trust: {acme: member}}}`:     `linear.workspace_trust: "acme" is not a workspace`,
		`{id: l, kind: linear, secret_env: X, linear: {own_app: [my-agent]}}`:                 `linear.own_app: "my-agent" is not`,
		`{id: l, kind: linear, secret_env: X, linear: {tolerance: 72h}}`:                      `linear.tolerance must be`,
		`{id: l, kind: linear, secret_env: X, linear: {tolerance: -1m}}`:                      `linear.tolerance must be`,
		`{id: l, kind: linear, secret_env: X, linear: {admins: {}}}`:                          `field admins not found`,
		`{id: l, kind: linear, secret_env: X, signature: {header: H}}`:                        `signature is set automatically for linear sources`,
		`{id: l, kind: linear, secret_env: X, delivery_id: {header: H}}`:                      `linear sources map them automatically`,
		`{id: l, kind: github, secret_env: X, linear: {trusted_users: {` + id + `: member}}}`: `the linear block only applies to linear sources`,
		`{id: l, kind: linear, secret_env: X, slack: {team_trust: {T1: member}}}`:             `the slack block only applies to slack sources`,
		`{id: l, kind: linear}`: `set secret_env or secret_file`,
	} {
		if _, err := parse(source, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", source, err, want)
		}
	}
}
