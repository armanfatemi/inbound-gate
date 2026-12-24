package config

import (
	"strings"
	"testing"
)

func gitlabEnv(k string) string {
	return map[string]string{"X": "s", "SIGN": "whsec_bmV3LXNlY3JldC1uZXctc2VjcmV0LW5ldy0wMDAwMDA=", "OLD": "whsec_b2xkLXNlY3JldC1vbGQtc2VjcmV0LW9sZC0wMDAwMDA=",
		"TOKEN": "deadbeefdeadbeefdeadbeefdeadbeef", "TOKEN2": "0123456789abcdef"}[k]
}

func parseGitLab(source string) (*Config, error) {
	return Parse([]byte("deliver: {url: \"http://a\", secret_env: X}\nsources:\n  - "+source), gitlabEnv)
}

func TestGitLabSource(t *testing.T) {
	c, err := parseGitLab(`{id: g, kind: gitlab, secret_env: SIGN, previous_secret_env: OLD, signature: {scheme: standard-webhooks}, gitlab: {trusted_users: {101: member, "102": owner}, agent_users: [500]}}`)
	if err != nil {
		t.Fatal(err)
	}
	s := c.Sources[0]
	if !s.Signed() || s.TokenOnly() || !s.Rotating() || s.Unmapped != "drop" || s.GitLab.TrustedUsers["101"] != "member" || s.GitLab.AgentUsers[0] != "500" {
		t.Fatalf("%+v", s)
	}
	if string(s.Secrets[0]) != "new-secret-new-secret-new-000000" || s.Signature.Header != "webhook-signature" {
		t.Fatalf("%q %+v", s.Secrets[0], s.Signature)
	}

	c, err = parseGitLab(`{id: g, kind: gitlab, secret_env: TOKEN, previous_secret_env: TOKEN2, signature: {scheme: token}}`)
	if err != nil {
		t.Fatal(err)
	}
	if s = c.Sources[0]; s.Signed() || !s.TokenOnly() || !s.Rotating() || s.Signature.Header != GitLabTokenHeader {
		t.Fatalf("%+v", s)
	}

	c, err = parseGitLab(`{id: g, kind: gitlab, insecure_allow_unsigned: true}`)
	if err != nil {
		t.Fatal(err)
	}
	if s = c.Sources[0]; s.Signed() || s.TokenOnly() {
		t.Fatalf("%+v", s)
	}
}

func TestGitLabSourceErrors(t *testing.T) {
	for source, want := range map[string]string{
		// The scheme is the operator's choice, never a guess.
		`{id: g, kind: gitlab, secret_env: SIGN}`:                                                                     `set signature: {scheme: standard-webhooks}`,
		`{id: g, kind: gitlab, secret_env: TOKEN}`:                                                                    `{scheme: token} for one with only a secret token`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, signature: {header: X-Gitlab-Token}}`:                   `set signature: {scheme: standard-webhooks}`,
		`{id: g, kind: gitlab, secret_env: SIGN, signature: {scheme: hmac, header: X}}`:                               `must be standard-webhooks or token, not "hmac"`,
		`{id: g, kind: gitlab, secret_env: TOKEN, signature: {scheme: standard-webhooks}}`:                            `a GitLab signing token starts with whsec_`,
		`{id: g, kind: gitlab, secret_env: SIGN, previous_secret_env: TOKEN, signature: {scheme: standard-webhooks}}`: `a GitLab signing token starts with whsec_`,
		`{id: g, kind: gitlab, secret_env: SIGN, signature: {scheme: token}}`:                                         `this secret is a GitLab signing token`,
		`{id: g, kind: gitlab, secret_env: TOKEN, signature: {scheme: token, header: X-Other}}`:                       `GitLab always sends the secret token as X-Gitlab-Token`,
		`{id: g, kind: gitlab, secret_env: SIGN, signature: {scheme: standard-webhooks, header: X}}`:                  `signature.header contradicts scheme`,
		`{id: g, kind: gitlab, signature: {scheme: standard-webhooks}}`:                                               `set secret_env or secret_file`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, event_type: {path: object_kind}}`:                       `gitlab sources map them automatically`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, gitlab: {trusted_users: {alice: member}}}`:              `gitlab.trusted_users: "alice" is not a numeric user id`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, gitlab: {trusted_users: {0101: member}}}`:               `gitlab.trusted_users: "0101" is not a numeric user id`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, gitlab: {trusted_users: {101: maintainer}}}`:            `gitlab.trusted_users[101]: "maintainer" is not a trust level`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, gitlab: {agent_users: [project_15_bot]}}`:               `gitlab.agent_users: "project_15_bot" is not a numeric user id`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, gitlab: {members: {1: member}}}`:                        `field members not found`,
		`{id: g, kind: gitlab, insecure_allow_unsigned: true, github: {trusted_users: {a: member}}}`:                  `the github block only applies to github sources`,
		`{id: g, kind: github, secret_env: X, gitlab: {agent_users: [1]}}`:                                            `the gitlab block only applies to gitlab sources`,
	} {
		_, err := parseGitLab(source)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", source, err, want)
			continue
		}
		for _, leak := range []string{"bmV3", "deadbeef", "b2xk"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the error quotes the secret: %v", source, err)
			}
		}
	}
}
