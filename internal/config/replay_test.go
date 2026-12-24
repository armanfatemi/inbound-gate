package config

import (
	"strings"
	"testing"
)

// A request must be remembered for as long as its timestamp is accepted.
func TestReplayWindow(t *testing.T) {
	getenv := func(k string) string {
		if k == "STD" {
			return "whsec_MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
		}
		return "secret"
	}
	hmac := `{kind: generic, id: a, secret_env: S, event_type: {header: X-E}, signature: {header: X-S, timestamp_header: X-T, tolerance: 10m}}`
	for _, c := range []struct {
		name, source, window string
		ok                   bool
	}{
		{"hmac, short", hmac, "19m", false},
		{"hmac, as long as the tolerance", hmac, "10m", false},
		{"hmac, twice the tolerance", hmac, "20m", true},
		{"no timestamp", `{kind: generic, id: a, secret_env: S, event_type: {header: X-E}, signature: {header: X-S}}`, "1m", true},
		{"unsigned", `{kind: generic, id: a, insecure_allow_unsigned: true, event_type: {header: X-E}}`, "1m", true},
		{"github", `{kind: github, id: a, secret_env: S}`, "1m", true},
		{"slack", `{kind: slack, id: a, secret_env: S}`, "9m", false},
		{"slack, enough", `{kind: slack, id: a, secret_env: S}`, "10m", true},
		{"stripe", `{kind: generic, id: a, secret_env: S, event_type: {path: type}, signature: {scheme: stripe}}`, "9m", false},
		{"gitlab signing token", `{kind: gitlab, id: a, secret_env: STD, signature: {scheme: standard-webhooks}}`, "9m", false},
		{"gitlab secret token", `{kind: gitlab, id: a, secret_env: S, signature: {scheme: token}}`, "1m", true},
	} {
		_, err := Parse([]byte("deliver: {url: 'http://x.test/', secret_env: OUT}\nstorage: {dedupe_window: "+c.window+"}\nsources:\n  - "+c.source+"\n"), getenv)
		if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(err.Error(), "at least twice the signature tolerance")) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
