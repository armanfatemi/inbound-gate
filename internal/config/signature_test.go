package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var schemeEnv = env(map[string]string{
	"GH": "ghsecret", "OUT": "outsecret", "HD": "hdsecret", "OLD": "oldsecret", "SAME": "hdsecret",
	"WH": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "WH_OLD": "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSx",
	"WH_BAD": "whsec_n0t base64!", "WH_NONE": "whsec_", "WH_PUB": "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=",
	"SPACE": "token ",
})

func genericSource(lines ...string) string {
	return minimal + "\n  - id: hd\n    kind: generic\n    " + strings.Join(lines, "\n    ") + "\n"
}

func TestSchemePresetsResolve(t *testing.T) {
	c, err := Parse([]byte(genericSource("secret_env: WH", "previous_secret_env: WH_OLD", "signature: {scheme: standard-webhooks}")), schemeEnv)
	if err != nil {
		t.Fatal(err)
	}
	s := c.SourceByID("hd")
	if len(s.Secrets) != 2 || len(s.Secrets[0]) != 24 || s.Secrets[0][0] != 0x31 || !s.Rotating() || !s.Signed() || s.TokenOnly() {
		t.Fatalf("whsec_ secrets should be decoded: %x", s.Secrets)
	}
	if s.Signature.TimestampHeader != "webhook-timestamp" || s.Signature.Tolerance.D() != 5*time.Minute {
		t.Fatalf("%+v", s.Signature)
	}

	// Settings that agree with the preset are allowed, whatever their case.
	c, err = Parse([]byte(genericSource("secret_env: WH", "signature: {scheme: stripe, header: stripe-signature, algorithm: sha256, tolerance: 1m}")), schemeEnv)
	if err != nil {
		t.Fatal(err)
	}
	s = c.SourceByID("hd")
	if string(s.Secrets[0]) != "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw" || s.Signature.Tolerance.D() != time.Minute || s.Rotating() {
		t.Fatal("a stripe secret is used as it is")
	}

	c, err = Parse([]byte(genericSource("secret_env: HD", "signature: {scheme: token, header: X-Token}")), schemeEnv)
	if err != nil {
		t.Fatal(err)
	}
	if s = c.SourceByID("hd"); !s.TokenOnly() || s.Signed() {
		t.Fatal("token sources are not signed")
	}

	c, err = Parse([]byte(genericSource("secret_env: HD", "signature: {scheme: hmac, header: X-Sig}")), schemeEnv)
	if err != nil {
		t.Fatal(err)
	}
	if s = c.SourceByID("hd"); s.Signature.Encoding != "hex" || s.Signature.SignedPayload != "{body}" {
		t.Fatalf("hmac is the default scheme: %+v", s.Signature)
	}
}

func TestSchemeErrors(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"unknown", []string{"secret_env: HD", "signature: {scheme: ed25519, header: X}"}, `unknown signature.scheme "ed25519"`},
		{"header", []string{"secret_env: WH", "signature: {scheme: standard-webhooks, header: X-Sig}"}, "signature.header contradicts scheme standard-webhooks"},
		{"encoding", []string{"secret_env: WH", "signature: {scheme: standard-webhooks, encoding: hex}"}, "signature.encoding contradicts"},
		{"algorithm", []string{"secret_env: WH", "signature: {scheme: stripe, algorithm: sha1}"}, "signature.algorithm contradicts scheme stripe"},
		{"timestamp header", []string{"secret_env: WH", "signature: {scheme: stripe, timestamp_header: X-Ts}"}, "signature.timestamp_header contradicts"},
		{"payload", []string{"secret_env: WH", `signature: {scheme: stripe, signed_payload: "{body}"}`}, "signature.signed_payload contradicts"},
		{"prefix", []string{"secret_env: WH", `signature: {scheme: stripe, prefix: "v0="}`}, "signature.prefix contradicts"},
		{"negative tolerance", []string{"secret_env: WH", "signature: {scheme: stripe, tolerance: -1s}"}, "tolerance must be positive"},
		{"token without header", []string{"secret_env: HD", "signature: {scheme: token}"}, "signature.header is required"},
		{"token with algorithm", []string{"secret_env: HD", "signature: {scheme: token, header: X, algorithm: sha256}"}, "only signature.header and signature.prefix apply"},
		{"token with tolerance", []string{"secret_env: HD", "signature: {scheme: token, header: X, tolerance: 5m}"}, "only signature.header and signature.prefix apply"},
		{"token as delivery id", []string{"secret_env: HD", "delivery_id: {header: x-token}", "signature: {scheme: token, header: X-Token}"}, "delivery_id must not read signature.header"},
		{"token as event type", []string{"secret_env: HD", "event_type: {header: X-Token}", "signature: {scheme: token, header: X-Token}"}, "event_type must not read signature.header"},
		{"token with space", []string{"secret_env: SPACE", "signature: {scheme: token, header: X}"}, "white space"},
		{"not base64", []string{"secret_env: WH_BAD", "signature: {scheme: standard-webhooks}"}, "needs a base64 secret"},
		{"empty key", []string{"secret_env: WH_NONE", "signature: {scheme: standard-webhooks}"}, "needs a base64 secret"},
		{"public key", []string{"secret_env: WH_PUB", "signature: {scheme: standard-webhooks}"}, "asymmetric"},
		{"bad previous", []string{"secret_env: WH", "previous_secret_env: WH_BAD", "signature: {scheme: standard-webhooks}"}, "previous secret: scheme standard-webhooks"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(genericSource(c.lines...)), schemeEnv)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
			continue
		}
		for _, leak := range []string{"n0t", "uWKK", "MfKQ"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the error quotes the secret: %v", c.name, err)
			}
		}
	}
}

func TestSourceSecretRotation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "old")
	if err := os.WriteFile(file, []byte("fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for line, want := range map[string]string{"previous_secret_env: OLD": "oldsecret", "previous_secret_file: " + file: "fromfile"} {
		c, err := Parse([]byte(strings.TrimRight(minimal, "\n")+"\n    "+line+"\n"), schemeEnv)
		if err != nil {
			t.Fatal(err)
		}
		s := c.SourceByID("github-main")
		if len(s.Secrets) != 2 || string(s.Secrets[0]) != "ghsecret" || string(s.Secrets[1]) != want {
			t.Fatalf("%s: %q", line, s.Secrets)
		}
	}
	const sig = "signature: {header: X}"
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{[]string{"secret_env: HD", "previous_secret_env: UNSET", sig}, "UNSET is empty or unset"},
		{[]string{"secret_env: HD", "previous_secret_env: OLD", "previous_secret_file: x", sig}, "not both"},
		{[]string{"secret_env: HD", "previous_secret_env: SAME", sig}, "same as the current one"},
		{[]string{"insecure_allow_unsigned: true", "previous_secret_env: OLD", sig}, "need a current"},
	} {
		if _, err := Parse([]byte(genericSource(c.lines...)), schemeEnv); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want %q", c.lines, err, c.want)
		}
	}
}

// Every row of the provider table in docs/config.md must be a valid source.
func TestDocumentedProviderConfigs(t *testing.T) {
	raw, err := os.ReadFile("../../docs/config.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(raw), "<!-- provider-table -->")
	if !ok {
		t.Fatal("docs/config.md has no provider table")
	}
	table, _, _ = strings.Cut(table, "<!-- /provider-table -->")
	rows := 0
	for _, line := range strings.Split(table, "\n") {
		if !strings.Contains(line, "](https://") {
			continue
		}
		rows++
		lines := []string{"secret_env: WH"}
		for i, part := range strings.Split(line, "`") {
			if i%2 == 1 {
				lines = append(lines, part)
			}
		}
		if _, err := Parse([]byte(genericSource(lines...)), schemeEnv); err != nil {
			t.Errorf("%s\n%v", line, err)
		}
	}
	if rows < 5 {
		t.Fatalf("only %d providers found", rows)
	}
}
