package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

var baseEnv = env(map[string]string{"GH": "ghsecret", "OUT": "outsecret", "HD": "hdsecret", "TOK": "admintoken", "OLD": "oldsecret"})

const minimal = `
deliver:
  url: http://localhost:3000/events
  secret_env: OUT
sources:
  - id: github-main
    kind: github
    secret_env: GH
`

func TestMinimalConfigGetsDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != ":8080" || c.Server.AdminListen != "127.0.0.1:9090" {
		t.Fatalf("listen defaults wrong: %+v", c.Server)
	}
	if c.Server.MaxBodyBytes != 1<<20 {
		t.Fatal("body limit default wrong")
	}
	if c.Policy.Default != "quarantine" {
		t.Fatal("default policy must fail closed to quarantine")
	}
	if c.Storage.DedupeWindow.D() != 72*time.Hour {
		t.Fatal("dedupe window default wrong")
	}
	src := c.SourceByID("github-main")
	if src == nil || string(src.Secrets[0]) != "ghsecret" {
		t.Fatal("source secret not resolved")
	}
	if src.Unmapped != "drop" {
		t.Fatal("github unmapped default should be drop")
	}
	if !src.Sanitize.HTML || !src.Sanitize.RoleTokens || src.Sanitize.MaxFieldChars != 32768 {
		t.Fatalf("sanitize defaults not applied: %+v", src.Sanitize)
	}
	if src.DeliverURL != "http://localhost:3000/events" {
		t.Fatal("deliver url not inherited")
	}
	if string(c.Deliver.Keys[0]) != "outsecret" {
		t.Fatal("deliver secret not resolved")
	}
	if c.SourceByID("nope") != nil {
		t.Fatal("unknown source should be nil")
	}
	if !*c.Audit.Stdout {
		t.Fatal("audit to stdout should default on")
	}
}

func TestSanitizeOverlayGlobalAndPerSource(t *testing.T) {
	cfg := minimal + `
  - id: helpdesk
    kind: generic
    secret_env: HD
    signature: {header: X-Sig}
    sanitize:
      links: defang
      max_field_chars: 100
sanitize:
  html: false
  max_field_chars: 5000
`
	c, err := Parse([]byte(cfg), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sanitize.HTML || !c.Sanitize.Markdown || c.Sanitize.MaxFieldChars != 5000 {
		t.Fatalf("global overlay wrong: %+v", c.Sanitize)
	}
	gh := c.SourceByID("github-main").Sanitize
	if gh.HTML || gh.MaxFieldChars != 5000 {
		t.Fatalf("github source should inherit global: %+v", gh)
	}
	hd := c.SourceByID("helpdesk").Sanitize
	if hd.HTML || hd.Links != "defang" || hd.MaxFieldChars != 100 || !hd.RoleTokens {
		t.Fatalf("per-source overlay wrong: %+v", hd)
	}
	g := c.SourceByID("helpdesk")
	if g.Signature.Encoding != "hex" || g.Signature.SignedPayload != "{body}" || g.Unmapped != "untrusted" {
		t.Fatalf("generic defaults wrong: %+v", g.Signature)
	}
}

func TestGenericTimestampDefaults(t *testing.T) {
	cfg := minimal + `
  - id: hd
    kind: generic
    secret_env: HD
    signature: {header: X-Sig, timestamp_header: X-Ts}
`
	c, err := Parse([]byte(cfg), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	s := c.SourceByID("hd").Signature
	if s.SignedPayload != "{timestamp}.{body}" || s.Tolerance.D() != 5*time.Minute {
		t.Fatalf("timestamp defaults wrong: %+v", s)
	}
}

func TestErrorsAreAllReportedWithLocations(t *testing.T) {
	cfg := `
server:
  trusted_proxies: [not-an-ip]
  admin_token_env: MISSING
deliver:
  url: ftp://x
sources:
  - id: Bad ID
    kind: github
  - id: dup
    kind: smtp
    secret_env: GH
    allow_ips: [999.1.1.1]
  - id: dup
    kind: generic
    secret_env: NOPE
    unmapped: keep
    signature: {encoding: rot13, algorithm: md5, signed_payload: "{timestamp}"}
    delivery_id: {header: A, path: b}
    fields:
      - {path: a, class: weird}
      - {path: b, class: structural, trust: owner}
      - {class: authored, trust: admin, trust_path: x, trust_map: {a: god}}
detectors:
  - name: d
    timeout: 1s
    on_error: explode
  - name: d
    http: {}
policy:
  default: allow
  rules:
    - {name: r, action: deliver}
    - {name: r, action: drop, redact: [x]}
    - {action: nope}
`
	_, err := Parse([]byte(cfg), baseEnv)
	if err == nil {
		t.Fatal("expected errors")
	}
	msg := err.Error()
	for _, want := range []string{
		"trusted_proxies", "MISSING", "deliver.url must start", "deliver: set secret_env",
		"id must be lowercase", "unknown kind \"smtp\"", "allow_ips", "duplicate id",
		"NOPE", "unmapped must be", "encoding must be", "algorithm must be",
		"must include {body}", "timestamp_header is not set", "only one of header",
		"class must be", "author and trust only apply", "path is required", "\"admin\" is not a trust level",
		"trust or trust_path", "trust_map[a]", "exactly one of http or exec", "on_error must be",
		"duplicate name \"d\"", "http.url is required", "policy.default", "duplicate name \"r\"",
		"redact only applies", "name is required", "action must be",
		"set secret_env or secret_file so the gate can verify",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error output missing %q", want)
		}
	}
	if !strings.Contains(msg, "problems:") {
		t.Error("multiple problems should be listed together")
	}
}

func TestGitHubRejectsGenericOnlyKeys(t *testing.T) {
	cfg := `
deliver: {url: "http://x", secret_env: OUT}
sources:
  - id: gh
    kind: github
    secret_env: GH
    signature: {header: X}
    event_type: {header: Y}
    github:
      trusted_users: {bot: superuser}
  - id: g
    kind: generic
    secret_env: HD
    signature: {header: X}
    event_type: {value: fixed}
    github: {trusted_users: {a: owner}}
`
	_, err := Parse([]byte(cfg), baseEnv)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"set automatically for github", "are for generic sources", "superuser", "only applies to github"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestUnknownKeysRejected(t *testing.T) {
	_, err := Parse([]byte(minimal+"\nsevrer: {}\n"), baseEnv)
	if err == nil || !strings.Contains(err.Error(), "sevrer") {
		t.Fatalf("typo in key should be reported, got %v", err)
	}
}

func TestBadDuration(t *testing.T) {
	_, err := Parse([]byte(minimal+"\nstorage: {dedupe_window: forever}\n"), baseEnv)
	if err == nil || !strings.Contains(err.Error(), "not a duration") {
		t.Fatalf("got %v", err)
	}
}

func TestUnsignedRequiresOptIn(t *testing.T) {
	cfg := `
deliver: {url: "http://x", secret_env: OUT}
sources:
  - id: local
    kind: generic
    insecure_allow_unsigned: true
`
	c, err := Parse([]byte(cfg), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sources[0].Secrets != nil {
		t.Fatal("no secrets expected")
	}
}

func TestSecretFileAndRotation(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "s")
	if err := os.WriteFile(f, []byte("filesecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, []byte("\n"), 0o600)
	cfg := `
server: {admin_token_env: TOK, trusted_proxies: [10.0.0.0/8, 127.0.0.1]}
deliver: {url: "https://agent", secret_file: "` + f + `", previous_secret_env: OLD}
sources:
  - id: a
    kind: github
    secret_file: "` + f + `"
    allow_ips: [192.30.252.0/22, "::1"]
    deliver: {url: "http://other"}
`
	c, err := Parse([]byte(cfg), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Deliver.Keys[0]) != "filesecret" || string(c.Deliver.Keys[1]) != "oldsecret" {
		t.Fatalf("keys wrong: %q", c.Deliver.Keys)
	}
	if c.Server.AdminToken != "admintoken" || len(c.Server.TrustedPrefixes) != 2 {
		t.Fatal("server resolution wrong")
	}
	if len(c.Sources[0].AllowNets) != 2 || c.Sources[0].DeliverURL != "http://other" {
		t.Fatal("source resolution wrong")
	}

	bad := strings.Replace(cfg, `secret_file: "`+f+`", previous`, `secret_file: "`+empty+`", secret_env: OUT, previous`, 1)
	if _, err := Parse([]byte(bad), baseEnv); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("both secret sources should be rejected: %v", err)
	}
	missing := strings.Replace(cfg, `secret_file: "`+f+`", previous`, `secret_file: "/nonexistent/x", previous`, 1)
	if _, err := Parse([]byte(missing), baseEnv); err == nil || !strings.Contains(err.Error(), "secret_file") {
		t.Fatalf("missing secret file should be reported: %v", err)
	}
	emptyCfg := strings.Replace(cfg, `secret_file: "`+f+`", previous`, `secret_file: "`+empty+`", previous`, 1)
	if _, err := Parse([]byte(emptyCfg), baseEnv); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("empty secret file should be reported: %v", err)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "gate.yaml")
	if err := os.WriteFile(p, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GH", "x")
	t.Setenv("OUT", "y")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Path != p {
		t.Fatal("path not recorded")
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("missing file should error")
	}
	t.Setenv("GH", "")
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("errors should name the file: %v", err)
	}
}

func TestInvalidYAML(t *testing.T) {
	if _, err := Parse([]byte("sources: [unterminated"), baseEnv); err == nil {
		t.Fatal("expected YAML error")
	}
	if _, err := Parse([]byte("sources: 5"), baseEnv); err == nil {
		t.Fatal("expected type error")
	}
}

func TestSingleProblemMessage(t *testing.T) {
	e := &Error{Problems: []string{"one"}}
	if e.Error() != "config: one" {
		t.Fatal(e.Error())
	}
}

func TestUnsignedTimestampIsRejected(t *testing.T) {
	cfg := "deliver: {url: \"http://a\", secret_env: X}\nsources:\n" +
		`  - {id: a, kind: generic, secret_env: X, signature: {header: S, timestamp_header: T, signed_payload: "{body}"}}`
	if _, err := Parse([]byte(cfg), func(string) string { return "s" }); err == nil ||
		!strings.Contains(err.Error(), "timestamp_header is set but signed_payload does not include {timestamp}") {
		t.Fatalf("%v", err)
	}
}

func TestUIDefaultsOff(t *testing.T) {
	c, err := Parse([]byte(minimal), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.UI.Enabled {
		t.Fatal("the UI must be opt-in")
	}
	if c.UI.Retention.D() != 168*time.Hour || c.UI.MaxEvents != 10000 || !*c.UI.StoreContent {
		t.Fatalf("ui defaults wrong: %+v", c.UI)
	}
}

func TestUIEnabledOnLoopback(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:9090", "localhost:9090", "[::1]:9090", "127.0.0.2:1"} {
		cfg := minimal + "server: {admin_listen: \"" + listen + "\"}\nui: {enabled: true, retention: 24h, max_events: 50, store_content: false}\n"
		c, err := Parse([]byte(cfg), baseEnv)
		if err != nil {
			t.Fatalf("%s: %v", listen, err)
		}
		if !c.UI.Enabled || c.UI.Retention.D() != 24*time.Hour || c.UI.MaxEvents != 50 || *c.UI.StoreContent {
			t.Fatalf("ui not parsed: %+v", c.UI)
		}
	}
}

// Without an admin token the UI has no authentication, so it must only be
// reachable from this machine.
func TestUIWithoutTokenRefusesNonLoopback(t *testing.T) {
	for _, listen := range []string{":9090", "0.0.0.0:9090", "10.0.0.5:9090", "[::]:9090", "gate.example.com:9090", "nonsense"} {
		cfg := minimal + "server: {admin_listen: \"" + listen + "\"}\nui: {enabled: true}\n"
		_, err := Parse([]byte(cfg), baseEnv)
		if err == nil || !strings.Contains(err.Error(), "ui.enabled") || !strings.Contains(err.Error(), "admin_token_env") {
			t.Fatalf("%s: want loopback error, got %v", listen, err)
		}
	}
	// With a token any address is allowed.
	cfg := minimal + "server: {admin_listen: \"0.0.0.0:9090\", admin_token_env: TOK}\nui: {enabled: true}\n"
	if _, err := Parse([]byte(cfg), baseEnv); err != nil {
		t.Fatal(err)
	}
	// A disabled UI does not care.
	cfg = minimal + "server: {admin_listen: \"0.0.0.0:9090\"}\nui: {enabled: false}\n"
	if _, err := Parse([]byte(cfg), baseEnv); err != nil {
		t.Fatal(err)
	}
}

func TestUIValidation(t *testing.T) {
	cfg := minimal + "ui: {enabled: true, retention: 10s, max_events: -1}\n"
	_, err := Parse([]byte(cfg), baseEnv)
	if err == nil || !strings.Contains(err.Error(), "ui.retention") || !strings.Contains(err.Error(), "ui.max_events") {
		t.Fatalf("want retention and max_events errors, got %v", err)
	}
	if _, err := Parse([]byte(minimal+"ui: {enabeld: true}\n"), baseEnv); err == nil {
		t.Fatal("unknown ui key accepted")
	}
}

func TestDestinations(t *testing.T) {
	c, err := Parse([]byte(minimal+`
destinations:
  triage: {url: "https://triage.test/", secret_env: TOK, previous_secret_env: OLD, timeout: 3s}
  helper: {url: "http://helper.test/"}
policy:
  rules:
    - {name: outside, action: deliver, to: triage}
`), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	tr, he := c.Destinations["triage"], c.Destinations["helper"]
	if len(tr.Keys) != 2 || string(tr.Keys[0]) != "admintoken" || string(tr.Keys[1]) != "oldsecret" || tr.Timeout.D() != 3*time.Second {
		t.Errorf("triage: %+v", tr)
	}
	if len(he.Keys) != 1 || string(he.Keys[0]) != "outsecret" || he.Timeout.D() != 10*time.Second {
		t.Errorf("unset values come from deliver: %+v", he)
	}
	if c.Deliver.Concurrency != 1 || strings.Join(c.DestinationNames(), ",") != "helper,triage" {
		t.Errorf("%d %v", c.Deliver.Concurrency, c.DestinationNames())
	}
}

func TestDestinationErrors(t *testing.T) {
	_, err := Parse([]byte(strings.Replace(minimal, "deliver:", "deliver:\n  concurrency: 65\n  timeout: -1s", 1)+`
destinations:
  default: {url: "http://a"}
  Bad Name: {url: "http://a"}
  empty:
  scheme: {url: "ftp://a", timeout: -1s}
  unset: {url: "http://a", secret_env: NOPE}
  both: {url: "http://a", secret_env: OUT, secret_file: x}
  prev: {url: "http://a", previous_secret_env: OLD}
  prev2: {url: "http://a", secret_env: OUT, previous_secret_env: NOPE2}
policy:
  rules:
    - {name: r1, action: deliver, to: nowhere}
    - {name: r2, action: drop, to: both}
`), baseEnv)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{
		"deliver.concurrency must be 1 to 64", "deliver.timeout must be positive",
		`destination "default": this name stands for`, `destination "Bad Name": name must be`, `destination "empty": url is required`,
		`destination "scheme": url must start`, `destination "scheme": timeout must be`, "NOPE is empty", "not both",
		`destination "prev": previous_secret_env needs`, "NOPE2 is empty",
		`(r1): to: no destination "nowhere"`, "(r2): to only applies",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in\n%v", want, err)
		}
	}
	_, err = Parse([]byte(minimal+"policy:\n  rules:\n    - {name: r, action: deliver, to: x}\n"), baseEnv)
	if err == nil || !strings.Contains(err.Error(), "destinations: none") {
		t.Errorf("got %v", err)
	}
}

func TestSafeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@h/x?token=1#f": "https://h/x?%E2%80%A6", "http://h:1/x": "http://h:1/x", "http://bad host": "(unparseable URL)",
	} {
		if got := SafeURL(in); got != want && got != strings.ReplaceAll(want, "%E2%80%A6", "…") {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestSlackSource(t *testing.T) {
	parse := func(source string) (*Config, error) {
		return Parse([]byte("deliver: {url: \"http://a\", secret_env: X}\nsources:\n  - "+source), func(string) string { return "s" })
	}
	c, err := parse(`{id: s, kind: slack, secret_env: X, slack: {trusted_users: {U012: member, T1/W34: owner}, trusted_bots: {A1: external, B2: member, USLACKBOT: unknown}, team_trust: {T1: member, E1: member}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Sources[0]; s.Unmapped != "drop" || s.Slack.TrustedUsers["U012"] != "member" {
		t.Fatalf("%+v", s)
	}
	for source, want := range map[string]string{
		`{id: s, kind: slack, secret_env: X, slack: {trusted_users: {"@alice": member}}}`: `slack.trusted_users: "@alice" is not a member id`,
		`{id: s, kind: slack, secret_env: X, slack: {trusted_users: {U1: boss}}}`:         `slack.trusted_users[U1]: "boss" is not a trust level`,
		`{id: s, kind: slack, secret_env: X, slack: {trusted_bots: {U1: member}}}`:        `slack.trusted_bots: "U1" is not an app id`,
		`{id: s, kind: slack, secret_env: X, slack: {team_trust: {acme: member}}}`:        `slack.team_trust: "acme" is not a workspace id`,
		`{id: s, kind: slack, secret_env: X, slack: {admins: {U1: member}}}`:              `field admins not found`,
		`{id: s, kind: slack, secret_env: X, signature: {header: H}}`:                     `signature is set automatically for slack sources`,
		`{id: s, kind: slack, secret_env: X, event_type: {path: type}}`:                   `slack sources map them automatically`,
		`{id: s, kind: slack, secret_env: X, github: {trusted_users: {a: member}}}`:       `the github block only applies to github sources`,
		`{id: s, kind: github, secret_env: X, slack: {team_trust: {T1: member}}}`:         `the slack block only applies to slack sources`,
		`{id: s, kind: slack}`: `set secret_env or secret_file`,
	} {
		if _, err := parse(source); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", source, err, want)
		}
	}
}

func TestDefaultURL(t *testing.T) {
	c, err := Parse([]byte(strings.Replace(minimal, "sources:", "sources:\n  - {id: own, kind: github, secret_env: GH, deliver: {url: 'http://own'}}", 1)), baseEnv)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		source, heldFor, want string
		ok                    bool
	}{
		{"own", "http://old", "http://own", true},
		{"gone", c.Deliver.URL, c.Deliver.URL, true}, // still the deliver block
		{"gone", "http://old", "", false},
		{"gone", "", "", false},
	} {
		if got, ok := c.DefaultURL(x.source, x.heldFor); ok != x.ok || (ok && got != x.want) {
			t.Errorf("%+v: %q %v", x, got, ok)
		}
	}
}
