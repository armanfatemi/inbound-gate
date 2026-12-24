// Package config loads and validates the gate's YAML configuration.
//
// Loading is strict: unknown keys are errors, every problem is reported at
// once with its location, and secrets are resolved from the environment or
// files at load time so a misconfigured gate fails at start-up rather than on
// the first webhook.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole gate configuration.
type Config struct {
	Server  Server  `yaml:"server"`
	Storage Storage `yaml:"storage"`
	Deliver Deliver `yaml:"deliver"`
	// Destinations are agents a policy rule can choose with "to".
	Destinations map[string]*Destination `yaml:"destinations"`

	Audit      Audit      `yaml:"audit"`
	Sanitize   Sanitize   `yaml:"-"`
	Sources    []Source   `yaml:"sources"`
	Detectors  []Detector `yaml:"detectors"`
	Policy     Policy     `yaml:"policy"`
	Quarantine Quarantine `yaml:"quarantine"`
	UI         UI         `yaml:"ui"`

	SanitizeRaw yaml.Node `yaml:"sanitize"`

	// Path is the file the config was loaded from, for messages, Hash its
	// Fingerprint and LoadedAt when that was.
	Path     string    `yaml:"-"`
	Hash     string    `yaml:"-"`
	LoadedAt time.Time `yaml:"-"`
}

// Server configures the HTTP listeners.
type Server struct {
	Listen         string   `yaml:"listen"`
	AdminListen    string   `yaml:"admin_listen"`
	MaxBodyBytes   int64    `yaml:"max_body_bytes"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	AdminTokenEnv  string   `yaml:"admin_token_env"`

	AdminToken      string         `yaml:"-"`
	TrustedPrefixes []netip.Prefix `yaml:"-"`
}

// Storage configures the embedded database.
type Storage struct {
	Path         string   `yaml:"path"`
	DedupeWindow Duration `yaml:"dedupe_window"`
}

// Deliver configures where envelopes go.
type Deliver struct {
	URL                string   `yaml:"url"`
	SecretEnv          string   `yaml:"secret_env"`
	SecretFile         string   `yaml:"secret_file"`
	PreviousSecretEnv  string   `yaml:"previous_secret_env"`
	PreviousSecretFile string   `yaml:"previous_secret_file"`
	Timeout            Duration `yaml:"timeout"`
	MaxAttempts        int      `yaml:"max_attempts"`
	// Concurrency is how many envelopes one destination may be sent at once.
	Concurrency int `yaml:"concurrency"`

	// Keys are the resolved signing secrets, current first.
	Keys [][]byte `yaml:"-"`
}

// Destination is a named agent endpoint.
type Destination struct {
	URL                string   `yaml:"url"`
	SecretEnv          string   `yaml:"secret_env"`
	SecretFile         string   `yaml:"secret_file"`
	PreviousSecretEnv  string   `yaml:"previous_secret_env"`
	PreviousSecretFile string   `yaml:"previous_secret_file"`
	Timeout            Duration `yaml:"timeout"`

	// Keys are the resolved signing secrets, current first: its own, or
	// those of the deliver block when it sets none.
	Keys [][]byte `yaml:"-"`
}

// DefaultDestination names the deliver block (and a source's deliver.url)
// in audit records, metrics and "gate quarantine release --to". No entry in
// destinations may use it.
const DefaultDestination = "default"

// ErrNoDestination means an event is bound for a destination that the config
// does not have (any more).
var ErrNoDestination = errors.New("no such destination")

// DestinationNames returns the names in destinations, sorted.
func (c *Config) DestinationNames() []string {
	names := make([]string, 0, len(c.Destinations))
	for name := range c.Destinations {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// DefaultURL returns the address of a source's default destination. For a
// source that is no longer in the config it is only known if the event was
// bound for deliver.url itself: recorded is the address stored with the event.
func (c *Config) DefaultURL(source, recorded string) (string, bool) {
	if src := c.SourceByID(source); src != nil {
		return src.DeliverURL, true
	}
	return c.Deliver.URL, recorded != "" && recorded == c.Deliver.URL
}

// SafeURL drops credentials and the query string of a URL, which may hold
// tokens, so it can be shown.
func SafeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "…"
	}
	u.Fragment = ""
	return u.String()
}

// Audit configures the decision log.
type Audit struct {
	Stdout         *bool  `yaml:"stdout"`
	File           string `yaml:"file"`
	IncludeContent bool   `yaml:"include_content"`
}

// UI configures the optional web UI on the admin listener, and the event
// history it shows.
type UI struct {
	Enabled      bool     `yaml:"enabled"`
	Retention    Duration `yaml:"retention"`
	MaxEvents    int      `yaml:"max_events"`
	StoreContent *bool    `yaml:"store_content"`
}

// Sanitize configures the sanitizer. Sources may override any key.
type Sanitize struct {
	MaxFieldChars  int    `yaml:"max_field_chars"`
	HTML           bool   `yaml:"html"`
	Markdown       bool   `yaml:"markdown"`
	RoleTokens     bool   `yaml:"role_tokens"`
	ImageAlt       bool   `yaml:"strip_image_alt"`
	Links          string `yaml:"links"`
	Images         string `yaml:"images"`
	RetainOriginal bool   `yaml:"retain_original"`
}

// Source is one webhook sender.
type Source struct {
	ID                    string     `yaml:"id"`
	Kind                  string     `yaml:"kind"`
	SecretEnv             string     `yaml:"secret_env"`
	SecretFile            string     `yaml:"secret_file"`
	PreviousSecretEnv     string     `yaml:"previous_secret_env"`
	PreviousSecretFile    string     `yaml:"previous_secret_file"`
	InsecureAllowUnsigned bool       `yaml:"insecure_allow_unsigned"`
	AllowIPs              []string   `yaml:"allow_ips"`
	RateLimit             RateLimit  `yaml:"rate_limit"`
	Signature             Signature  `yaml:"signature"`
	DeliveryID            Locator    `yaml:"delivery_id"`
	EventType             Locator    `yaml:"event_type"`
	Fields                []FieldMap `yaml:"fields"`
	Unmapped              string     `yaml:"unmapped"`
	GitHub                GitHub     `yaml:"github"`
	Slack                 Slack      `yaml:"slack"`
	GitLab                GitLab     `yaml:"gitlab"`
	Linear                Linear     `yaml:"linear"`
	SanitizeOverride      yaml.Node  `yaml:"sanitize"`
	DeliverOverride       *struct {
		URL string `yaml:"url"`
	} `yaml:"deliver"`

	// Resolved values. Secrets are the verification keys, current first.
	Secrets    [][]byte       `yaml:"-"`
	AllowNets  []netip.Prefix `yaml:"-"`
	Sanitize   Sanitize       `yaml:"-"`
	DeliverURL string         `yaml:"-"`
}

// RateLimit is a token bucket per source.
type RateLimit struct {
	PerSecond float64 `yaml:"per_second"`
	Burst     int     `yaml:"burst"`
}

// Signature describes how a generic source signs its requests. GitLab
// sources use it to pick a scheme.
type Signature struct {
	Scheme          string   `yaml:"scheme"`
	Header          string   `yaml:"header"`
	Prefix          string   `yaml:"prefix"`
	Encoding        string   `yaml:"encoding"`
	Algorithm       string   `yaml:"algorithm"`
	TimestampHeader string   `yaml:"timestamp_header"`
	SignedPayload   string   `yaml:"signed_payload"`
	Tolerance       Duration `yaml:"tolerance"`
}

// Locator finds a value in a request: a header, a JSON path in the body, or
// a fixed value.
type Locator struct {
	Header string `yaml:"header"`
	Path   string `yaml:"path"`
	Value  string `yaml:"value"`
}

// IsZero reports whether the locator is unset.
func (l Locator) IsZero() bool { return l.Header == "" && l.Path == "" && l.Value == "" }

// FieldMap classifies one field of a generic payload.
type FieldMap struct {
	Path       string            `yaml:"path"`
	Class      string            `yaml:"class"`
	AuthorPath string            `yaml:"author_path"`
	Author     string            `yaml:"author"`
	Trust      string            `yaml:"trust"`
	TrustPath  string            `yaml:"trust_path"`
	TrustMap   map[string]string `yaml:"trust_map"`
}

// GitHub holds options for the github source kind.
type GitHub struct {
	TrustedUsers    map[string]string `yaml:"trusted_users"`
	ExtraStructural []string          `yaml:"extra_structural"`
}

// Slack holds options for the slack source kind. Every key is an id, never
// a name: people choose their names, and can change them.
type Slack struct {
	TrustedUsers map[string]string `yaml:"trusted_users"` // user id, or "team id/user id"
	TrustedBots  map[string]string `yaml:"trusted_bots"`  // app or bot id
	TeamTrust    map[string]string `yaml:"team_trust"`    // the author's workspace or organisation id
}

// Detector is one detector plug-in.
type Detector struct {
	Name string `yaml:"name"`
	HTTP *struct {
		URL     string            `yaml:"url"`
		Headers map[string]string `yaml:"headers"`
	} `yaml:"http"`
	Exec *struct {
		Command []string `yaml:"command"`
	} `yaml:"exec"`
	Timeout Duration `yaml:"timeout"`
	OnError string   `yaml:"on_error"`
}

// Policy is the ordered rule list.
type Policy struct {
	Default string `yaml:"default"`
	Rules   []Rule `yaml:"rules"`
}

// Rule is one policy rule. The first rule whose When is true decides.
type Rule struct {
	Name   string   `yaml:"name"`
	When   string   `yaml:"when"`
	Action string   `yaml:"action"`
	To     string   `yaml:"to"` // named destination; deliver only
	Redact []string `yaml:"redact"`
	Reason string   `yaml:"reason"`
}

// Duration is a time.Duration written as "30s", "5m", "72h".
type Duration time.Duration

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration (use forms like 30s, 5m, 72h)", n.Line, s)
	}
	*d = Duration(v)
	return nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Source kinds.
const (
	KindGitHub  = "github"
	KindGeneric = "generic"
	KindSlack   = "slack"
	KindLinear  = "linear"
)

var (
	slackUserKey = regexp.MustCompile(`^(?:[TE][A-Z0-9]+/)?[UW][A-Z0-9]+$`)
	slackBotKey  = regexp.MustCompile(`^(?:[AB][A-Z0-9]+|USLACKBOT)$`)
	slackTeamKey = regexp.MustCompile(`^[TE][A-Z0-9]+$`)
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Load reads, defaults and validates a config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadBytes(path, raw)
}

// LoadBytes is Load for the content of the file at path.
func LoadBytes(path string, raw []byte) (*Config, error) {
	c, err := Parse(raw, os.Getenv)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path, c.Hash, c.LoadedAt = path, Fingerprint(raw), time.Now()
	return c, nil
}

// Parse decodes and validates config bytes. getenv resolves secret_env names.
func Parse(raw []byte, getenv func(string) string) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	c.applyDefaults()
	if err := c.resolve(getenv); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	s := &c.Server
	if s.Listen == "" {
		s.Listen = ":8080"
	}
	if s.AdminListen == "" {
		s.AdminListen = "127.0.0.1:9090"
	}
	if s.MaxBodyBytes == 0 {
		s.MaxBodyBytes = 1 << 20
	}
	if c.Storage.Path == "" {
		c.Storage.Path = "gate.db"
	}
	if c.Storage.DedupeWindow == 0 {
		c.Storage.DedupeWindow = Duration(72 * time.Hour)
	}
	if c.Deliver.Timeout == 0 {
		c.Deliver.Timeout = Duration(10 * time.Second)
	}
	if c.Deliver.MaxAttempts == 0 {
		c.Deliver.MaxAttempts = 8
	}
	if c.Deliver.Concurrency == 0 {
		c.Deliver.Concurrency = 1
	}
	for _, d := range c.Destinations {
		if d != nil && d.Timeout == 0 {
			d.Timeout = c.Deliver.Timeout
		}
	}
	if c.Audit.Stdout == nil {
		t := true
		c.Audit.Stdout = &t
	}
	if c.Policy.Default == "" {
		c.Policy.Default = "quarantine"
	}
	if c.Quarantine.Notify.Interval == 0 {
		c.Quarantine.Notify.Interval = Duration(time.Minute)
	}
	if c.UI.Retention == 0 {
		c.UI.Retention = Duration(168 * time.Hour)
	}
	if c.UI.MaxEvents == 0 {
		c.UI.MaxEvents = 10000
	}
	if c.UI.StoreContent == nil {
		t := true
		c.UI.StoreContent = &t
	}
	for i := range c.Detectors {
		d := &c.Detectors[i]
		if d.Timeout == 0 {
			d.Timeout = Duration(2 * time.Second)
		}
		if d.OnError == "" {
			d.OnError = "ignore"
		}
	}
	for i := range c.Sources {
		src := &c.Sources[i]
		if src.RateLimit.PerSecond == 0 {
			src.RateLimit.PerSecond = 20
		}
		if src.RateLimit.Burst == 0 {
			src.RateLimit.Burst = 100
		}
		if src.Unmapped == "" {
			if src.Kind == KindGitHub || src.Kind == KindSlack || src.Kind == KindLinear || src.Kind == KindGitLab {
				src.Unmapped = "drop"
			} else {
				src.Unmapped = "untrusted"
			}
		}
		if src.Kind == KindLinear && src.Linear.Tolerance == 0 {
			src.Linear.Tolerance = Duration(time.Minute)
		}
		sig := &src.Signature
		if src.Kind == KindGeneric && sig.isHMAC() {
			sig.Scheme = SchemeHMAC
			if sig.Encoding == "" {
				sig.Encoding = "hex"
			}
			if sig.Algorithm == "" {
				sig.Algorithm = "sha256"
			}
			if sig.SignedPayload == "" {
				if sig.TimestampHeader != "" {
					sig.SignedPayload = "{timestamp}.{body}"
				} else {
					sig.SignedPayload = "{body}"
				}
			}
			if sig.Tolerance == 0 && sig.TimestampHeader != "" {
				sig.Tolerance = Duration(5 * time.Minute)
			}
		}
	}
}

// DefaultSanitize is the sanitizer configuration when none is given.
func DefaultSanitize() Sanitize {
	return Sanitize{
		MaxFieldChars: 32768,
		HTML:          true,
		Markdown:      true,
		RoleTokens:    true,
		Links:         "keep",
		Images:        "keep",
	}
}

type errList []string

func (e *errList) add(format string, args ...any) { *e = append(*e, fmt.Sprintf(format, args...)) }

func (c *Config) resolve(getenv func(string) string) error {
	var errs errList

	// Sanitize: start from defaults, then apply what the file set.
	base := DefaultSanitize()
	if err := overlaySanitize(&base, &c.SanitizeRaw); err != nil {
		errs.add("sanitize: %v", err)
	}
	c.Sanitize = base
	validateSanitize(&errs, "sanitize", c.Sanitize)

	// Server.
	for _, p := range c.Server.TrustedProxies {
		pfx, err := parsePrefix(p)
		if err != nil {
			errs.add("server.trusted_proxies: %q is not an IP or CIDR", p)
			continue
		}
		c.Server.TrustedPrefixes = append(c.Server.TrustedPrefixes, pfx)
	}
	if c.Server.AdminTokenEnv != "" {
		c.Server.AdminToken = getenv(c.Server.AdminTokenEnv)
		if c.Server.AdminToken == "" {
			errs.add("server.admin_token_env: environment variable %s is empty or unset", c.Server.AdminTokenEnv)
		}
	}
	if c.Server.MaxBodyBytes < 0 {
		errs.add("server.max_body_bytes must be positive")
	}

	// Deliver.
	if c.Deliver.URL == "" {
		errs.add("deliver.url is required: where should envelopes go?")
	} else if !strings.HasPrefix(c.Deliver.URL, "http://") && !strings.HasPrefix(c.Deliver.URL, "https://") {
		errs.add("deliver.url must start with http:// or https://")
	}
	if c.Deliver.SecretEnv == "" && c.Deliver.SecretFile == "" {
		errs.add("deliver: set secret_env or secret_file; the agent needs it to verify envelopes")
	}
	c.Deliver.Keys = signingKeys(&errs, "deliver", getenv, c.Deliver.SecretEnv, c.Deliver.SecretFile, c.Deliver.PreviousSecretEnv, c.Deliver.PreviousSecretFile)
	if c.Deliver.Timeout < 0 {
		errs.add("deliver.timeout must be positive")
	}
	if c.Deliver.MaxAttempts < 1 {
		errs.add("deliver.max_attempts must be at least 1")
	}
	if c.Deliver.Concurrency < 1 || c.Deliver.Concurrency > maxConcurrency {
		errs.add("deliver.concurrency must be 1 to %d", maxConcurrency)
	}
	c.resolveDestinations(&errs, getenv)

	// Sources.
	if len(c.Sources) == 0 {
		errs.add("sources: at least one source is required")
	}
	seen := map[string]bool{}
	for i := range c.Sources {
		src := &c.Sources[i]
		where := fmt.Sprintf("sources[%d]", i)
		if src.ID != "" {
			where = fmt.Sprintf("source %q", src.ID)
		}
		if !idPattern.MatchString(src.ID) {
			errs.add("%s: id must be lowercase letters, digits, - or _ (it appears in the URL /in/<id>)", where)
		}
		if seen[src.ID] {
			errs.add("%s: duplicate id", where)
		}
		seen[src.ID] = true
		c.resolveSource(&errs, where, src, getenv)
	}

	// Detectors.
	dseen := map[string]bool{}
	for i, d := range c.Detectors {
		where := fmt.Sprintf("detectors[%d]", i)
		if !idPattern.MatchString(d.Name) {
			errs.add("%s: name must be lowercase letters, digits, - or _", where)
		}
		if dseen[d.Name] {
			errs.add("%s: duplicate name %q", where, d.Name)
		}
		dseen[d.Name] = true
		if (d.HTTP == nil) == (d.Exec == nil) {
			errs.add("%s: set exactly one of http or exec", where)
		}
		if d.HTTP != nil && d.HTTP.URL == "" {
			errs.add("%s: http.url is required", where)
		}
		if d.Exec != nil && len(d.Exec.Command) == 0 {
			errs.add("%s: exec.command is required", where)
		}
		if d.OnError != "ignore" && d.OnError != "quarantine" {
			errs.add("%s: on_error must be ignore or quarantine", where)
		}
	}

	// Policy (CEL is compiled by the policy package; only shape here).
	if !validAction(c.Policy.Default) {
		errs.add("policy.default must be deliver, drop or quarantine")
	}
	rseen := map[string]bool{}
	for i, r := range c.Policy.Rules {
		where := fmt.Sprintf("policy.rules[%d]", i)
		if r.Name == "" {
			errs.add("%s: name is required", where)
		} else if rseen[r.Name] {
			errs.add("%s: duplicate name %q", where, r.Name)
		}
		rseen[r.Name] = true
		if !validAction(r.Action) {
			errs.add("%s (%s): action must be deliver, drop or quarantine", where, r.Name)
		}
		if len(r.Redact) > 0 && r.Action != "deliver" {
			errs.add("%s (%s): redact only applies to action deliver", where, r.Name)
		}
		if r.To != "" {
			if r.Action != "deliver" {
				errs.add("%s (%s): to only applies to action deliver", where, r.Name)
			}
			if c.Destinations[r.To] == nil {
				known := strings.Join(c.DestinationNames(), ", ")
				if known == "" {
					known = "none"
				}
				errs.add("%s (%s): to: no destination %q (destinations: %s; leave out to for the default)", where, r.Name, r.To, known)
			}
		}
	}

	c.resolveQuarantine(&errs, getenv)

	// UI.
	if c.UI.Retention.D() < time.Minute {
		errs.add("ui.retention must be at least 1m")
	}
	if c.UI.MaxEvents < 1 {
		errs.add("ui.max_events must be at least 1")
	}
	if c.UI.Enabled && c.Server.AdminTokenEnv == "" && !LoopbackListen(c.Server.AdminListen) {
		errs.add("ui.enabled: server.admin_listen %q is reachable from other machines, and without server.admin_token_env the UI has no sign-in; set admin_token_env or listen on 127.0.0.1", c.Server.AdminListen)
	}

	if len(errs) > 0 {
		return &Error{Problems: errs}
	}
	return nil
}

// maxConcurrency bounds how many deliveries one destination can have open.
const maxConcurrency = 64

func (c *Config) resolveDestinations(errs *errList, getenv func(string) string) {
	for _, name := range c.DestinationNames() {
		where := fmt.Sprintf("destination %q", name)
		if !idPattern.MatchString(name) {
			errs.add("%s: name must be lowercase letters, digits, - or _", where)
		}
		if name == DefaultDestination {
			errs.add("%s: this name stands for the deliver block; choose another", where)
		}
		d := c.Destinations[name]
		if d == nil || d.URL == "" {
			errs.add("%s: url is required", where)
			continue
		}
		if !strings.HasPrefix(d.URL, "http://") && !strings.HasPrefix(d.URL, "https://") {
			errs.add("%s: url must start with http:// or https://", where)
		}
		if d.Timeout < 0 {
			errs.add("%s: timeout must be positive", where)
		}
		if d.SecretEnv == "" && d.SecretFile == "" {
			if d.PreviousSecretEnv != "" || d.PreviousSecretFile != "" {
				errs.add("%s: a previous secret needs secret_env or secret_file", where)
			}
			d.Keys = c.Deliver.Keys
			continue
		}
		d.Keys = signingKeys(errs, where, getenv, d.SecretEnv, d.SecretFile, d.PreviousSecretEnv, d.PreviousSecretFile)
	}
}

// signingKeys resolves a delivery secret and the one it replaces.
func signingKeys(errs *errList, where string, getenv func(string) string, env, file, previousEnv, previousFile string) [][]byte {
	var keys [][]byte
	if key, err := secret(getenv, env, file); err != nil {
		errs.add("%s: %v", where, err)
	} else if key != nil {
		keys = append(keys, key)
	}
	if key, err := envOrFile(getenv, "previous_secret", previousEnv, previousFile); err != nil {
		errs.add("%s: previous secret: %v", where, err)
	} else if key != nil {
		keys = append(keys, key)
	}
	return keys
}

// LoopbackListen reports whether a listen address only accepts connections
// from this machine: localhost or a loopback IP. An empty host (":9090")
// listens on every interface.
func LoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

func (c *Config) resolveSource(errs *errList, where string, src *Source, getenv func(string) string) {
	switch src.Kind {
	case KindGitHub, KindGeneric, KindSlack, KindLinear, KindGitLab:
	case "":
		errs.add("%s: kind is required (github, gitlab, slack, linear or generic)", where)
	default:
		errs.add("%s: unknown kind %q (github, gitlab, slack, linear or generic)", where, src.Kind)
	}

	key, err := secret(getenv, src.SecretEnv, src.SecretFile)
	switch {
	case err != nil:
		errs.add("%s: %v", where, err)
	case key != nil:
		src.Secrets = [][]byte{key}
	case !src.InsecureAllowUnsigned:
		errs.add("%s: set secret_env or secret_file so the gate can verify the sender (or set insecure_allow_unsigned: true for local testing)", where)
	}
	if prev, err := previousSecret(getenv, src); err != nil {
		errs.add("%s: %v", where, err)
	} else if prev != nil && key != nil {
		if bytes.Equal(prev, key) {
			errs.add("%s: the previous secret is the same as the current one; set the new secret as current, or remove previous_secret_* when the rotation is done", where)
		}
		src.Secrets = append(src.Secrets, prev)
	}

	for _, a := range src.AllowIPs {
		pfx, err := parsePrefix(a)
		if err != nil {
			errs.add("%s: allow_ips: %q is not an IP or CIDR", where, a)
			continue
		}
		src.AllowNets = append(src.AllowNets, pfx)
	}
	if src.RateLimit.PerSecond < 0 || src.RateLimit.Burst < 0 {
		errs.add("%s: rate_limit values must be positive", where)
	}
	if src.Unmapped != "drop" && src.Unmapped != "untrusted" {
		errs.add("%s: unmapped must be drop or untrusted", where)
	}

	s := c.Sanitize
	if src.SanitizeOverride.Kind != 0 {
		if err := overlaySanitize(&s, &src.SanitizeOverride); err != nil {
			errs.add("%s: sanitize: %v", where, err)
		}
		validateSanitize(errs, where+": sanitize", s)
	}
	src.Sanitize = s

	src.DeliverURL = c.Deliver.URL
	if src.DeliverOverride != nil && src.DeliverOverride.URL != "" {
		src.DeliverURL = src.DeliverOverride.URL
	}

	if src.Kind == KindGitHub || src.Kind == KindSlack || src.Kind == KindLinear {
		if src.Signature != (Signature{}) {
			errs.add("%s: signature is set automatically for %s sources; remove it", where, src.Kind)
		}
		if len(src.Fields) > 0 || !src.EventType.IsZero() || !src.DeliveryID.IsZero() {
			errs.add("%s: fields, event_type and delivery_id are for generic sources; %s sources map them automatically", where, src.Kind)
		}
	}
	for user, t := range src.GitHub.TrustedUsers {
		if src.Kind == KindGitHub && !validTrust(t) {
			errs.add("%s: github.trusted_users[%s]: %q is not a trust level", where, user, t)
		}
	}
	if src.Kind != KindGitHub && (src.GitHub.TrustedUsers != nil || src.GitHub.ExtraStructural != nil) {
		errs.add("%s: the github block only applies to github sources", where)
	}
	if src.Kind == KindSlack {
		for _, m := range []struct {
			name, want string
			entries    map[string]string
			key        *regexp.Regexp
		}{
			{"trusted_users", "a member id such as U012ABCDEF, or T012ABCDEF/U012ABCDEF", src.Slack.TrustedUsers, slackUserKey},
			{"trusted_bots", "an app id (A...), a bot id (B...) or USLACKBOT", src.Slack.TrustedBots, slackBotKey},
			{"team_trust", "a workspace id (T...) or organisation id (E...)", src.Slack.TeamTrust, slackTeamKey},
		} {
			for id, t := range m.entries {
				if !m.key.MatchString(id) {
					errs.add("%s: slack.%s: %q is not %s", where, m.name, id, m.want)
				}
				if !validTrust(t) {
					errs.add("%s: slack.%s[%s]: %q is not a trust level", where, m.name, id, t)
				}
			}
		}
	} else if src.Slack.TrustedUsers != nil || src.Slack.TrustedBots != nil || src.Slack.TeamTrust != nil {
		errs.add("%s: the slack block only applies to slack sources", where)
	}
	if src.Kind == KindGitLab {
		resolveGitLab(errs, where, src)
	} else if !src.GitLab.isZero() {
		errs.add("%s: the gitlab block only applies to gitlab sources", where)
	}
	resolveLinear(errs, where, src, c.Storage.DedupeWindow.D())

	if src.Kind == KindGeneric {
		if !src.Signature.isHMAC() {
			resolveScheme(errs, where, src)
		}
		sig := src.Signature
		if src.Secrets != nil && sig.Header == "" {
			errs.add("%s: signature.header is required: which header carries the sender's signature?", where)
		}
		if sig.isHMAC() {
			validateHMAC(errs, where, sig)
		}
		checkLocator(errs, where+": delivery_id", src.DeliveryID, false)
		checkLocator(errs, where+": event_type", src.EventType, true)
		for j, f := range src.Fields {
			fw := fmt.Sprintf("%s: fields[%d]", where, j)
			if f.Path == "" {
				errs.add("%s: path is required", fw)
			}
			switch f.Class {
			case "structural":
				if f.AuthorPath != "" || f.Author != "" || f.Trust != "" || f.TrustPath != "" {
					errs.add("%s: author and trust only apply to authored fields", fw)
				}
			case "authored":
				if f.Trust != "" && !validTrust(f.Trust) {
					errs.add("%s: trust %q is not a trust level", fw, f.Trust)
				}
				if f.Trust != "" && f.TrustPath != "" {
					errs.add("%s: set trust or trust_path, not both", fw)
				}
				for k, v := range f.TrustMap {
					if !validTrust(v) {
						errs.add("%s: trust_map[%s]: %q is not a trust level", fw, k, v)
					}
				}
			default:
				errs.add("%s: class must be structural or authored", fw)
			}
		}
	}
	checkReplayWindow(errs, where, src, c.Storage.DedupeWindow.D())
}

// validateHMAC checks a signature described key by key.
func validateHMAC(errs *errList, where string, sig Signature) {
	if sig.Encoding != "hex" && sig.Encoding != "base64" {
		errs.add("%s: signature.encoding must be hex or base64", where)
	}
	if sig.Algorithm != "sha256" && sig.Algorithm != "sha1" && sig.Algorithm != "sha512" {
		errs.add("%s: signature.algorithm must be sha256, sha512 or sha1", where)
	}
	if !strings.Contains(sig.SignedPayload, "{body}") {
		errs.add("%s: signature.signed_payload must include {body}", where)
	}
	if strings.Contains(sig.SignedPayload, "{timestamp}") && sig.TimestampHeader == "" {
		errs.add("%s: signature.signed_payload uses {timestamp} but timestamp_header is not set", where)
	}
	if sig.TimestampHeader != "" && !strings.Contains(sig.SignedPayload, "{timestamp}") {
		errs.add("%s: signature.timestamp_header is set but signed_payload does not include {timestamp}, so the timestamp is not signed and anyone could change it; add {timestamp} to signed_payload or remove timestamp_header", where)
	}
}

func checkLocator(errs *errList, where string, l Locator, valueAllowed bool) {
	n := 0
	for _, s := range []string{l.Header, l.Path, l.Value} {
		if s != "" {
			n++
		}
	}
	if n > 1 {
		errs.add("%s: set only one of header, path or value", where)
	}
	if l.Value != "" && !valueAllowed {
		errs.add("%s: a fixed value is not allowed here", where)
	}
}

// overlaySanitize decodes node on top of s, so only keys present in node change.
func overlaySanitize(s *Sanitize, node *yaml.Node) error {
	if node == nil || node.Kind == 0 {
		return nil
	}
	return node.Decode(s)
}

func validateSanitize(errs *errList, where string, s Sanitize) {
	if s.MaxFieldChars < 1 {
		errs.add("%s: max_field_chars must be at least 1", where)
	}
	if s.Links != "keep" && s.Links != "defang" && s.Links != "remove" {
		errs.add("%s: links must be keep, defang or remove", where)
	}
	if s.Images != "keep" && s.Images != "remove" {
		errs.add("%s: images must be keep or remove", where)
	}
}

func validAction(a string) bool { return a == "deliver" || a == "drop" || a == "quarantine" }

func validTrust(t string) bool {
	switch t {
	case "unknown", "external", "contributor", "collaborator", "member", "owner":
		return true
	}
	return false
}

func secret(getenv func(string) string, env, file string) ([]byte, error) {
	return envOrFile(getenv, "secret", env, file)
}

// envOrFile reads a value from the variable named by <key>_env or the file
// named by <key>_file. It returns nil if neither is set.
func envOrFile(getenv func(string) string, key, env, file string) ([]byte, error) {
	if env != "" && file != "" {
		return nil, fmt.Errorf("set %s_env or %s_file, not both", key, key)
	}
	if env != "" {
		v := getenv(env)
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty or unset", env)
		}
		return []byte(v), nil
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("%s_file: %v", key, err)
		}
		b = bytes.TrimRight(b, "\r\n")
		if len(b) == 0 {
			return nil, fmt.Errorf("%s_file %s is empty", key, file)
		}
		return b, nil
	}
	return nil, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Error lists every problem found in a config.
type Error struct{ Problems []string }

func (e *Error) Error() string {
	if len(e.Problems) == 1 {
		return "config: " + e.Problems[0]
	}
	return "config has " + fmt.Sprint(len(e.Problems)) + " problems:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// SourceByID returns the source with id, or nil.
func (c *Config) SourceByID(id string) *Source {
	for i := range c.Sources {
		if c.Sources[i].ID == id {
			return &c.Sources[i]
		}
	}
	return nil
}
