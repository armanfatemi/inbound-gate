package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// DefaultCheckSource is the source id used by gate check when the config
// names no github source.
const DefaultCheckSource = "github"

// LoadCheck reads a config file for gate check. See ParseCheck.
func LoadCheck(path, sourceID string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := ParseCheck(raw, sourceID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	return c, nil
}

// ParseCheck reads a config for deciding on one GitHub event without a
// server. It keeps sanitize, detectors, policy, server.max_body_bytes and one
// github source; the listeners, storage, delivery, destinations, audit, UI and other
// sources are never used in this mode, so they are neither required nor
// checked and none of their secrets are read. Unknown keys are still errors.
//
// The source has no secret, so its events are marked as not verified.
// sourceID picks the source; it may be empty when there is at most one.
func ParseCheck(raw []byte, sourceID string) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	src, err := checkSource(c.Sources, sourceID)
	if err != nil {
		return nil, err
	}
	// A run has one agent. Reporting "deliver" for an event the policy sends
	// to some other agent would hand it to the wrong one.
	for i, r := range c.Policy.Rules {
		if r.To != "" {
			return nil, fmt.Errorf("policy.rules[%d] (%s): gate check cannot use \"to\": it decides for a single agent, not between destinations; give it a config of its own", i, r.Name)
		}
	}
	src.SecretEnv, src.SecretFile, src.InsecureAllowUnsigned = "", "", true
	src.PreviousSecretEnv, src.PreviousSecretFile = "", ""
	src.AllowIPs, src.RateLimit, src.DeliverOverride = nil, RateLimit{}, nil

	// resolve insists on a delivery target. Give it a placeholder, and
	// remove it again below so nothing can use it.
	c = Config{
		Server:      Server{MaxBodyBytes: c.Server.MaxBodyBytes},
		Deliver:     Deliver{URL: "http://unused.invalid", SecretEnv: "UNUSED"},
		SanitizeRaw: c.SanitizeRaw,
		Sources:     []Source{src},
		Detectors:   c.Detectors,
		Policy:      c.Policy,
	}
	c.applyDefaults()
	if err := c.resolve(func(string) string { return "unused" }); err != nil {
		return nil, err
	}
	c.Deliver = Deliver{}
	c.Sources[0].DeliverURL = ""
	return &c, nil
}

func checkSource(sources []Source, id string) (Source, error) {
	var found []Source
	for _, s := range sources {
		if s.Kind == KindGitHub && (id == "" || s.ID == id) {
			found = append(found, s)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		return Source{}, errors.New("config has more than one matching github source; name one with --source")
	case id != "":
		return Source{}, fmt.Errorf("config has no github source %q", id)
	}
	return Source{ID: DefaultCheckSource, Kind: KindGitHub}, nil
}
