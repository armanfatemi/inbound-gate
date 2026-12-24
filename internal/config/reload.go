package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"time"

	"gopkg.in/yaml.v3"
)

// Fingerprint is a short hash of a config file, to tell versions of it apart
// in logs: the first 12 hex digits of its SHA-256.
func Fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:12]
}

// Problems lists what is wrong according to err, one entry per problem.
func Problems(err error) []string {
	var e *Error
	if errors.As(err, &e) {
		return e.Problems
	}
	return []string{err.Error()}
}

// NeedsRestart reports the settings that differ between the running config
// and next and that only take effect at start-up, one problem per setting.
func NeedsRestart(running, next *Config) []string {
	var problems []string
	for _, s := range []struct {
		key string
		get func(*Config) any
	}{
		{"server.listen", func(c *Config) any { return c.Server.Listen }},
		{"server.admin_listen", func(c *Config) any { return c.Server.AdminListen }},
		{"server.admin_token_env", func(c *Config) any { return [2]string{c.Server.AdminTokenEnv, c.Server.AdminToken} }},
		{"storage.path", func(c *Config) any { return c.Storage.Path }},
		{"audit", func(c *Config) any { return c.Audit }},
		{"ui", func(c *Config) any { return c.UI }},
	} {
		if !reflect.DeepEqual(s.get(running), s.get(next)) {
			problems = append(problems, s.key+" changed, and that needs a restart; restart the gate, or put the old value back to reload the rest")
		}
	}
	return problems
}

// Same reports whether two configs set up the same gate, secrets included.
// Comments and layout do not count.
func Same(a, b *Config) bool { return reflect.DeepEqual(a.effective(), b.effective()) }

// effective is a copy without what describes the file rather than the gate.
func (c *Config) effective() Config {
	e := *c
	e.Path, e.Hash, e.LoadedAt = "", "", time.Time{}
	e.SanitizeRaw = yaml.Node{} // resolved into Sanitize
	e.Sources = slices.Clone(c.Sources)
	for i := range e.Sources {
		e.Sources[i].SanitizeOverride = yaml.Node{}
	}
	return e
}
