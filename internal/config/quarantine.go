package config

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Quarantine configures what happens to held events besides holding them.
type Quarantine struct {
	// Retention is how long an event may be held, and how long the text of
	// a released or dropped one is kept. Zero keeps both forever.
	Retention Duration `yaml:"retention"`
	Notify    Notify   `yaml:"notify"`
}

// Notify configures alerts about newly held events.
type Notify struct {
	Interval Duration       `yaml:"interval"` // at most one message per target in this time
	Targets  []NotifyTarget `yaml:"targets"`
}

// Alert formats.
const (
	NotifyJSON  = "json"
	NotifySlack = "slack"
)

// NotifyTarget is one place alerts are posted to.
type NotifyTarget struct {
	Name       string `yaml:"name"`
	Format     string `yaml:"format"`
	URLEnv     string `yaml:"url_env"`
	URLFile    string `yaml:"url_file"`
	SecretEnv  string `yaml:"secret_env"`
	SecretFile string `yaml:"secret_file"`

	// URL is resolved from url_env or url_file. It is a secret: anyone who
	// has a Slack webhook URL can post to it. Never log or display it.
	URL string `yaml:"-"`
	Key []byte `yaml:"-"` // signs json alerts
}

func (c *Config) resolveQuarantine(errs *errList, getenv func(string) string) {
	q := &c.Quarantine
	if q.Retention != 0 && q.Retention.D() < time.Minute {
		errs.add("quarantine.retention must be at least 1m, or left out to keep held events until someone acts on them")
	}
	if q.Notify.Interval.D() < time.Second {
		errs.add("quarantine.notify.interval must be at least 1s")
	}
	seen := map[string]bool{}
	for i := range q.Notify.Targets {
		t := &q.Notify.Targets[i]
		where := fmt.Sprintf("quarantine.notify.targets[%d]", i)
		if !idPattern.MatchString(t.Name) {
			errs.add("%s: name must be lowercase letters, digits, - or _ (it appears in logs and metrics)", where)
		} else if seen[t.Name] {
			errs.add("%s: duplicate name %q", where, t.Name)
		}
		seen[t.Name] = true

		t.resolveURL(errs, where, getenv)
		switch t.Format {
		case NotifySlack:
			if t.SecretEnv != "" || t.SecretFile != "" {
				errs.add("%s: slack messages are not signed; remove secret_env and secret_file", where)
			}
		case NotifyJSON:
			key, err := secret(getenv, t.SecretEnv, t.SecretFile)
			switch {
			case err != nil:
				errs.add("%s: %v", where, err)
			case key == nil:
				errs.add("%s: set secret_env or secret_file; the receiver needs it to verify alerts", where)
			}
			// Whoever can verify an HMAC can also create one.
			for _, k := range c.Deliver.Keys {
				if key != nil && bytes.Equal(k, key) {
					errs.add("%s: use a different secret from deliver's; whoever receives alerts could otherwise forge envelopes to your agent", where)
				}
			}
			for _, name := range c.DestinationNames() {
				d := c.Destinations[name]
				if d == nil || d.SecretEnv == "" && d.SecretFile == "" {
					continue // it uses deliver's
				}
				for _, k := range d.Keys {
					if key != nil && bytes.Equal(k, key) {
						errs.add("%s: use a different secret from destination %q; whoever receives alerts could otherwise forge envelopes to that agent", where, name)
					}
				}
			}
			t.Key = key
		default:
			errs.add("%s: format must be json or slack", where)
		}
	}
}

// resolveURL never repeats the URL in an error, not even when someone puts
// the URL itself where the name of a variable or file belongs.
func (t *NotifyTarget) resolveURL(errs *errList, where string, getenv func(string) string) {
	if strings.Contains(t.URLEnv, "/") || strings.Contains(t.URLFile, "://") {
		errs.add("%s: url_env takes the name of an environment variable and url_file the path of a file, not the URL itself; the URL is a secret", where)
		return
	}
	raw, err := envOrFile(getenv, "url", t.URLEnv, t.URLFile)
	if err != nil {
		errs.add("%s: %v", where, err)
		return
	}
	if raw == nil {
		errs.add("%s: set url_env or url_file", where)
		return
	}
	u, err := url.Parse(strings.TrimSpace(string(raw)))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		errs.add("%s: the value of url_env or url_file is not an http:// or https:// URL", where)
		return
	}
	t.URL = u.String()
}
