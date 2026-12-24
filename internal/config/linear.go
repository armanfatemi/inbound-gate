package config

import (
	"net/http"
	"regexp"
	"time"
)

// Linear holds options for the linear source kind. People, workspaces and
// apps are named by their id: names and emails can be changed.
type Linear struct {
	TrustedUsers   map[string]string `yaml:"trusted_users"`   // user id
	WorkspaceTrust map[string]string `yaml:"workspace_trust"` // organization id
	OwnApp         []string          `yaml:"own_app"`         // the agent's app user id and OAuth client id
	Tolerance      Duration          `yaml:"tolerance"`
}

var linearID = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// linearClientID also allows OAuth client ids, which are not always UUIDs.
var linearClientID = regexp.MustCompile(`^[0-9a-f][0-9a-f-]{15,63}$`)

func resolveLinear(errs *errList, where string, src *Source, dedupe time.Duration) {
	l := src.Linear
	if src.Kind != KindLinear {
		if l.TrustedUsers != nil || l.WorkspaceTrust != nil || l.OwnApp != nil || l.Tolerance != 0 {
			errs.add("%s: the linear block only applies to linear sources", where)
		}
		return
	}
	for _, m := range []struct {
		name, want string
		entries    map[string]string
	}{
		{"trusted_users", "a user id", l.TrustedUsers},
		{"workspace_trust", "a workspace (organization) id", l.WorkspaceTrust},
	} {
		for id, t := range m.entries {
			if !linearID.MatchString(id) {
				errs.add("%s: linear.%s: %q is not %s, a lowercase UUID such as b5ea5f1f-8adc-4f52-b4bd-ab4e84cf51ba", where, m.name, id, m.want)
			}
			if !validTrust(t) {
				errs.add("%s: linear.%s[%s]: %q is not a trust level", where, m.name, id, t)
			}
		}
	}
	for _, id := range l.OwnApp {
		if !linearClientID.MatchString(id) {
			errs.add("%s: linear.own_app: %q is not an app user id or OAuth client id", where, id)
		}
	}
	// Past the dedupe window a replay would no longer be recognised. The
	// sender's clock may be a minute ahead.
	if l.Tolerance < 0 || l.Tolerance.D()+time.Minute > dedupe {
		errs.add("%s: linear.tolerance must be positive and at least 1m shorter than storage.dedupe_window (%s)", where, dedupe)
	}
}

// AcceptedStatus is the HTTP status that tells this source's sender that an
// event was received. Linear counts anything but 200 as a failed delivery
// (https://linear.app/developers/webhooks#how-does-a-webhook-work).
func (s *Source) AcceptedStatus() int {
	if s.Kind == KindLinear {
		return http.StatusOK
	}
	return http.StatusAccepted
}
