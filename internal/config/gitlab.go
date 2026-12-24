package config

import (
	"bytes"
	"regexp"
	"strings"
)

// KindGitLab is the source kind for GitLab project and group webhooks.
const KindGitLab = "gitlab"

// GitLabTokenHeader carries the secret token, GitLab's older and weaker way
// to authenticate.
const GitLabTokenHeader = "X-Gitlab-Token"

// GitLab holds options for the gitlab source kind. People are numeric user
// ids, never usernames: a username can be changed, and then taken by someone
// else.
type GitLab struct {
	TrustedUsers map[string]string `yaml:"trusted_users"`
	AgentUsers   []string          `yaml:"agent_users"` // the agent's own accounts
}

func (g GitLab) isZero() bool { return g.TrustedUsers == nil && g.AgentUsers == nil }

var (
	gitlabUserKey = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	signingPrefix = []byte("whsec_")
)

// resolveGitLab checks a gitlab source. The operator names the scheme: the
// gate never picks the weaker one, and never falls back to it.
func resolveGitLab(errs *errList, where string, src *Source) {
	if len(src.Fields) > 0 || !src.EventType.IsZero() || !src.DeliveryID.IsZero() {
		errs.add("%s: fields, event_type and delivery_id are for generic sources; gitlab sources map them automatically", where)
	}
	const wantID = "a numeric user id such as 1234; usernames can be changed and reused, so they are not accepted"
	for id, t := range src.GitLab.TrustedUsers {
		if !gitlabUserKey.MatchString(id) {
			errs.add("%s: gitlab.trusted_users: %q is not %s", where, id, wantID)
		}
		if !validTrust(t) {
			errs.add("%s: gitlab.trusted_users[%s]: %q is not a trust level", where, id, t)
		}
	}
	for _, id := range src.GitLab.AgentUsers {
		if !gitlabUserKey.MatchString(id) {
			errs.add("%s: gitlab.agent_users: %q is not %s", where, id, wantID)
		}
	}

	sig := &src.Signature
	switch sig.Scheme {
	case SchemeStandardWebhooks:
		for _, s := range src.Secrets {
			if !bytes.HasPrefix(s, signingPrefix) {
				errs.add("%s: a GitLab signing token starts with whsec_; this secret does not. For a webhook that only has a secret token, set signature: {scheme: token}, which is weaker", where)
				return
			}
		}
	case SchemeToken:
		if sig.Header != "" && !strings.EqualFold(sig.Header, GitLabTokenHeader) || sig.Prefix != "" {
			errs.add("%s: GitLab always sends the secret token as %s; remove signature.header and signature.prefix", where, GitLabTokenHeader)
			return
		}
		sig.Header = GitLabTokenHeader
		for _, s := range src.Secrets {
			if bytes.HasPrefix(s, signingPrefix) {
				errs.add("%s: this secret is a GitLab signing token; set signature: {scheme: standard-webhooks}", where)
				return
			}
		}
	case "":
		if len(src.Secrets) > 0 || *sig != (Signature{}) {
			errs.add("%s: set signature: {scheme: standard-webhooks} for a webhook with a signing token (GitLab 19.0 or later, recommended), or {scheme: token} for one with only a secret token", where)
		}
		return
	default:
		errs.add("%s: signature.scheme for gitlab sources must be standard-webhooks or token, not %q", where, sig.Scheme)
		return
	}
	resolveScheme(errs, where, src)
}
