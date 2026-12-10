package adapter

import (
	"fmt"
	"strings"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/jsonpath"
)

// authored describes one authored GitHub field: where the text is, who
// wrote it, and where their author_association is.
type authored struct {
	path   string
	author string // path to the author's login
	assoc  string // path to author_association; empty means none available
}

type eventSpec struct {
	structural map[string]string // envelope key -> payload path
	authored   []authored
}

// Fields every event may carry. Label names are set by people with triage
// access and form a controlled vocabulary, so they are treated as
// structural for routing.
var ghCommon = map[string]string{
	"action":                    "action",
	"repository.full_name":      "repository.full_name",
	"repository.id":             "repository.id",
	"repository.private":        "repository.private",
	"repository.html_url":       "repository.html_url",
	"repository.default_branch": "repository.default_branch",
	"organization.login":        "organization.login",
	"installation.id":           "installation.id",
	"sender.login":              "sender.login",
	"sender.id":                 "sender.id",
	"sender.type":               "sender.type",
}

var issueStructural = map[string]string{
	"issue.number":             "issue.number",
	"issue.id":                 "issue.id",
	"issue.state":              "issue.state",
	"issue.state_reason":       "issue.state_reason",
	"issue.html_url":           "issue.html_url",
	"issue.user.login":         "issue.user.login",
	"issue.author_association": "issue.author_association",
	"issue.labels":             "issue.labels[*].name",
	"issue.assignees":          "issue.assignees[*].login",
	"issue.locked":             "issue.locked",
	"issue.comments":           "issue.comments",
	"issue.created_at":         "issue.created_at",
	"issue.updated_at":         "issue.updated_at",
	"issue.is_pull_request":    "issue.pull_request.url",
	"label.name":               "label.name",
}

var prStructural = map[string]string{
	"pull_request.number":              "pull_request.number",
	"pull_request.id":                  "pull_request.id",
	"pull_request.state":               "pull_request.state",
	"pull_request.draft":               "pull_request.draft",
	"pull_request.merged":              "pull_request.merged",
	"pull_request.html_url":            "pull_request.html_url",
	"pull_request.user.login":          "pull_request.user.login",
	"pull_request.author_association":  "pull_request.author_association",
	"pull_request.base.ref":            "pull_request.base.ref",
	"pull_request.base.sha":            "pull_request.base.sha",
	"pull_request.head.sha":            "pull_request.head.sha",
	"pull_request.head.repo.fork":      "pull_request.head.repo.fork",
	"pull_request.labels":              "pull_request.labels[*].name",
	"pull_request.requested_reviewers": "pull_request.requested_reviewers[*].login",
	"pull_request.commits":             "pull_request.commits",
	"pull_request.additions":           "pull_request.additions",
	"pull_request.deletions":           "pull_request.deletions",
	"pull_request.changed_files":       "pull_request.changed_files",
	"pull_request.created_at":          "pull_request.created_at",
	"pull_request.updated_at":          "pull_request.updated_at",
	"before":                           "before",
	"after":                            "after",
	"label.name":                       "label.name",
}

var discussionStructural = map[string]string{
	"discussion.number":             "discussion.number",
	"discussion.id":                 "discussion.id",
	"discussion.state":              "discussion.state",
	"discussion.html_url":           "discussion.html_url",
	"discussion.user.login":         "discussion.user.login",
	"discussion.author_association": "discussion.author_association",
	"discussion.category.name":      "discussion.category.name",
	"discussion.created_at":         "discussion.created_at",
	"discussion.updated_at":         "discussion.updated_at",
}

func commentStructural() map[string]string {
	return map[string]string{
		"comment.id":                 "comment.id",
		"comment.html_url":           "comment.html_url",
		"comment.user.login":         "comment.user.login",
		"comment.author_association": "comment.author_association",
		"comment.created_at":         "comment.created_at",
		"comment.updated_at":         "comment.updated_at",
		"comment.in_reply_to_id":     "comment.in_reply_to_id",
		"comment.parent_id":          "comment.parent_id",
		"comment.commit_id":          "comment.commit_id",
		"comment.line":               "comment.line",
		"comment.side":               "comment.side",
	}
}

var (
	issueText = []authored{
		{"issue.title", "issue.user.login", "issue.author_association"},
		{"issue.body", "issue.user.login", "issue.author_association"},
	}
	prText = []authored{
		{"pull_request.title", "pull_request.user.login", "pull_request.author_association"},
		{"pull_request.body", "pull_request.user.login", "pull_request.author_association"},
		// The PR author chooses the branch name and, for forks, the fork's name.
		{"pull_request.head.ref", "pull_request.user.login", "pull_request.author_association"},
		{"pull_request.head.label", "pull_request.user.login", "pull_request.author_association"},
		{"pull_request.head.repo.full_name", "pull_request.user.login", "pull_request.author_association"},
	}
	discussionText = []authored{
		{"discussion.title", "discussion.user.login", "discussion.author_association"},
		{"discussion.body", "discussion.user.login", "discussion.author_association"},
	}
	commentText = []authored{
		{"comment.body", "comment.user.login", "comment.author_association"},
	}
)

// changes.*.from holds the text before an edit, written by the same author
// as the current text.
func changesOf(base []authored) []authored {
	var out []authored
	for _, a := range base {
		field := a.path[strings.LastIndexByte(a.path, '.')+1:]
		if field == "title" || field == "body" {
			out = append(out, authored{"changes." + field + ".from", a.author, a.assoc})
		}
	}
	return out
}

func merge(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func concat(lists ...[]authored) []authored {
	var out []authored
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

var ghEvents = map[string]eventSpec{
	"issues": {
		structural: merge(ghCommon, issueStructural),
		authored:   concat(issueText, changesOf(issueText)),
	},
	"issue_comment": {
		structural: merge(ghCommon, issueStructural, commentStructural()),
		authored:   concat(commentText, changesOf(commentText), issueText),
	},
	"pull_request": {
		structural: merge(ghCommon, prStructural),
		authored:   concat(prText, changesOf(prText)),
	},
	"pull_request_review": {
		structural: merge(ghCommon, prStructural, map[string]string{
			"review.id": "review.id", "review.state": "review.state", "review.html_url": "review.html_url",
			"review.user.login": "review.user.login", "review.author_association": "review.author_association",
			"review.submitted_at": "review.submitted_at", "review.commit_id": "review.commit_id",
		}),
		authored: concat([]authored{{"review.body", "review.user.login", "review.author_association"}},
			changesOf([]authored{{"review.body", "review.user.login", "review.author_association"}}), prText),
	},
	"pull_request_review_comment": {
		structural: merge(ghCommon, prStructural, commentStructural()),
		authored: concat(commentText, changesOf(commentText), []authored{
			// The file path and diff come from the PR's commits.
			{"comment.path", "pull_request.user.login", "pull_request.author_association"},
			{"comment.diff_hunk", "pull_request.user.login", "pull_request.author_association"},
		}, prText),
	},
	"discussion": {
		structural: merge(ghCommon, discussionStructural, map[string]string{"label.name": "label.name"}),
		authored:   concat(discussionText, changesOf(discussionText)),
	},
	"discussion_comment": {
		structural: merge(ghCommon, discussionStructural, commentStructural()),
		authored:   concat(commentText, changesOf(commentText), discussionText),
	},
	"push": {
		structural: merge(ghCommon, map[string]string{
			"before": "before", "after": "after",
			"created": "created", "deleted": "deleted", "forced": "forced", "compare": "compare",
			"pusher.name":    "pusher.name",
			"head_commit.id": "head_commit.id",
			"commits.id":     "commits[*].id",
			"commits.url":    "commits[*].url",
			"commits.author": "commits[*].author.username",
		}),
		// Commit messages may come from anyone whose commits were merged,
		// and the author is taken from the unverified git author email, so
		// they are always trust unknown; trusted_users does not apply.
		authored: []authored{
			{"commits[*].message", "commits[*].author.username", ""},
			// Branch and tag names are typed by the pusher.
			{"ref", "sender.login", ""},
			{"base_ref", "sender.login", ""},
		},
	},
}

type compiledField struct {
	path, author, assoc jsonpath.Path
	hasAssoc            bool
}

type compiledSpec struct {
	structural map[string]jsonpath.Path
	authored   []compiledField
}

var compiledEvents = func() map[string]compiledSpec {
	out := map[string]compiledSpec{}
	for name, spec := range ghEvents {
		out[name] = compileSpec(spec)
	}
	out[""] = compileSpec(eventSpec{structural: ghCommon})
	return out
}()

func compileSpec(spec eventSpec) compiledSpec {
	cs := compiledSpec{structural: map[string]jsonpath.Path{}}
	for k, p := range spec.structural {
		cs.structural[k] = jsonpath.MustCompile(p)
	}
	for _, a := range spec.authored {
		f := compiledField{path: jsonpath.MustCompile(a.path), author: jsonpath.MustCompile(a.author)}
		if a.assoc != "" {
			f.assoc, f.hasAssoc = jsonpath.MustCompile(a.assoc), true
		}
		cs.authored = append(cs.authored, f)
	}
	return cs
}

// GitHubEvents lists the events whose authored fields the adapter knows.
// Other events still work: they carry the common structural fields, and
// their text is dropped or delivered as unknown per the unmapped setting.
func GitHubEvents() []string {
	out := make([]string, 0, len(ghEvents))
	for k := range ghEvents {
		out = append(out, k)
	}
	return out
}

type github struct {
	trusted   map[string]envelope.Trust
	extra     map[string]jsonpath.Path
	untrusted bool
}

func newGitHub(src *config.Source) *github {
	g := &github{trusted: map[string]envelope.Trust{}, extra: map[string]jsonpath.Path{}, untrusted: src.Unmapped == "untrusted"}
	for user, t := range src.GitHub.TrustedUsers {
		g.trusted[strings.ToLower(user)] = envelope.Trust(t)
	}
	for _, p := range src.GitHub.ExtraStructural {
		if cp, err := jsonpath.Compile(p); err == nil {
			g.extra[p] = cp
		}
	}
	return g
}

var assocTrust = map[string]envelope.Trust{
	"OWNER":                  envelope.TrustOwner,
	"MEMBER":                 envelope.TrustMember,
	"COLLABORATOR":           envelope.TrustCollaborator,
	"CONTRIBUTOR":            envelope.TrustContributor,
	"FIRST_TIME_CONTRIBUTOR": envelope.TrustExternal,
	"FIRST_TIMER":            envelope.TrustExternal,
	"NONE":                   envelope.TrustExternal,
}

func (g *github) trust(login, assoc string) envelope.Trust {
	if t, ok := g.trusted[strings.ToLower(login)]; ok && login != "" {
		return t
	}
	if t, ok := assocTrust[assoc]; ok {
		return t
	}
	return envelope.TrustUnknown
}

func (g *github) Adapt(r Request) (*Event, error) {
	name := strings.TrimSpace(r.Header.Get("X-GitHub-Event"))
	if name == "" {
		return nil, fmt.Errorf("%w: X-GitHub-Event header missing", ErrMalformed)
	}
	if err := validType(name); err != nil {
		return nil, err
	}
	deliveryID := strings.TrimSpace(r.Header.Get("X-GitHub-Delivery"))
	if err := validDeliveryID(deliveryID); err != nil {
		return nil, err
	}
	doc, err := decode(r.Header, r.Body)
	if err != nil {
		return nil, err
	}
	typ := name
	if action, ok := doc.(map[string]any)["action"].(string); ok && action != "" {
		typ = name + "." + action
	}
	if err := validType(typ); err != nil {
		return nil, err
	}

	spec, known := compiledEvents[name]
	if !known {
		spec = compiledEvents[""]
	}
	ev := &Event{Type: typ, DeliveryID: deliveryID, Structural: map[string]any{}, Doc: doc}
	used := map[string]bool{}
	for key, p := range spec.structural {
		collectStructural(doc, ev.Structural, used, key, p)
	}
	for key, p := range g.extra {
		collectStructural(doc, ev.Structural, used, key, p)
	}
	if _, ok := spec.structural["issue.is_pull_request"]; ok {
		v, present := ev.Structural["issue.is_pull_request"]
		ev.Structural["issue.is_pull_request"] = present && v != nil && v != ""
	}

	for _, f := range spec.authored {
		for _, m := range f.path.Find(doc) {
			text, ok := m.Value.(string)
			if !ok {
				continue // null bodies, deleted forks
			}
			used[m.Path] = true
			login := str(firstAt(doc, f.author, m.Path))
			assoc := ""
			if f.hasAssoc {
				assoc = str(firstAt(doc, f.assoc, m.Path))
			}
			trust := envelope.TrustUnknown
			if f.hasAssoc {
				trust = g.trust(login, assoc)
			}
			ev.Fields = append(ev.Fields, Field{Name: m.Path, Text: text, Author: login, Trust: trust})
		}
	}
	if g.untrusted {
		ev.Fields = addUnmapped(doc, used, ev.Fields)
	}
	sortFields(ev.Fields)
	return ev, nil
}

// firstAt resolves p in doc, substituting the indexes of matched (a concrete
// path like commits[2].message) for each [*] in p, so the author of
// commits[2].message is read from commits[2].author.username.
func firstAt(doc any, p jsonpath.Path, matched string) any {
	expr := p.String()
	if strings.Contains(expr, "[*]") {
		expr = substituteIndexes(expr, matched)
		cp, err := jsonpath.Compile(expr)
		if err != nil {
			return nil
		}
		p = cp
	}
	v, _ := p.First(doc)
	return v
}

func substituteIndexes(pattern, concrete string) string {
	var idx []string
	for i := 0; i < len(concrete); i++ {
		if concrete[i] == '[' {
			end := strings.IndexByte(concrete[i:], ']')
			if end > 0 {
				inner := concrete[i+1 : i+end]
				if inner != "" && inner[0] >= '0' && inner[0] <= '9' {
					idx = append(idx, inner)
				}
				i += end
			}
		}
	}
	for _, n := range idx {
		if !strings.Contains(pattern, "[*]") {
			break
		}
		pattern = strings.Replace(pattern, "[*]", "["+n+"]", 1)
	}
	return pattern
}
