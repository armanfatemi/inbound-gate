package adapter

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/jsonpath"
)

// gitlab reads project and group webhooks. Shapes follow
// https://docs.gitlab.com/user/project/integrations/webhook_events/ and,
// where its examples leave keys out, lib/gitlab/hook_data and
// lib/gitlab/data_builder in GitLab's source.
//
// GitLab says who did something and who wrote what, as numeric user ids,
// but not what role they have, so trust comes only from the operator's
// config. "user" is the person whose action caused the event, or, for notes,
// always the note's author. It never decides how far a text is trusted.
type gitlab struct {
	users     map[int64]envelope.Trust
	agents    map[int64]bool
	signed    bool
	untrusted bool
}

func newGitLab(src *config.Source) *gitlab {
	g := &gitlab{users: map[int64]envelope.Trust{}, agents: map[int64]bool{}, signed: src.Signed(), untrusted: src.Unmapped == "untrusted"}
	for id, t := range src.GitLab.TrustedUsers {
		if n, err := strconv.ParseInt(id, 10, 64); err == nil {
			g.users[n] = envelope.Trust(t)
		}
	}
	for _, id := range src.GitLab.AgentUsers {
		if n, err := strconv.ParseInt(id, 10, 64); err == nil {
			g.agents[n] = true
		}
	}
	return g
}

// Structural strings must have the form GitLab documents. Anything else is
// handled like an unknown field.
var (
	reGitLabKind = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	reGitLabWord = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_:]{0,63}$`)
	reGitLabType = regexp.MustCompile(`^(?:Issue|Incident|Test Case|Requirement|Task|Objective|Key Result|Epic|Ticket)$`)
	reGitLabUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
	reGitLabPath = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_./-]*$`)
	reGitLabSHA  = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	reGitLabLine = regexp.MustCompile(`^[0-9a-f]{1,64}_[0-9]{1,10}_[0-9]{1,10}$`)
	reGitLabURL  = regexp.MustCompile("^https?://[^\\s<>\"'`\\\\^{}|]+$")
	// ISO 8601 since GitLab 19.0, "2016-08-12 15:23:28 UTC" before.
	reGitLabTime = regexp.MustCompile(`^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?: ?(?:Z|UTC|[+-]\d\d:?\d\d))?$`)
)

func glMatch(re *regexp.Regexp) func(any) bool {
	return func(v any) bool { s, ok := v.(string); return ok && len(s) <= 2048 && re.MatchString(s) }
}

func glInt(v any) bool  { _, ok := v.(int64); return ok }
func glBool(v any) bool { _, ok := v.(bool); return ok }

// Labels are created by people with at least the Planner role (Reporter
// before 17.7) and form a controlled vocabulary, as on GitHub.
func glLabel(v any) bool {
	s, ok := v.(string)
	return ok && s != "" && len(s) <= 1024 && !strings.ContainsAny(s, "\r\n")
}

var (
	glWord, glType, glUser, glPath = glMatch(reGitLabWord), glMatch(reGitLabType), glMatch(reGitLabUser), glMatch(reGitLabPath)
	glSHA, glLine, glURL, glTime   = glMatch(reGitLabSHA), glMatch(reGitLabLine), glMatch(reGitLabURL), glMatch(reGitLabTime)
)

// glValue is one structural value: where it is and what it must look like.
type glValue struct {
	key  string
	path jsonpath.Path
	list jsonpath.Path // for a path with [*], the list itself
	ok   func(any) bool
}

// glValues builds values from "path" or "key=path" entries under prefix.
func glValues(prefix string, ok func(any) bool, entries ...string) []glValue {
	out := make([]glValue, 0, len(entries))
	for _, e := range entries {
		key, path, renamed := strings.Cut(e, "=")
		if !renamed {
			path = key
		}
		v := glValue{key: prefix + strings.TrimSuffix(key, "[*]"), path: jsonpath.MustCompile(prefix + path), ok: ok}
		if before, _, wild := strings.Cut(prefix+path, "[*]"); wild {
			v.list = jsonpath.MustCompile(before)
		}
		out = append(out, v)
	}
	return out
}

func glJoin(lists ...[]glValue) []glValue {
	var out []glValue
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// glItem lists the values of an issue, work item or merge request at prefix.
func glItem(prefix string) []glValue {
	return glJoin(
		glValues(prefix, glInt, "id", "iid", "author_id", "project_id", "updated_by_id", "last_edited_by_id", "milestone_id", "weight", "assignee_ids[*]",
			"source_project_id", "target_project_id", "merge_user_id", "head_pipeline_id", "reviewer_ids[*]", "file_count", "added_lines", "deleted_lines", "changed_lines"),
		glValues(prefix, glBool, "confidential", "discussion_locked", "draft", "blocking_discussions_resolved", "first_contribution", "target_branch_protected", "system"),
		glValues(prefix, glWord, "action", "state", "severity", "health_status", "merge_status", "detailed_merge_status", "system_action"),
		glValues(prefix, glType, "type"),
		glValues(prefix, glSHA, "merge_commit_sha", "squash_commit_sha", "oldrev", "last_commit.id"),
		glValues(prefix, glTime, "created_at", "updated_at", "last_edited_at", "closed_at", "merged_at"),
		glValues(prefix, glURL, "url"),
	)
}

var (
	glCommon = glJoin(
		glValues("", glWord, "object_kind", "event_type", "event_name", "object_attributes.action"),
		glValues("", glInt, "project_id", "project.id", "project.visibility_level", "user.id", "user_id", "object_attributes.id"),
		glValues("", glPath, "project.path_with_namespace"),
		glValues("", glURL, "project.web_url"),
		glValues("", glUser, "user.username", "user_username"),
	)
	glIssuable = glJoin(glItem("object_attributes."),
		glValues("", glLabel, "labels=labels[*].title", "changes.labels.previous=changes.labels.previous[*].title", "changes.labels.current=changes.labels.current[*].title"),
		glValues("", glUser, "assignees=assignees[*].username", "reviewers=reviewers[*].username"),
	)
	glNote = glJoin(
		glValues("object_attributes.", glInt, "author_id", "updated_by_id", "noteable_id", "resolved_by_id", "position.new_line", "position.old_line"),
		glValues("object_attributes.", glBool, "internal", "system"),
		glValues("object_attributes.", glWord, "noteable_type", "type"),
		glValues("object_attributes.", glSHA, "commit_id", "discussion_id", "position.base_sha", "position.start_sha", "position.head_sha"),
		glValues("object_attributes.", glLine, "line_code"),
		glValues("object_attributes.", glTime, "created_at", "updated_at", "resolved_at"),
		glValues("object_attributes.", glURL, "url"),
		glItem("issue."), glValues("issue.", glLabel, "labels=labels[*].title"),
		glItem("merge_request."), glValues("merge_request.", glLabel, "labels=labels[*].title"),
		glValues("commit.", glSHA, "id"), glValues("commit.", glTime, "timestamp"), glValues("commit.", glURL, "url"),
		glValues("snippet.", glInt, "id", "author_id", "project_id", "visibility_level"),
		glValues("snippet.", glTime, "created_at", "updated_at"), glValues("snippet.", glURL, "url"),
	)
	glPush = glJoin(
		glValues("", glSHA, "before", "after", "checkout_sha", "commits.id=commits[*].id"),
		glValues("", glBool, "ref_protected"),
		glValues("", glInt, "total_commits_count"),
		glValues("", glURL, "commits.url=commits[*].url"),
	)
	glStructural = map[string][]glValue{"issue": glIssuable, "work_item": glIssuable, "merge_request": glIssuable, "note": glNote, "push": glPush, "tag_push": glPush}

	glNoteTargets = map[string]string{"Issue": "issue", "MergeRequest": "merge_request", "Commit": "commit", "Snippet": "snippet", "Epic": "epic"}
)

func (g *gitlab) Adapt(r Request) (*Event, error) {
	d, err := decode(r.Header, r.Body)
	if err != nil {
		return nil, err
	}
	doc := d.(map[string]any)
	attrs := object(doc["object_attributes"])

	// The type comes from the body. X-Gitlab-Event is not signed.
	kind, err := gitlabKind(doc)
	if err != nil {
		return nil, err
	}
	ev := &Event{Type: kind, Structural: map[string]any{}, Doc: doc}
	b := &gitlabBuilder{g: g, ev: ev, doc: doc, used: map[string]bool{}}
	if kind == "note" {
		target := glNoteTargets[str(attrs["noteable_type"])]
		if target == "" {
			target = "other"
		}
		ev.Type += "." + target
	} else {
		action := attrs["action"]
		if action == nil {
			action = doc["action"]
		}
		if action == nil && kind == "emoji" {
			action = doc["event_type"] // award or revoke; GitLab sends no action
		}
		if action != nil {
			if !glMatch(reGitLabKind)(action) {
				return nil, fmt.Errorf("%w: action %q is not an identifier", ErrMalformed, truncateForError(str(action)))
			}
			ev.Type += "." + action.(string)
		}
	}
	// A rule for issue.open must not also match confidential issues.
	private := glConfidential(doc)
	if private && (kind == "issue" || kind == "work_item" || kind == "note") {
		ev.Type = "confidential_" + ev.Type
	}
	if err := validType(ev.Type); err != nil {
		return nil, err
	}
	if !g.signed {
		if ev.DeliveryID, err = gitlabDeliveryID(r.Header); err != nil {
			return nil, err
		}
	}

	b.structural(glCommon)
	b.structural(glStructural[kind])
	ev.Structural["confidential"] = private

	actor := userID(object(doc["user"])["id"])
	switch kind {
	case "issue", "work_item", "merge_request":
		changes := object(doc["changes"])
		ev.Structural["changes.fields"] = changedFields(changes)
		b.item("object_attributes", attrs, changes, actor)
	case "note":
		actor = b.note(attrs)
		b.item("issue", object(doc["issue"]), nil, 0)
		b.item("merge_request", object(doc["merge_request"]), nil, 0)
		b.text("commit.message", object(doc["commit"])["message"], nil)
		b.snippet(object(doc["snippet"]))
	case "push", "tag_push":
		actor = userID(doc["user_id"])
		b.push()
	}
	if actor != 0 {
		ev.Structural["actor.id"] = actor
	}
	ev.Structural["actor.is_agent"] = g.agents[actor]

	if g.untrusted {
		ev.Fields = addUnmapped(doc, b.used, ev.Fields)
	}
	sortFields(ev.Fields)
	return ev, nil
}

// gitlabKind reads what the event is about. Group member, project and
// subgroup events have only an event_name.
func gitlabKind(doc map[string]any) (string, error) {
	v := doc["object_kind"]
	if v == nil {
		v = doc["event_name"]
	}
	if v == nil {
		return "", fmt.Errorf("%w: object_kind missing; a webhook with a custom template must keep GitLab's own payload", ErrMalformed)
	}
	if !glMatch(reGitLabKind)(v) {
		return "", fmt.Errorf("%w: object_kind %q is not an identifier", ErrMalformed, truncateForError(str(v)))
	}
	return v.(string), nil
}

// gitlabDeliveryID reads the id that stays the same when GitLab retries.
// X-Gitlab-Event-UUID does not serve: webhooks that cause each other share it.
func gitlabDeliveryID(h http.Header) (string, error) {
	id := strings.TrimSpace(h.Get("Idempotency-Key"))
	if id == "" {
		id = strings.TrimSpace(h.Get("webhook-id"))
	}
	return id, validDeliveryID(id)
}

// glConfidential reports whether any part of the payload is marked as not
// public. Any value other than false counts.
func glConfidential(doc map[string]any) bool {
	attrs := object(doc["object_attributes"])
	for _, v := range []any{attrs["confidential"], attrs["internal"], object(doc["issue"])["confidential"], object(doc["note"])["internal"]} {
		if v != nil && v != false {
			return true
		}
	}
	return strings.HasPrefix(str(doc["event_type"]), "confidential_")
}

func changedFields(changes map[string]any) []any {
	names := make([]string, 0, len(changes))
	for k := range changes {
		if reGitLabKind.MatchString(k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	out := make([]any, len(names))
	for i, n := range names {
		out[i] = n
	}
	return out
}

// object returns v as an object, or an empty one.
func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// userID returns v if it is a user id, and 0 otherwise.
func userID(v any) int64 {
	if n, ok := v.(int64); ok && n > 0 {
		return n
	}
	return 0
}

type gitlabBuilder struct {
	g    *gitlab
	ev   *Event
	doc  map[string]any
	used map[string]bool
}

func (b *gitlabBuilder) structural(values []glValue) {
	for _, v := range values {
		wild := v.list.String() != ""
		var list []any
		for _, m := range v.path.Find(b.doc) {
			if !v.ok(m.Value) {
				continue
			}
			b.used[m.Path] = true
			if wild {
				list = append(list, m.Value)
			} else {
				b.ev.Structural[v.key] = m.Value
			}
		}
		if !wild {
			continue
		}
		if len(list) > 0 {
			b.ev.Structural[v.key] = list
		} else if sent, _ := v.list.First(b.doc); sent != nil {
			if l, ok := sent.([]any); ok && len(l) == 0 {
				b.ev.Structural[v.key] = []any{}
			}
		}
	}
}

// text delivers v as authored. people are everyone known to have written it,
// author first; 0 stands for someone the payload does not identify. The
// least trusted of them counts, and no people at all means unknown.
func (b *gitlabBuilder) text(at string, v any, people []int64) {
	s, ok := v.(string)
	if !ok {
		return
	}
	b.used[at] = true
	if s == "" {
		return
	}
	f := Field{Name: at, Text: s, Trust: envelope.TrustUnknown}
	if len(people) > 0 {
		if people[0] != 0 {
			f.Author = strconv.FormatInt(people[0], 10)
		}
		levels := make([]envelope.Trust, len(people))
		for i, id := range people {
			levels[i] = b.g.trust(id)
		}
		f.Trust = envelope.Lowest(levels)
	}
	b.ev.Fields = append(b.ev.Fields, f)
}

func (g *gitlab) trust(id int64) envelope.Trust {
	if id == 0 {
		return envelope.TrustUnknown
	}
	if t, ok := g.users[id]; ok {
		return t
	}
	return envelope.TrustExternal
}

// writers returns the author of m and whoever m says changed it, read from
// the key by. at, if set, is the key that says when that happened. When m
// does not report editors at all, someone unknown may have changed it,
// unless it is new.
func writers(m map[string]any, by, at string, isNew bool) []int64 {
	out := []int64{userID(m["author_id"])}
	editor, reported := m[by]
	switch {
	case editor != nil:
		out = append(out, userID(editor))
	case at != "" && m[at] != nil, !reported && !isNew:
		out = append(out, 0)
	}
	return out
}

// item delivers the text of an issue, work item or merge request.
//
// For the description GitLab names the last editor. For titles and target
// branches it only names the last person who changed anything, who therefore
// counts as a possible editor of both.
func (b *gitlabBuilder) item(at string, m, changes map[string]any, actor int64) {
	if len(m) == 0 {
		return
	}
	isNew := m["action"] == "open"
	// An issue that is new and yet already updated was cloned or moved from
	// another. Whoever clones one becomes its author and its last editor, and
	// GitLab does not say who wrote the text. Merge requests have no copies.
	copied := isNew && m["updated_by_id"] != nil && b.doc["object_kind"] != "merge_request"

	// before is m as it was, as far as the editors go.
	before := map[string]any{}
	for k, v := range m {
		before[k] = v
	}
	for _, k := range []string{"updated_by_id", "last_edited_by_id", "last_edited_at"} {
		if changes[k] == nil {
			continue
		}
		prev, ok := object(changes[k])["previous"]
		if !ok {
			prev = "unreadable" // not an id, so someone unknown
		}
		before[k] = prev
	}

	for _, f := range []struct{ key, by, at string }{
		{"title", "updated_by_id", ""},
		{"description", "last_edited_by_id", "last_edited_at"},
		{"target_branch", "updated_by_id", ""},
	} {
		now := writers(m, f.by, f.at, isNew)
		if copied {
			now = append(now, 0)
		}
		if changes[f.key] != nil {
			now = append(now, actor)
			c := object(changes[f.key])
			b.text("changes."+f.key+".previous", c["previous"], writers(before, f.by, f.at, false))
			if c["current"] == m[f.key] && scalar(m[f.key]) {
				b.used["changes."+f.key+".current"] = true
			} else {
				b.text("changes."+f.key+".current", c["current"], now)
			}
		}
		b.text(at+"."+f.key, m[f.key], now)
	}
	// The author chose the branch and, for a fork, the fork's path.
	author := []int64{userID(m["author_id"])}
	b.text(at+".source_branch", m["source_branch"], author)
	if m["source_project_id"] != m["target_project_id"] {
		b.text(at+".source.path_with_namespace", object(m["source"])["path_with_namespace"], author)
	}
}

// note delivers a note and returns who caused the event, or 0. After an edit
// that is not "user", which GitLab fills with the note's author.
func (b *gitlabBuilder) note(m map[string]any) int64 {
	const at = "object_attributes"
	edited := m["action"] == "update"
	people := writers(m, "updated_by_id", "", m["action"] == "create")
	actor := userID(m["author_id"])
	if edited {
		actor = userID(m["updated_by_id"])
		people = append(people, actor)
	}
	b.text(at+".note", m["note"], people)
	if d, ok := m["description"].(string); ok && d == m["note"] {
		b.used[at+".description"] = true
	} else {
		b.text(at+".description", m["description"], people)
	}
	b.text(at+".attachment", m["attachment"], people)

	// Paths and diffs come from commits, whose authors nobody has verified.
	for _, k := range []string{"position", "st_diff"} {
		p := object(m[k])
		b.text(at+"."+k+".diff", p["diff"], nil)
		b.text(at+"."+k+".new_path", p["new_path"], nil)
		if old, ok := p["old_path"].(string); ok && old == p["new_path"] {
			b.used[at+"."+k+".old_path"] = true
		} else {
			b.text(at+"."+k+".old_path", p["old_path"], nil)
		}
	}
	return actor
}

// snippet delivers the snippet a note is on. GitLab does not say who edited
// one, so the author counts only while it is unchanged.
func (b *gitlabBuilder) snippet(m map[string]any) {
	people := []int64{userID(m["author_id"])}
	if m["created_at"] == nil || !scalar(m["created_at"]) || m["created_at"] != m["updated_at"] {
		people = append(people, 0)
	}
	for _, k := range []string{"title", "description", "content", "file_name"} {
		b.text("snippet."+k, m[k], people)
	}
}

// push delivers ref names, commit and tag messages and file paths. All are
// unknown: the pusher may be passing on a branch and commits by others, as
// when merging, and git authors are not verified.
func (b *gitlabBuilder) push() {
	b.text("ref", b.doc["ref"], nil)
	b.text("message", b.doc["message"], nil)
	commits, _ := b.doc["commits"].([]any)
	for i, c := range commits {
		m, at := object(c), fmt.Sprintf("commits[%d]", i)
		b.text(at+".message", m["message"], nil)
		// One field per list, one path per line: a push can touch
		// thousands of files.
		for _, k := range []string{"added", "modified", "removed"} {
			list, _ := m[k].([]any)
			var paths []string
			for j, p := range list {
				if s, ok := p.(string); ok {
					paths = append(paths, s)
					b.used[fmt.Sprintf("%s.%s[%d]", at, k, j)] = true
				}
			}
			b.text(at+"."+k, strings.Join(paths, "\n"), nil)
		}
	}
}
