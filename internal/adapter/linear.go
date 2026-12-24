package adapter

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

// linear reads Linear's webhooks. Shapes follow
// https://linear.app/developers/webhooks,
// https://linear.app/developers/agent-interaction and the *WebhookPayload
// types in Linear's published schema.
//
// Payloads name people by id but do not say what role they have, so trust
// comes only from the operator's config. Issues, projects and documents can
// be edited by others than their creator, and a payload does not say who
// wrote the current text, so that text has a known author only in the event
// that creates it.
type linear struct {
	users      map[string]envelope.Trust // user id
	workspaces map[string]envelope.Trust // organization id
	own        map[string]bool           // the agent's own app user and client ids
	untrusted  bool
}

func newLinear(src *config.Source) *linear {
	conv := func(in map[string]string) map[string]envelope.Trust {
		out := make(map[string]envelope.Trust, len(in))
		for k, v := range in {
			out[k] = envelope.Trust(v)
		}
		return out
	}
	return &linear{
		users: conv(src.Linear.TrustedUsers), workspaces: conv(src.Linear.WorkspaceTrust),
		own: set(src.Linear.OwnApp...), untrusted: src.Unmapped == "untrusted",
	}
}

// Structural strings must have the exact form of an id, a time, an enum
// value and so on. Linear uses the same key names in every object, so the
// key decides the form.
var (
	reLinearID         = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	reLinearClientID   = regexp.MustCompile(`^[0-9a-f][0-9a-f-]{15,63}$`)
	reLinearTime       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2}))?$`)
	reLinearIdentifier = regexp.MustCompile(`^[A-Z0-9]{1,10}-[0-9]{1,9}$`)
	reLinearTeamKey    = regexp.MustCompile(`^[A-Z0-9]{1,10}$`)
	reLinearWord       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,39}$`)
	reLinearType       = regexp.MustCompile(`^[A-Z][A-Za-z]{0,63}$`)
	reLinearCamel      = regexp.MustCompile(`([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])`)

	// An issue's address contains its title. Only the parts Linear makes up
	// are kept: https://linear.app/acme/issue/ENG-123#comment-77217de3.
	reLinearIssueURL = regexp.MustCompile(`^(https://linear\.app/(?:[a-z0-9-]{1,64}/)?issue/[A-Z0-9]{1,10}-[0-9]{1,9})(?:/[^/?#]*)?(#comment-[0-9a-f-]{6,36})?$`)

	linearEnums = set("action", "type", "service", "status", "health", "signal", "integrationSourceType", "slaType")
	linearPlain = set("webhookTimestamp", "number", "priority", "estimate", "trashed", "isGroup", "active", "admin", "app",
		"guest", "owner", "canAccessAllPublicTeams")

	linearTextKeys = []string{"title", "name", "displayName", "subtitle", "description", "content", "body", "quotedText",
		"diffMarkdown", "emoji", "version", "summary", "action", "parameter", "result"}

	// Objects and lists of objects that belong to the event. Free-form ones
	// (metadata, syncedWith, reactionData and others) are not read.
	linearChildren = []string{"actor", "user", "creator", "assignee", "delegate", "lead", "externalUser", "externalUserCreator",
		"issue", "comment", "parentComment", "parent", "projectUpdate", "initiativeUpdate", "project", "initiative", "initiatives", "document",
		"documentContent", "team", "state", "status", "labels", "cycle", "milestone", "projectMilestone", "milestones", "releases",
		"pipeline", "stage", "customer", "tier", "attachment", "origin", "agentSession", "agentActivity", "notification",
		"previousComments", "guidance", "oauthClient", "issues", "projects"}
	// People and apps: only their ids and kinds are kept.
	linearPeople = set("actor", "user", "creator", "assignee", "delegate", "lead", "externalUser", "externalUserCreator", "oauthClient")

	// Entities whose text is its author's when they are created, and where
	// the author is named. Later, others may have edited it. Only comments
	// can be edited by nobody but their author.
	linearMade = map[string]string{"Issue": "creatorId", "Project": "creatorId", "IssueLabel": "creatorId", "ProjectLabel": "creatorId",
		"Document": "creatorId", "Initiative": "creatorId", "ProjectUpdate": "userId", "InitiativeUpdate": "userId"}
	linearMadeText = []string{"title", "name", "description", "content", "body"}

	linearTypeNames = map[string]string{
		"AgentSessionEvent": "agent_session", "OAuthApp": "oauth_app", "OAuthAuthorization": "oauth_authorization",
	}
)

func (l *linear) Adapt(r Request) (*Event, error) {
	d, err := decode(r.Header, r.Body)
	if err != nil {
		return nil, err
	}
	doc := d.(map[string]any)
	typ, _ := doc["type"].(string)
	action, _ := doc["action"].(string)
	if !reLinearType.MatchString(typ) || !reLinearWord.MatchString(action) {
		return nil, fmt.Errorf("%w: type or action is missing or not an identifier", ErrMalformed)
	}
	id := strings.TrimSpace(r.Header.Get("Linear-Delivery"))
	if err := validDeliveryID(id); err != nil {
		return nil, err
	}
	// The entity, or the session for agent events.
	main := "data"
	switch typ {
	case "AgentSessionEvent":
		main = "agentSession"
	case "IssueSLA":
		main = "issueData"
	}
	data, ok := doc[main].(map[string]any)
	if v, present := doc[main]; !ok && (present && v != nil || linearMade[typ] != "" || typ == "Comment" || main != "data") {
		return nil, fmt.Errorf("%w: %s is not an object", ErrMalformed, main)
	}

	b := &linearBuilder{l: l, ev: &Event{Type: linearEventType(typ) + "." + action, DeliveryID: id, Structural: map[string]any{}, Doc: doc},
		used: map[string]bool{}, org: linearStr(doc["organizationId"])}
	b.object("", doc, nobody)
	if typ == "AgentSessionEvent" {
		b.agentSession(doc)
	} else if data != nil {
		b.entity(main, typ, action, doc, data)
	}
	b.identity(typ, doc, data)
	if l.untrusted {
		b.ev.Fields = addUnmapped(doc, b.used, b.ev.Fields)
	}
	sortFields(b.ev.Fields)
	return b.ev, nil
}

// linearEventType turns IssueLabel into issue_label.
func linearEventType(t string) string {
	if n, ok := linearTypeNames[t]; ok {
		return n
	}
	return strings.ToLower(reLinearCamel.ReplaceAllString(t, "${1}${3}_${2}${4}"))
}

// writer is who wrote a text, as far as the event proves it.
type writer struct {
	id    string
	trust envelope.Trust
}

var nobody = writer{"", envelope.TrustUnknown}

type linearBuilder struct {
	l    *linear
	ev   *Event
	used map[string]bool
	org  string
}

// entity reads what a data change event is about.
func (b *linearBuilder) entity(at, typ, action string, doc, data map[string]any) {
	actor, _ := doc["actor"].(map[string]any)
	actorID := linearStr(actor["id"])
	if t, _ := actor["type"].(string); !strings.EqualFold(t, "user") {
		actorID = "" // an app or an integration, or not known
	}
	from, _ := doc["updatedFrom"].(map[string]any)
	who := nobody
	switch {
	case linearMade[typ] != "":
		if author := linearStr(data[linearMade[typ]]); action == "create" && author != "" && author == actorID && !copied(data) {
			who = b.member(author)
		}
		if ext := externalAuthor(data); ext != "" && action == "create" {
			who = writer{ext, envelope.TrustExternal}
		}
	case typ == "Comment":
		author := linearStr(data["userId"])
		_, edited := from["body"]
		switch {
		case foreign(data):
			who = nobody
			if ext := externalAuthor(data); ext != "" {
				who = writer{ext, envelope.TrustExternal}
			}
		case author == "":
		case author != actorID && (action == "create" || edited):
			// Written by, or together with, someone else.
			who = writer{author, envelope.Lowest([]envelope.Trust{b.member(author).trust, b.member(actorID).trust})}
		default:
			who = b.member(author)
		}
	}
	b.object(at, data, nobody)
	for _, k := range linearMadeText {
		b.credit(at+"."+k, who)
	}

	// The old values. Who wrote them is not in the event, except that a
	// comment's text is always its author's.
	changed := []any{}
	for _, k := range sortedKeys(from) {
		if reLinearWord.MatchString(k) {
			changed = append(changed, k)
		}
	}
	b.ev.Structural["event.changed"] = changed
	b.object("updatedFrom", from, nobody)
	if typ == "Comment" {
		b.credit("updatedFrom.body", who)
	}
}

// agentSession reads the parts only agent events have.
func (b *linearBuilder) agentSession(doc map[string]any) {
	if s, ok := doc["promptContext"].(string); ok {
		// Linear puts text by many people into this one string.
		b.used["promptContext"] = true
		b.add("promptContext", linearPromptTags(s), nobody)
	}
	if a, ok := doc["agentActivity"].(map[string]any); ok {
		who := nobody
		if id := linearStr(a["userId"]); id != "" {
			who = b.listed(id)
		}
		b.credit("agentActivity.body", who)
		if c, ok := a["content"].(map[string]any); ok {
			b.object("agentActivity.content", c, nobody)
			b.credit("agentActivity.content.body", who)
		}
	}
}

// identity says whether an app acted, so a policy can drop the agent's own
// events.
func (b *linearBuilder) identity(typ string, doc, data map[string]any) {
	actor, _ := doc["actor"].(map[string]any)
	activity, _ := doc["agentActivity"].(map[string]any)
	ids := []any{actor["id"], activity["userId"]}
	bot := false
	if t, _ := actor["type"].(string); t != "" {
		bot = !strings.EqualFold(t, "user") && !strings.EqualFold(t, "externalUser")
	}
	if typ == "Comment" || typ == "ProjectUpdate" || typ == "InitiativeUpdate" {
		// What happens to a post is about whoever wrote it.
		ids = append(ids, data["userId"])
		if v := data["botActor"]; !isEmpty(v) {
			bot = true
			ids = append(ids, botActorID(v))
		}
	}
	own := false
	for _, v := range ids {
		if id := linearStr(v); id != "" && (b.l.own[id] || id == doc["appUserId"]) {
			own = true
		}
	}
	b.ev.Structural["event.from_bot"] = bot || own
	b.ev.Structural["event.from_this_app"] = own
}

// botActorID reads the id from a botActor, which the schema calls a string
// and the API an object.
func botActorID(v any) any {
	if s, ok := v.(string); ok {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) != nil {
			return nil
		}
		return m["id"]
	}
	m, _ := v.(map[string]any)
	return m["id"]
}

// foreign reports whether an entity carries any sign that it was written, or
// is kept in step, outside Linear or by an app.
func foreign(m map[string]any) bool {
	for _, k := range []string{"externalUserId", "externalUser", "externalUserCreatorId", "externalUserCreator", "botActor", "integrationSourceType", "syncedWith"} {
		if !isEmpty(m[k]) {
			return true
		}
	}
	return false
}

// copied reports whether an entity's first text may not be its creator's:
// it came from elsewhere, from a comment or from a template.
func copied(m map[string]any) bool {
	return foreign(m) || !isEmpty(m["sourceCommentId"]) || !isEmpty(m["recurringIssueTemplateId"]) || !isEmpty(m["lastAppliedTemplateId"]) ||
		!isEmpty(m["convertedFromIssueId"])
}

func externalAuthor(m map[string]any) string {
	for _, k := range []string{"externalUserId", "externalUserCreatorId"} {
		if id := linearStr(m[k]); id != "" {
			return id
		}
	}
	return ""
}

func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case map[string]any:
		return len(t) == 0
	case []any:
		return len(t) == 0
	}
	return false
}

// listed is the trust of a person by their id alone.
func (b *linearBuilder) listed(id string) writer {
	if id == "" {
		return nobody
	}
	if t, ok := b.l.users[id]; ok {
		return writer{id, t}
	}
	return writer{id, envelope.TrustExternal}
}

// member is listed, with the workspace's trust for people not listed.
func (b *linearBuilder) member(id string) writer {
	w := b.listed(id)
	if _, ok := b.l.users[id]; !ok && id != "" && !b.l.own[id] {
		if t, ok := b.l.workspaces[b.org]; ok {
			w.trust = t
		}
	}
	return w
}

func (b *linearBuilder) add(name, text string, w writer) {
	if text != "" {
		b.ev.Fields = append(b.ev.Fields, Field{Name: name, Text: text, Author: w.id, Trust: w.trust})
	}
}

// credit names the writer of a field that was added without one.
func (b *linearBuilder) credit(name string, w writer) {
	for i := range b.ev.Fields {
		if f := &b.ev.Fields[i]; f.Name == name {
			f.Author, f.Trust = w.id, w.trust
		}
	}
}

// object reads one object and the known ones inside it. Values that have
// the form their key calls for are structural, known text is authored by
// who, and the rest is left for unmapped.
func (b *linearBuilder) object(at string, m map[string]any, who writer) {
	prefix := at
	if at != "" {
		prefix += "."
	}
	for _, k := range sortedKeys(m) {
		if k == "action" && at != "" {
			continue // an agent's own words for what it is doing
		}
		if v, ok := linearStructural(k, m[k]); ok {
			b.ev.Structural[prefix+k] = v
			b.use(prefix+k, m[k])
		}
	}
	for _, k := range linearTextKeys {
		if s, ok := m[k].(string); ok && !b.used[prefix+k] {
			b.used[prefix+k] = true
			b.add(prefix+k, s, who)
		}
	}
	for _, k := range linearChildren {
		switch c := m[k].(type) {
		case map[string]any:
			b.child(prefix+k, k, c)
		case []any:
			var ids []any
			for i, e := range c {
				if o, ok := e.(map[string]any); ok {
					b.child(fmt.Sprintf("%s%s[%d]", prefix, k, i), k, o)
					if id := linearStr(o["id"]); id != "" {
						ids = append(ids, id)
					}
				}
			}
			if len(ids) > 0 {
				b.ev.Structural[prefix+k+".id"] = ids
			}
		}
	}
}

func (b *linearBuilder) child(at, key string, m map[string]any) {
	if linearPeople[key] {
		for _, k := range []string{"id", "type", "service"} {
			if v, ok := linearStructural(k, m[k]); ok {
				b.ev.Structural[at+"."+k] = v
				b.used[at+"."+k] = true
			}
		}
		return
	}
	structural := b.ev.Structural
	if strings.HasSuffix(at, "]") {
		b.ev.Structural = map[string]any{} // lists only give their ids
	}
	b.object(at, m, nobody)
	b.ev.Structural = structural
	// A comment inside another event names its writer, but not
	// whether it came from outside, so only listed people are trusted.
	switch key {
	case "comment", "parentComment", "parent", "previousComments":
		if id := linearStr(m["userId"]); id != "" {
			w := b.listed(id)
			if foreign(m) {
				w.trust = envelope.TrustExternal
			}
			b.credit(at+".body", w)
		}
	}
}

func (b *linearBuilder) use(at string, v any) {
	b.used[at] = true
	if list, ok := v.([]any); ok {
		for i := range list {
			b.used[fmt.Sprintf("%s[%d]", at, i)] = true
		}
	}
}

// linearStructural returns the value to put in event.structural for key k,
// if v has the form Linear documents for that key.
func linearStructural(k string, v any) (any, bool) {
	switch t := v.(type) {
	case bool, int64, float64:
		return v, linearPlain[k]
	case []any:
		var form *regexp.Regexp
		switch {
		case strings.HasSuffix(k, "Ids"):
			form = reLinearID
		case k == "previousIdentifiers":
			form = reLinearIdentifier
		default:
			return nil, false
		}
		for _, e := range t {
			if s, ok := e.(string); !ok || !form.MatchString(s) {
				return nil, false
			}
		}
		// A copy: the gate cleans structural lists in place.
		return append([]any{}, t...), len(t) > 0
	case string:
		switch {
		case k == "id", strings.HasSuffix(k, "Id") && k != "oauthClientId":
			return t, reLinearID.MatchString(t)
		case k == "oauthClientId":
			return t, reLinearClientID.MatchString(t)
		case strings.HasSuffix(k, "At"), strings.HasSuffix(k, "Date"):
			return t, reLinearTime.MatchString(t)
		case k == "identifier":
			return t, reLinearIdentifier.MatchString(t)
		case k == "key":
			return t, reLinearTeamKey.MatchString(t)
		case k == "url":
			if m := reLinearIssueURL.FindStringSubmatch(t); m != nil {
				return m[1] + m[2], true
			}
		case linearEnums[k]:
			return t, reLinearWord.MatchString(t)
		}
	}
	return nil, false
}

// linearStr returns v if it is an id, and "" otherwise.
func linearStr(v any) string {
	if s, ok := v.(string); ok && reLinearClientID.MatchString(s) {
		return s
	}
	return ""
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var (
	reLinearPromptTitle = regexp.MustCompile(`<title>([^<]*)</title>`)
	reLinearPromptUser  = regexp.MustCompile(`<user id="([0-9a-f-]{36})">([^<]*)</user>`)
)

// linearPromptTags rewrites the two kinds of tag in promptContext that the
// sanitizer would take for something else: it removes <title> with its
// content, as a browser does not show it, and <user> as a chat role. Any
// other form of these tags is not Linear's and is left for the sanitizer.
func linearPromptTags(s string) string {
	s = reLinearPromptTitle.ReplaceAllString(s, "{title}$1{/title}")
	return reLinearPromptUser.ReplaceAllString(s, `{user id="$1"}$2{/user}`)
}
