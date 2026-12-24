package adapter

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/jsonpath"
)

// slack reads the Slack Events API. Shapes follow
// https://docs.slack.dev/apis/events-api and the event reference.
//
// Slack says who sent a message (ids) but not what role they have, so trust
// comes only from the operator's config. Slack also escapes &, < and > in
// message text and wraps mentions and links in <...>; decodeMrkdwn undoes
// the parts the sanitizer would otherwise misread.
type slack struct {
	users     map[string]envelope.Trust // "U…" or "T…/U…"
	bots      map[string]envelope.Trust // "A…", "B…" or USLACKBOT
	teams     map[string]envelope.Trust // "T…" or "E…"
	untrusted bool
}

func newSlack(src *config.Source) *slack {
	conv := func(in map[string]string) map[string]envelope.Trust {
		out := make(map[string]envelope.Trust, len(in))
		for k, v := range in {
			out[k] = envelope.Trust(v)
		}
		return out
	}
	return &slack{
		users: conv(src.Slack.TrustedUsers), bots: conv(src.Slack.TrustedBots), teams: conv(src.Slack.TeamTrust),
		untrusted: src.Unmapped == "untrusted",
	}
}

// Slackbot posts text other people wrote (custom responses, reminders,
// forwarded email), so it is treated as a bot, not a person.
const slackbotUser = "USLACKBOT"

var (
	// Structural strings must look like identifiers. Anything else is
	// delivered as authored text instead.
	reSlackID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	reSlackChallenge = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{1,256}$`)

	slackWrapperKeys = []string{
		"team_id", "api_app_id", "event_id", "event_time", "enterprise_id",
		"context_team_id", "context_enterprise_id", "is_ext_shared_channel", "minute_rate_limited",
	}
	slackEventKeys = []string{
		"subtype", "user", "channel", "channel_type", "ts", "event_ts", "thread_ts", "deleted_ts", "parent_user_id",
		"client_msg_id", "team", "user_team", "source_team", "bot_id", "app_id", "hidden",
	}
	// Text on a message. topic, purpose, name and old_name come with the
	// channel_* subtypes; username is chosen by the app that posts.
	slackTextKeys = []string{"text", "topic", "purpose", "name", "old_name", "username"}
	slackNameKeys = []string{"name", "first_name", "real_name", "display_name"}

	// Messages carried inside a message event.
	slackNested = []string{"message", "previous_message", "root"}
)

func (s *slack) Adapt(r Request) (*Event, error) {
	d, err := decode(r.Header, r.Body)
	if err != nil {
		return nil, err
	}
	doc := d.(map[string]any)
	ev := &Event{Structural: map[string]any{}, Doc: doc}
	b := &slackBuilder{s: s, ev: ev, used: map[string]bool{"token": true, "type": true, "event.type": true}}

	// Always present, so policies can use them without checking first.
	ev.Structural["event.from_bot"], ev.Structural["event.from_this_app"] = false, false

	switch outer, _ := doc["type"].(string); outer {
	case "url_verification":
		challenge, _ := doc["challenge"].(string)
		if !reSlackChallenge.MatchString(challenge) {
			return nil, fmt.Errorf("%w: url_verification challenge is missing or not a plain token", ErrMalformed)
		}
		return &Event{Type: outer, Reply: challenge}, nil
	case "app_rate_limited":
		ev.Type = outer
		b.structural("", doc, slackWrapperKeys)
	case "event_callback":
		if err := b.callback(doc); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unsupported Slack request type %q; only Events API requests are accepted", ErrMalformed, truncateForError(outer))
	}
	if s.untrusted {
		ev.Fields = addUnmapped(doc, b.used, ev.Fields)
	}
	sortFields(ev.Fields)
	return ev, nil
}

type slackBuilder struct {
	s    *slack
	ev   *Event
	used map[string]bool
	// shared is false only when Slack says the channel is not shared with
	// another organisation.
	shared bool
	// quiet stops blocks and files inside attachments from adding
	// structural values.
	quiet bool
}

func (b *slackBuilder) callback(doc map[string]any) error {
	id, _ := doc["event_id"].(string)
	if id == "" {
		return fmt.Errorf("%w: event_id missing", ErrMalformed)
	}
	if err := validDeliveryID(id); err != nil {
		return err
	}
	event, ok := doc["event"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: event is not an object", ErrMalformed)
	}
	typ, _ := event["type"].(string)
	message := typ == "message" || typ == "app_mention"
	if sub, _ := event["subtype"].(string); typ == "message" && sub != "" {
		typ += "." + sub
	}
	if err := validType(typ); err != nil {
		return err
	}
	b.ev.Type, b.ev.DeliveryID = typ, id
	b.shared = doc["is_ext_shared_channel"] != false

	b.structural("", doc, slackWrapperKeys)
	installs, _ := doc["authorizations"].([]any)
	b.structuralList("authorizations", installs, "team_id", "user_id")
	if message {
		b.message("event", event)
	} else {
		b.structural("event.", event, slackEventKeys)
	}

	// Which app sent it, so a policy can drop the agent's own messages.
	// Edits and deletions are about the message they carry.
	about := event
	for _, k := range []string{"message", "previous_message"} {
		if m, ok := event[k].(map[string]any); ok {
			about = m
			break
		}
	}
	apps, bot := botIDs(about)
	own := has(apps, slackStr(doc["api_app_id"]))
	for _, a := range installs {
		m, _ := a.(map[string]any)
		if u := slackStr(m["user_id"]); u != "" && m["is_bot"] == true && u == slackStr(about["user"]) {
			own = true
		}
	}
	b.ev.Structural["event.from_bot"] = bot || own
	b.ev.Structural["event.from_this_app"] = own
	return nil
}

// message collects one message object and the messages inside it. Each has
// its own author.
func (b *slackBuilder) message(at string, m map[string]any) {
	b.structural(at+".", m, slackEventKeys)
	author, trust := b.author(m)

	if p, ok := m["edited"].(map[string]any); ok {
		b.structural(at+".edited.", p, []string{"user", "ts"})
	}
	if p, ok := m["bot_profile"].(map[string]any); ok {
		b.structural(at+".bot_profile.", p, []string{"id", "app_id", "team_id"})
		b.text(at+".bot_profile.name", p["name"], author, trust)
	}
	if p, ok := m["user_profile"].(map[string]any); ok {
		b.structural(at+".user_profile.", p, []string{"team"})
		for _, k := range slackNameKeys {
			b.text(at+".user_profile."+k, p[k], author, trust)
		}
	}
	for _, k := range slackTextKeys {
		b.text(at+"."+k, m[k], author, trust)
	}
	b.metadata(at+".metadata", m["metadata"], author, trust)
	b.blocks(at, m, author, trust)
	b.attachments(at+".attachments", m["attachments"])
	b.files(at+".files", m["files"], slackStr(m["user"]), author, trust)

	for _, k := range slackNested {
		if n, ok := m[k].(map[string]any); ok {
			b.message(at+"."+k, n)
		}
	}
}

// structural copies the scalar values of keys that are booleans, numbers or
// identifiers. A string that is not an identifier is not what Slack
// documents for these keys, so it is delivered as text by an unknown author.
func (b *slackBuilder) structural(prefix string, m map[string]any, keys []string) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil || !scalar(v) || v == "" {
			continue
		}
		if s, isStr := v.(string); isStr && !reSlackID.MatchString(s) {
			b.text(prefix+k, s, "", envelope.TrustUnknown)
			continue
		}
		b.used[prefix+k] = true
		b.ev.Structural[prefix+k] = v
	}
}

// structuralList collects one id per list element, as <at>.<key>.
func (b *slackBuilder) structuralList(at string, list []any, keys ...string) {
	for _, k := range keys {
		var out []any
		for i, e := range list {
			m, _ := e.(map[string]any)
			if id := slackStr(m[k]); id != "" {
				out = append(out, id)
				b.used[fmt.Sprintf("%s[%d].%s", at, i, k)] = true
			}
		}
		if len(out) > 0 {
			b.ev.Structural[at+"."+k] = out
		}
	}
}

func (b *slackBuilder) add(name, text, author string, trust envelope.Trust) {
	if text != "" {
		b.ev.Fields = append(b.ev.Fields, Field{Name: name, Text: text, Author: author, Trust: trust})
	}
}

// text delivers v, or every value inside it, as authored.
func (b *slackBuilder) text(at string, v any, author string, trust envelope.Trust) {
	for _, l := range stringLeaves(jsonpath.Match{Path: at, Value: v}) {
		b.used[l.Path] = true
		b.add(l.Path, decodeMrkdwn(l.Value.(string)), author, trust)
	}
}

// consume marks everything under at as handled, so unmapped: untrusted does
// not deliver it a second time.
func (b *slackBuilder) consume(at string, v any) {
	if !b.s.untrusted {
		return
	}
	jsonpath.Leaves(v, func(p string, _ any) {
		switch {
		case p == "":
			b.used[at] = true
		case p[0] == '[':
			b.used[at+p] = true
		default:
			b.used[at+"."+p] = true
		}
	})
}

// metadata delivers what an app attached for other apps as one JSON text.
// The app chooses the keys as well, so they are part of the text rather than
// of the field's name.
func (b *slackBuilder) metadata(at string, v any, author string, trust envelope.Trust) {
	if v == nil {
		return
	}
	b.consume(at, v)
	var out strings.Builder
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	b.add(at, strings.TrimSpace(out.String()), author, trust)
}

// blocks delivers each block as one field, unless together they say exactly
// what the message's text says. blocks_match_text records which it was:
// Slack shows people the blocks, so text that differs may never have been
// seen by anyone in the channel.
func (b *slackBuilder) blocks(at string, m map[string]any, author string, trust envelope.Trust) {
	v, ok := m["blocks"]
	if !ok || v == nil {
		return
	}
	b.consume(at+".blocks", v)
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	rendered := make([]string, len(list))
	for i, bl := range list {
		rendered[i] = renderBlock(bl)
	}
	all := strings.Join(rendered, "\n")
	text, _ := m["text"].(string)
	if text != "" && strings.TrimSpace(all) != "" {
		same := sameContent(decodeMrkdwn(text), all)
		if !b.quiet {
			b.ev.Structural[at+".blocks_match_text"] = same
		}
		if same {
			return
		}
	}
	for i, t := range rendered {
		b.add(fmt.Sprintf("%s.blocks[%d]", at, i), t, author, trust)
	}
}

// attachments delivers every piece of text in v with an unknown author.
// Slack fills attachments with link previews and quoted messages, which are
// other people's words, and nothing reliable tells those from the sender's.
func (b *slackBuilder) attachments(at string, v any) {
	b.consume(at, v)
	b.quiet = true
	defer func() { b.quiet = false }()
	var walk func(at string, v any)
	walk = func(at string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, k := range textFirst(t) {
				if slackSkip[k] || slackAttachmentSkip[k] {
					continue
				}
				p := at + "." + k
				if strings.ContainsAny(k, ".[]") {
					p = at + `["` + k + `"]`
				}
				switch k {
				case "blocks":
					b.blocks(at, t, "", envelope.TrustUnknown)
				case "metadata":
					b.metadata(p, t[k], "", envelope.TrustUnknown)
				case "files":
					b.files(p, t[k], "", "", envelope.TrustUnknown)
				default:
					walk(p, t[k])
				}
			}
		case []any:
			for i, c := range t {
				walk(fmt.Sprintf("%s[%d]", at, i), c)
			}
		case bool, nil:
		default:
			b.add(at, decodeMrkdwn(str(t)), "", envelope.TrustUnknown)
		}
	}
	walk(at, v)
}

// files delivers names, titles and any other text about shared files. The
// name and title take the uploader's trust, or that of a less trusted editor;
// previews, email headers and the like may be anyone's words.
func (b *slackBuilder) files(at string, v any, poster, posterID string, posterTrust envelope.Trust) {
	if v == nil {
		return
	}
	b.consume(at, v)
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	if !b.quiet {
		b.structuralList(at, list, "id")
	}
	for i, e := range list {
		p := fmt.Sprintf("%s[%d]", at, i)
		f, ok := e.(map[string]any)
		if !ok {
			b.text(p, e, "", envelope.TrustUnknown)
			continue
		}
		author, trust := "", envelope.TrustUnknown
		if user := slackStr(f["user"]); user != "" {
			author, trust = user, b.s.userTrust(user, teamClaims(f), b.shared)
			if user == poster {
				author, trust = posterID, posterTrust
			}
			// Others can edit some files, title included.
			editors, _ := f["editors"].([]any)
			for _, e := range append([]any{f["editor"], f["last_editor"]}, editors...) {
				if id := slackStr(e); id != "" && id != user {
					trust = envelope.Lowest([]envelope.Trust{trust, b.s.userTrust(id, nil, b.shared)})
				}
			}
		}
		// The title of a linked document or a forwarded email was written
		// outside Slack.
		if f["is_external"] == true || f["filetype"] == "email" {
			author, trust = "", envelope.TrustUnknown
		}
		for _, k := range textFirst(f) {
			switch {
			case k == "name" || k == "title":
				b.text(p+"."+k, f[k], author, trust)
			case !slackSkip[k] && !slackFileSkip(k):
				if _, isBool := f[k].(bool); !isBool {
					b.text(p+"."+k, f[k], "", envelope.TrustUnknown)
				}
			}
		}
	}
}

// author says who wrote a message and how far they are trusted.
func (b *slackBuilder) author(m map[string]any) (string, envelope.Trust) {
	user := slackStr(m["user"])
	if ids, bot := botIDs(m); bot {
		// Never the trust of the team or the user it posts as: a bot
		// relays text that others wrote.
		var known []envelope.Trust
		for _, id := range ids {
			if t, ok := b.s.bots[id]; ok {
				known = append(known, t)
			}
		}
		if len(ids) == 0 {
			return "", envelope.TrustUnknown
		}
		if len(known) == 0 {
			return ids[0], envelope.TrustExternal
		}
		return ids[0], envelope.Lowest(known)
	}
	trust := b.s.userTrust(user, teamClaims(m), b.shared)
	if p, ok := m["edited"].(map[string]any); ok {
		if editor := slackStr(p["user"]); editor != "" && editor != user {
			trust = envelope.Lowest([]envelope.Trust{trust, b.s.userTrust(editor, nil, b.shared)})
		}
	}
	return user, trust
}

// botIDs lists the bot and app ids a message carries, bot id first, and
// reports whether an app posted it.
func botIDs(m map[string]any) ([]string, bool) {
	profile, _ := m["bot_profile"].(map[string]any)
	var ids []string
	for _, v := range []any{m["bot_id"], profile["id"], m["app_id"], profile["app_id"]} {
		if id := slackStr(v); id != "" && !has(ids, id) {
			ids = append(ids, id)
		}
	}
	if m["user"] == slackbotUser {
		ids = append(ids, slackbotUser)
	}
	name, _ := m["username"].(string)
	return ids, len(ids) > 0 || profile != nil || m["subtype"] == "bot_message" || name != ""
}

// claims are the workspaces a message or file says its author belongs to.
type claims struct {
	teams []string
	// author is true when a key that only describes the author is among
	// them, rather than just "team".
	author bool
}

func teamClaims(m map[string]any) *claims {
	profile, _ := m["user_profile"].(map[string]any)
	c := &claims{}
	for i, v := range []any{m["team"], m["user_team"], m["source_team"], profile["team"]} {
		if v == nil || v == "" {
			continue
		}
		c.teams = append(c.teams, slackStr(v)) // "" for a malformed id: matches no config entry
		c.author = c.author || i > 0
	}
	return c
}

// userTrust applies the config to one person. trusted_users wins. Otherwise
// the author gets the lowest trust among the workspaces named for them, and
// in a channel shared with other organisations "team" alone is not enough.
// The workspace that received the event (team_id) is never used.
func (s *slack) userTrust(user string, c *claims, shared bool) envelope.Trust {
	if user == "" {
		return envelope.TrustUnknown
	}
	if c == nil {
		c = &claims{}
	}
	// With only an ambiguous "team" the workspace is not established.
	if len(c.teams) > 0 && (!shared || c.author) {
		pinned := true
		for _, t := range c.teams {
			pinned = pinned && t == c.teams[0]
		}
		if t, ok := s.users[c.teams[0]+"/"+user]; ok && pinned {
			return t
		}
	}
	if t, ok := s.users[user]; ok {
		return t
	}
	if len(c.teams) == 0 {
		return envelope.TrustUnknown
	}
	var all []envelope.Trust
	for _, team := range c.teams {
		t, ok := s.teams[team]
		if !ok || (shared && !c.author) {
			t = envelope.TrustExternal
		}
		all = append(all, t)
	}
	return envelope.Lowest(all)
}

// slackStr returns v if it is an identifier, and "" otherwise.
func slackStr(v any) string {
	if s, ok := v.(string); ok && reSlackID.MatchString(s) {
		return s
	}
	return ""
}

func has(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return s != ""
		}
	}
	return false
}

var (
	reSlackBroadcast = regexp.MustCompile(`<!(here|channel|everyone)(?:\|[^<>\n]*)?>`)
	reSlackSpecial   = regexp.MustCompile(`<!((?:subteam|date)\^[^<>]*)>`)
	slackUnescape    = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&")
)

// decodeMrkdwn turns Slack's wire form into what people saw, as far as the
// sanitizer needs it. <!here>, <!subteam^…> and <!date^…> look like HTML
// comments and would be removed as hidden text, so they become @here and
// {!subteam^…}. &lt; &gt; &amp; are unescaped so that, for example, an
// escaped <|im_start|> is recognised. Mentions and links stay as <@U123> and
// <https://…|label>.
func decodeMrkdwn(s string) string {
	if strings.Contains(s, "<!") {
		s = reSlackBroadcast.ReplaceAllString(s, "@$1")
		s = reSlackSpecial.ReplaceAllString(s, "{!$1}")
	}
	return slackUnescape.Replace(s)
}

// slackSkip are keys inside blocks, attachments and files that hold styling
// or ids nobody sees. Every other key counts as text, so a new kind of
// block or attachment is delivered rather than lost.
var slackSkip = set("type", "block_id", "action_id", "callback_id", "style", "color", "indent", "offset", "border",
	"team", "team_id", "channel", "channel_id", "ts", "image_width", "image_height", "image_bytes")

var slackAttachmentSkip = set("id", "mrkdwn_in", "author_id", "author_icon", "footer_icon", "service_icon", "app_id", "bot_id",
	"bot_team_id", "channel_team", "msg_subtype", "file_id", "size", "mimetype", "thumb_url", "thumb_width", "thumb_height",
	"video_html", "video_html_width", "video_html_height")

var slackFileKeysSkip = set("id", "user", "user_team", "source_team", "bot_id", "bot_user_id", "created", "timestamp",
	"updated", "mimetype", "filetype", "pretty_type", "size", "mode", "external_type", "external_id", "edit_link", "permalink",
	"permalink_public", "shares", "channels", "groups", "ims", "pinned_to", "comments_count", "num_stars", "lines", "lines_more",
	"media_display_type", "file_access", "access", "state", "subtype", "original_w", "original_h", "image_exif_rotation", "duration_ms",
	"deanimate", "deanimate_gif", "pjpeg", "converted_pdf", "mp4", "mp4_low", "aac", "acc", "vtt", "hls", "hls_embed",
	"audio_wave_samples", "preview_highlight", "teams_shared_with", "last_editor", "editor", "editors", "editors_count", "edit_timestamp")

func slackFileSkip(k string) bool {
	return slackFileKeysSkip[k] || strings.HasPrefix(k, "thumb_") || strings.HasPrefix(k, "url_")
}

func set(keys ...string) map[string]bool {
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out
}

// textFirst sorts keys, with the ones read first in front.
func textFirst(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	rank := func(k string) int {
		switch k {
		case "title":
			return 0
		case "text":
			return 1
		}
		return 2
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := rank(keys[i]), rank(keys[j]); a != b {
			return a < b
		}
		return keys[i] < keys[j]
	})
	return keys
}

// renderBlock writes the text of a Block Kit block, one line per piece.
// Pieces of a rich text line are joined, so text split over several styled
// elements cannot hide a token from the sanitizer.
func renderBlock(v any) string {
	m, _ := v.(map[string]any)
	return strings.Join(blockLines(nil, v, m["type"] == "rich_text"), "\n")
}

// blockLines appends the text under v to out. raw is set inside rich text,
// which Slack does not escape.
func blockLines(out []string, v any, raw bool) []string {
	switch t := v.(type) {
	case map[string]any:
		inline := false
		switch t["type"] {
		case "rich_text_section", "rich_text_preformatted", "rich_text_quote":
			if elements, ok := t["elements"].([]any); ok && raw {
				inline = true
				var line strings.Builder
				for _, e := range elements {
					line.WriteString(inlineText(e))
				}
				out = append(out, line.String())
			}
		}
		for _, k := range textFirst(t) {
			if !slackSkip[k] && (!inline || k != "elements") {
				out = blockLines(out, t[k], raw)
			}
		}
	case []any:
		for _, c := range t {
			out = blockLines(out, c, raw)
		}
	case bool, nil:
	default:
		s := str(t)
		if !raw {
			s = decodeMrkdwn(s)
		}
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// inlineText writes one rich text element the way Slack writes it in the
// message's text, after decodeMrkdwn.
func inlineText(v any) string {
	m, _ := v.(map[string]any)
	field := func(k string) string { s, _ := m[k].(string); return s }
	switch m["type"] {
	case "text":
		return field("text")
	case "link":
		if field("text") != "" {
			return "<" + field("url") + "|" + field("text") + ">"
		}
		return "<" + field("url") + ">"
	case "user":
		return "<@" + field("user_id") + ">"
	case "channel":
		return "<#" + field("channel_id") + ">"
	case "usergroup":
		return "{!subteam^" + field("usergroup_id") + "}"
	case "broadcast":
		return "@" + field("range")
	case "emoji":
		return ":" + field("name") + ":"
	}
	return strings.Join(blockLines(nil, v, true), " ")
}

// sameContent reports whether blocks say what text says. White space is
// ignored, and text may have extra formatting marks (*bold*, > quote, list
// bullets) that blocks express as styles. Everything else must be equal, so
// leaving the blocks out loses nothing.
func sameContent(text, blocks string) bool {
	squash := func(s string) []rune {
		return []rune(strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, s))
	}
	rest := squash(blocks)
	for _, r := range squash(text) {
		switch {
		case len(rest) > 0 && rest[0] == r:
			rest = rest[1:]
		case !strings.ContainsRune("*_~`>•◦▪\uFE0E", r):
			return false
		}
	}
	return len(rest) == 0
}
