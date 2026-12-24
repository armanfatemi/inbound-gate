// Package sanitize removes hidden and active content from authored text.
//
// The sanitizer removes what a human reviewer would not see but a model
// would read: invisible and control characters, HTML comments and hidden
// elements, markdown that does not render, and chat-template tokens. It does
// not judge whether visible text is malicious; that is not a job a
// deterministic tool can do.
//
// Comments, hidden and active elements and role tokens are removed inside
// markdown code blocks too. Exempting code would be safer for legitimate
// examples but unsafe overall: an HTML comment that opens before a code
// fence hides the fence too. Over-removal is reported in the modifications,
// so the consumer can see the text changed. The rules for definitions, text
// attributes, fallback text and "<?" skip code, but only code that is
// certain to be code (see codeRegions).
//
// Text that some renderers hide and others show, and that is common in
// ordinary writing, is kept and reported as a signal (see signals.go).
//
// Steps repeat until the text stops changing, so removing one construct
// cannot assemble another (for example a comment splitting a token).
package sanitize

import (
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

// Modification kinds, in the order they are reported.
const (
	KindInvalidUTF8     = "invalid_utf8_replaced"
	KindNormalized      = "unicode_normalized"
	KindControl         = "control_chars_removed"
	KindInvisible       = "invisible_chars_removed"
	KindBidi            = "bidi_controls_removed"
	KindTag             = "tag_chars_removed"
	KindVariation       = "variation_selectors_removed"
	KindHTMLComment     = "html_comments_removed"
	KindHiddenHTML      = "hidden_html_removed"
	KindActiveHTML      = "active_html_removed"
	KindMarkdownHidden  = "markdown_hidden_removed"
	KindLinkTitles      = "link_titles_removed"
	KindEmptyLinks      = "empty_links_removed"
	KindImageAlt        = "image_alt_removed"
	KindLinksDefanged   = "links_defanged"
	KindLinksRemoved    = "links_removed"
	KindImagesRemoved   = "images_removed"
	KindRoleTokens      = "role_tokens_removed"
	KindBracketsEscaped = "angle_brackets_escaped"
	KindTruncated       = "truncated"

	// Signals: found and left in place. See signals.go.
	KindUnrendered   = "unrendered_text_found"
	KindLinkMismatch = "link_text_mismatch_found"
)

var kindOrder = []string{
	KindInvalidUTF8, KindNormalized, KindControl, KindInvisible, KindBidi, KindTag, KindVariation,
	KindHTMLComment, KindHiddenHTML, KindActiveHTML, KindMarkdownHidden, KindLinkTitles, KindEmptyLinks,
	KindImageAlt, KindLinksDefanged, KindLinksRemoved, KindImagesRemoved, KindRoleTokens,
	KindBracketsEscaped, KindTruncated, KindUnrendered, KindLinkMismatch,
}

// Kinds returns every modification kind the sanitizer can report.
func Kinds() []string { return append([]string(nil), kindOrder...) }

// Options select the steps. Character cleaning and normalization always run.
type Options struct {
	HTML       bool
	Markdown   bool
	RoleTokens bool
	ImageAlt   bool   // strip image alt text
	Links      string // keep, defang or remove
	Images     string // keep or remove
	MaxChars   int    // 0 means no limit

	code *codeCache // set by Clean
}

// FromConfig converts the config block to Options.
func FromConfig(c config.Sanitize) Options {
	return Options{
		HTML:       c.HTML,
		Markdown:   c.Markdown,
		RoleTokens: c.RoleTokens,
		ImageAlt:   c.ImageAlt,
		Links:      c.Links,
		Images:     c.Images,
		MaxChars:   c.MaxFieldChars,
	}
}

// Defaults returns the options used when nothing is configured.
func Defaults() Options { return FromConfig(config.DefaultSanitize()) }

// Result is the sanitized text and what was changed.
type Result struct {
	Text          string
	Modifications []envelope.Modification
	Truncated     bool
}

type counts map[string]int

func (c counts) add(kind string, n int) {
	if n > 0 {
		c[kind] += n
	}
}

// maxRounds bounds the repeat-until-stable loop. Input that still changes
// after this many rounds is adversarial; its angle brackets are escaped so
// no HTML or token can survive, and one final round runs.
const maxRounds = 8

// Clean sanitizes s.
func Clean(s string, o Options) Result {
	c := counts{}
	o.code = &codeCache{}

	// Bound the work: text far beyond the limit is cut before cleaning.
	// Cleaning only removes text, so a generous margin keeps the result the
	// same for any realistic input.
	preCut := 0
	if o.MaxChars > 0 && len(s) > preCutFactor*o.MaxChars {
		if n := utf8.RuneCountInString(s); n > preCutFactor*o.MaxChars {
			s, preCut = truncate(s, preCutFactor*o.MaxChars)
		}
	}

	if !utf8.ValidString(s) {
		before := s
		s = strings.ToValidUTF8(s, "\uFFFD")
		if s != before {
			c.add(KindInvalidUTF8, 1)
		}
	}

	s = settle(s, o, c)

	truncated := preCut > 0
	c.add(KindTruncated, preCut)
	if o.MaxChars > 0 && utf8.RuneCountInString(s) > o.MaxChars {
		cut, removed := truncate(s, o.MaxChars)
		truncated = true
		c.add(KindTruncated, removed)
		// The cut can hide text that was visible: a footnote whose reference
		// is gone, for example.
		s = settle(cut, o, c)
	}
	addSignals(s, o, c)

	return Result{Text: s, Modifications: c.list(), Truncated: truncated}
}

// settle runs pass until the text stops changing.
func settle(s string, o Options, c counts) string {
	for round := 0; round < maxRounds; round++ {
		next := pass(s, o, c)
		if next == s {
			return s
		}
		s = next
	}
	return neutralise(s, o, c)
}

// neutralise is the last resort for text that never settles: every angle
// bracket becomes a look-alike, so no markup can remain.
func neutralise(s string, o Options, c counts) string {
	n := strings.Count(s, "<") + strings.Count(s, ">")
	s = strings.NewReplacer("<", "\u2039", ">", "\u203A").Replace(s)
	c.add(KindBracketsEscaped, n)
	return pass(s, o, c)
}

// preCutFactor: input longer than this many times MaxChars is cut before
// cleaning.
const preCutFactor = 4

// normalize is NFC without the joiners the library inserts into runs of more
// than 30 combining marks. Those are not the author's, so they are not
// reported as hidden characters.
func normalize(s string) string {
	return strings.ReplaceAll(norm.NFC.String(s), "\u034F", "")
}

// lineBreaks turns a carriage return without a line feed into a line feed,
// which is what it is in Markdown. The steps after it look for "\n" only.
func lineBreaks(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\x00") // control characters are gone by now
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\x00", "\r\n")
}

// pass runs every step once.
func pass(s string, o Options, c counts) string {
	s = cleanChars(s, c)
	if n := normalize(lineBreaks(s)); n != s {
		s = n
		c.add(KindNormalized, 1)
	}
	if o.HTML || o.Markdown || o.Links != "keep" || o.Images != "keep" || o.ImageAlt {
		if o.HTML {
			s = invisibleEntities(s, c)
			s = cleanHTML(s, o, c)
		}
		s = cleanMarkdown(s, o, c)
	}
	if o.RoleTokens {
		s = removeRoleTokens(s, c)
	}
	return s
}

func truncate(s string, max int) (string, int) {
	total := utf8.RuneCountInString(s)
	i := 0
	for n := 0; n < max; n++ {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return s[:i], total - max
}

func (c counts) list() []envelope.Modification {
	if len(c) == 0 {
		return nil
	}
	rank := map[string]int{}
	for i, k := range kindOrder {
		rank[k] = i
	}
	out := make([]envelope.Modification, 0, len(c))
	for k, n := range c {
		out = append(out, envelope.Modification{Kind: k, Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return rank[out[i].Kind] < rank[out[j].Kind] })
	return out
}

// CharsOnly cleans text that is not markup: invalid UTF-8, normalisation
// and hidden or control characters, with no HTML or Markdown handling. The
// gate uses it for structural values.
var CharsOnly = Options{Links: "keep", Images: "keep"}
