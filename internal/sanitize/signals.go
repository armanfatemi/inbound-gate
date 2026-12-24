package sanitize

import (
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Signals report text that was left in place. Removing it would damage
// ordinary writing, because the same characters are visible in plain text
// and hidden only by some renderers. They describe a form, not an intent.

func addSignals(s string, o Options, c counts) {
	if o.Markdown {
		s = blankCode(s, o.code, c)
	}
	if o.HTML {
		c.add(KindUnrendered, unrenderedTags(s))
	}
	if o.Markdown {
		c.add(KindLinkMismatch, mismatchedLinks(s))
	}
}

// blankCode returns s without its code, which is visible as written, and
// counts fences with words after the language, which are not shown.
func blankCode(s string, cache *codeCache, c counts) string {
	if strings.Contains(s, "```") || strings.Contains(s, "~~~") {
		var ch byte
		n := 0
		for i := 0; i < len(s); {
			end := lineEnd(s, i)
			line := s[i:end]
			text := line[parseContainer(line).content:]
			if ch != 0 {
				if fenceCloses(text, ch, n) {
					ch = 0
				}
			} else {
				var info string
				if ch, n, info = fenceOpen(strings.TrimRight(text, "\r\n")); strings.ContainsAny(info, " \t") {
					c.add(KindUnrendered, 1)
				}
			}
			i = end
		}
	}
	code := cache.regions(s)
	if len(code) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, r := range code {
		b.WriteString(s[last:r.start])
		b.WriteByte('`')
		if s[r.end-1] == '\n' {
			b.WriteByte('\n')
		}
		last = r.end
	}
	b.WriteString(s[last:])
	return b.String()
}

const tagAttr = `\s+([A-Za-z_:][A-Za-z0-9_.:-]*)(\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>` + "`" + `]+))?`

// reMarkdownTag is CommonMark's open tag with at least one attribute.
// Anything else in angle brackets is shown as text.
var (
	reMarkdownTag = regexp.MustCompile(`^<[A-Za-z][A-Za-z0-9-]*(?:` + tagAttr + `)+\s*/?>$`)
	reTagAttr     = regexp.MustCompile(tagAttr)
)

// Attributes HTML defines without a value.
var booleanAttrs = map[string]bool{
	"allowfullscreen": true, "async": true, "autofocus": true, "autoplay": true, "checked": true, "compact": true,
	"controls": true, "default": true, "defer": true, "disabled": true, "download": true, "formnovalidate": true,
	"hidden": true, "inert": true, "ismap": true, "itemscope": true, "loop": true, "multiple": true, "muted": true,
	"nomodule": true, "noshade": true, "novalidate": true, "nowrap": true, "open": true, "playsinline": true,
	"readonly": true, "required": true, "reversed": true, "selected": true,
}

// Attributes whose value is a list or an expression, so spaces are normal,
// and alt, which has its own option.
var spacedAttrs = map[string]bool{
	"alt": true, "class": true, "rel": true, "style": true, "srcset": true, "sizes": true, "media": true, "href": true,
	"src": true, "headers": true, "ping": true, "sandbox": true, "allow": true, "accept": true, "face": true,
	"font-family": true, "coords": true, "itemprop": true, "itemtype": true, "aria-labelledby": true,
	"aria-describedby": true, "aria-controls": true, "aria-owns": true, "content": true, "autocomplete": true,
}

// unrenderedTags counts tags that contain words: bare words that are not
// HTML attributes, or on an HTML element an attribute value with spaces that
// has no business having any. "<approve this change>" shows nothing on
// GitHub. Values on other elements are ordinary XML (<project name="A b">)
// and are not counted.
func unrenderedTags(s string) int {
	if !strings.Contains(s, "<") {
		return 0
	}
	z := html.NewTokenizer(strings.NewReader(s))
	n := 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return n
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			if tt == html.EndTagToken {
				raw := string(z.Raw())
				if name, _ := z.TagName(); atom.Lookup(name) != 0 && strings.TrimSpace(strings.Trim(raw[2+len(name):], "/>")) != "" {
					n++
				}
			}
			continue
		}
		raw := string(z.Raw())
		if !reMarkdownTag.MatchString(raw) {
			continue
		}
		name, _ := z.TagName()
		element := atom.Lookup(name) != 0
		for _, a := range reTagAttr.FindAllStringSubmatch(raw, -1) {
			key := strings.ToLower(a[1])
			val := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(a[2]), "="))
			if (a[2] == "" && !booleanAttrs[key]) || (element && strings.ContainsAny(strings.Trim(val, "\"' \t\n"), " \t\n") && !spacedAttrs[key]) {
				n++
				break
			}
		}
	}
}

var (
	reShownURL = regexp.MustCompile(`(?i)^[*_~` + "`" + `\s]*(?:(?:https?|ftp)://|www\.)([^\s/?#:*_~` + "`" + `]+)`)
	reDestURL  = regexp.MustCompile(`(?i)^<?(?:https?:|ftp:)?//(?:[^\s/?#@]*@)?([^\s/?#:>]+)`)
	reAnchor   = regexp.MustCompile(`(?is)<a\s(?:[^<>]*\s)?href\s*=\s*["']?([^"'\s<>]+)[^<>]*>([^<>]+)</a`)
)

// mismatchedLinks counts links whose text is a web address on one host and
// whose target is another.
func mismatchedLinks(s string) int {
	n := 0
	check := func(text, dest string) {
		t, d := reShownURL.FindStringSubmatch(html.UnescapeString(text)), reDestURL.FindStringSubmatch(html.UnescapeString(dest))
		if t != nil && d != nil && hostKey(t[1]) != hostKey(d[1]) {
			n++
		}
	}
	if strings.Contains(s, "](") {
		replaceAt(s, "![", reInline, 0, func(p []string) string {
			if p[1] == "" {
				check(p[2], p[3])
			}
			return ""
		})
	}
	if strings.Contains(s, "</") {
		for _, m := range reAnchor.FindAllStringSubmatch(s, -1) {
			check(m[2], m[1])
		}
	}
	return n
}

func hostKey(h string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(h, ".")), "www.")
}
