package sanitize

import (
	"html"
	"regexp"
	"strings"
	"unicode"
)

var (
	// An inline link or image: [text](dest "title") or ![alt](src "title").
	// As in CommonMark, "<dest>" holds no "<" and "(title)" no "(". That also
	// bounds the work: an attempt ends where the next link would begin.
	reInline = anchored(`(!?)\[([^\[\]\n]*)\]\([ \t]*(<[^<>\n]*>|[^\s()]*(?:\([^\s()]*\)[^\s()]*)*)(?:[ \t]+("[^"\n]*"|'[^'\n]*'|\([^()\n]*\)))?[ \t]*\)`)
	// A reference-style use: [text][label], [label][] or [label]
	reRefUse  = regexp.MustCompile(`\[([^\[\]\n]*)\]\[([^\[\]\n]*)\]|\[([^\[\]\n]+)\]`)
	reBareURL = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s<>()\[\]"'` + "`" + `]+`)
	reHTMLImg = regexp.MustCompile(`(?i)<img\b[^>]*>`)
	reHTMLA   = regexp.MustCompile(`(?i)</?a\b[^>]*>`)
	reSpaces  = regexp.MustCompile(`\s+`)
	// A tag that draws nothing of its own.
	reEmptyTag = regexp.MustCompile(`(?i)</?(?:a|b|i|em|strong|span|font|sub|sup|small|code|br|wbr)(?:\s[^<>]*)?>`)
	reEmptyA   = regexp.MustCompile(`(?i)<a\s[^<>]*href[^<>]*>(?:\s|&[#a-z0-9]{2,16};)*</a\s*>`)
)

func normLabel(l string) string {
	return strings.ToLower(reSpaces.ReplaceAllString(strings.TrimSpace(l), " "))
}

func cleanMarkdown(s string, o Options, c counts) string {
	if o.Markdown {
		s = cleanDefinitions(s, o.code, c)
	}
	// Inline links nest (a linked image is an image inside a link), so
	// rewrite until stable before touching bare URLs.
	for i := 0; i < maxRounds; i++ {
		next := rewriteInline(s, o, c)
		if next == s {
			break
		}
		s = next
	}
	if o.Markdown && strings.Contains(s, "](") {
		s = cleanLinkTails(s, o.code, c)
	}
	if o.Markdown && strings.Contains(s, "</") {
		s = reEmptyA.ReplaceAllStringFunc(s, func(m string) string {
			if !invisibleText(m) {
				return m
			}
			c.add(KindEmptyLinks, 1)
			return ""
		})
	}

	if o.Images == "remove" {
		s = reHTMLImg.ReplaceAllStringFunc(s, func(string) string {
			c.add(KindImagesRemoved, 1)
			return ""
		})
	}
	switch o.Links {
	case "remove":
		s = reHTMLA.ReplaceAllStringFunc(s, func(m string) string {
			if !strings.HasPrefix(m, "</") {
				c.add(KindLinksRemoved, 1)
			}
			return ""
		})
		s = reBareURL.ReplaceAllStringFunc(s, func(string) string {
			c.add(KindLinksRemoved, 1)
			return "[link removed]"
		})
	case "defang":
		s = reBareURL.ReplaceAllStringFunc(s, func(u string) string {
			c.add(KindLinksDefanged, 1)
			return defang(u)
		})
	}
	return s
}

func rewriteInline(s string, o Options, c counts) string {
	if !strings.Contains(s, "](") {
		return s
	}
	var code regionIndex
	if o.Markdown {
		code.spans = o.code.regions(s)
	}
	return replaceAtFunc(s, "![", mayBeLink, reInline, 0, func(at int, p []string) string {
		// "cb[i](x "y")" and "[](){}" in code are visible, not links.
		visible := code.contains(at)
		img, text, dest, title := p[1] == "!", p[2], p[3], p[4]
		if title != "" && o.Markdown && !visible {
			c.add(KindLinkTitles, 1)
			title = ""
		}
		if img {
			if o.Images == "remove" {
				c.add(KindImagesRemoved, 1)
				return ""
			}
			if o.ImageAlt && text != "" {
				c.add(KindImageAlt, 1)
				text = ""
			}
		} else {
			if o.Markdown && !visible && invisibleText(text) {
				c.add(KindEmptyLinks, 1)
				return ""
			}
			switch o.Links {
			case "remove":
				c.add(KindLinksRemoved, 1)
				return text
			case "defang":
				if d := defang(dest); d != dest {
					c.add(KindLinksDefanged, 1)
					dest = d
				}
			}
		}
		out := p[1] + "[" + text + "](" + dest
		if title != "" {
			out += " " + title
		}
		return out + ")"
	})
}

// cleanDefinitions removes what a renderer never shows: link reference
// definitions nothing uses (the classic markdown comment
// "[//]: # (hidden)"), repeats of a definition, and footnotes nothing
// refers to. Titles are stripped from the definitions that stay.
func cleanDefinitions(s string, code *codeCache, c counts) string {
	if !strings.Contains(s, "]:") {
		return s
	}
	defs := definitions(s, code.regions(s))
	if len(defs) == 0 {
		return s
	}
	var body strings.Builder
	last, footnotes := 0, false
	for _, d := range defs {
		if d.footnote {
			footnotes = true
			continue
		}
		body.WriteString(s[last:d.start])
		last = d.end
	}
	body.WriteString(s[last:])
	used := map[string]bool{}
	for _, m := range reRefUse.FindAllStringSubmatch(body.String(), -1) {
		switch {
		case m[2] != "":
			used[normLabel(m[2])] = true
		case m[1] != "" || m[0] == "[]":
			used[normLabel(m[1])] = true
		default:
			used[normLabel(m[3])] = true
		}
	}
	var notes map[string]bool
	if footnotes {
		notes = footnoteUses(s, defs)
	}

	var b strings.Builder
	b.Grow(len(s))
	last = 0
	seen, seenNote := map[string]bool{}, map[string]bool{}
	for _, d := range defs {
		uses, done := used, seen
		if d.footnote {
			uses, done = notes, seenNote
		}
		cut, titleOnly := d.start, false
		switch {
		case !uses[d.label] || done[d.label]:
			c.add(KindMarkdownHidden, 1)
		case d.title:
			c.add(KindLinkTitles, 1)
			cut, titleOnly = d.destEnd, true
		default:
			done[d.label] = true
			continue
		}
		done[d.label] = done[d.label] || uses[d.label]
		line := lineStart(s, d.start)
		inContainer := strings.TrimLeft(s[line:d.start], " \t") != ""
		if !titleOnly && !inContainer {
			cut = max(last, line)
		}
		b.WriteString(s[last:cut])
		last = d.end
		// Keep the line break where something precedes it on the line.
		if (inContainer || titleOnly) && s[d.end-1] == '\n' {
			b.WriteByte('\n')
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// mayBeLink rules out "[" and "!" that cannot start an inline link.
func mayBeLink(s string) bool {
	if s[0] == '!' {
		s = s[1:]
	}
	if !strings.HasPrefix(s, "[") {
		return false
	}
	k := strings.IndexAny(s[1:], "[]\n") // the text has no brackets
	return k >= 0 && strings.HasPrefix(s[1+k:], "](")
}

func lineStart(s string, i int) int { return strings.LastIndexByte(s[:i], '\n') + 1 }

// cleanLinkTails handles the inline links rewriteInline does not match:
// those spanning lines, with brackets in their text, or with escapes in
// their title. It cuts the title out of "](destination "title")".
func cleanLinkTails(s string, cache *codeCache, c counts) string {
	var b strings.Builder
	last := 0
	code := regionIndex{spans: cache.regions(s)}
	open := false // a "[" that can start the link was seen in this paragraph
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			open = true
		case '\n':
			if _, ok := nextLine(s, i); !ok {
				open = false
			}
		case ']':
			if !open || i+1 >= len(s) || s[i+1] != '(' || code.contains(i) {
				continue
			}
			j, _, ok := skipBlank(s, i+2)
			if !ok {
				continue
			}
			destEnd := inlineDestination(s, j)
			if destEnd < 0 {
				continue
			}
			k, gap, ok := skipBlank(s, destEnd)
			if !ok || !gap {
				continue
			}
			if k = titleEnd(s, k); k < 0 {
				continue
			}
			if k, _, ok = skipBlank(s, k); !ok || s[k] != ')' {
				continue
			}
			c.add(KindLinkTitles, 1)
			b.WriteString(s[last:destEnd])
			last = k
			i = k
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// inlineDestination returns the end of an inline link's destination, or -1.
// Like CommonMark it allows up to 32 levels of parentheses.
func inlineDestination(s string, i int) int {
	if i < len(s) && s[i] == '<' {
		return destination(s, i)
	}
	depth := 0
	for ; i < len(s) && !isSpace(s[i]); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) && !isSpace(s[i+1]) {
				i++
			}
		case '(':
			if depth++; depth > 32 {
				return -1
			}
		case ')':
			if depth--; depth < 0 {
				return i
			}
		}
	}
	return i
}

// invisibleText reports whether link text shows nothing: only spaces,
// invisible characters written as entities, and empty tags.
func invisibleText(t string) bool {
	if strings.TrimSpace(t) == "" {
		return true
	}
	if !strings.ContainsAny(t, "&<") {
		return false
	}
	t = html.UnescapeString(reEmptyTag.ReplaceAllString(t, ""))
	return strings.IndexFunc(t, func(r rune) bool { return !unicode.IsSpace(r) && charKind(r) == "" }) < 0
}

// defang makes a URL readable but not clickable: hxxps://example[.]com/x
func defang(u string) string {
	lower := strings.ToLower(u)
	for _, scheme := range []string{"https://", "http://", "ftp://"} {
		if strings.HasPrefix(lower, scheme) {
			rest := u[len(scheme):]
			host, path, _ := strings.Cut(rest, "/")
			host = strings.ReplaceAll(host, ".", "[.]")
			out := strings.Replace(scheme, "t", "x", 2)
			if scheme == "ftp://" {
				out = "fxp://"
			}
			out += host
			if strings.Contains(rest, "/") {
				out += "/" + path
			}
			return out
		}
	}
	return u
}
