package sanitize

import (
	"regexp"
	"strings"
)

// Elements removed with their content because they execute, style or embed
// rather than display text.
var activeElements = map[string]bool{
	"script": true, "style": true, "iframe": true, "frame": true, "frameset": true,
	"object": true, "embed": true, "applet": true, "template": true, "noscript": true,
	"svg": true, "math": true, "meta": true, "link": true, "base": true, "title": true,
	"noembed": true, "noframes": true, "xmp": true, "plaintext": true,
}

// Elements whose content is raw text: no nested tags, ends at the first
// closing tag.
var rawTextElements = map[string]bool{
	"script": true, "style": true, "iframe": true, "noscript": true, "title": true,
	"textarea": true, "xmp": true, "noembed": true, "noframes": true, "plaintext": true,
}

var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true, "param": true,
}

var (
	reHiddenAttr  = regexp.MustCompile(`(?i)(?:^|\s)(?:hidden(?:\s|=|/|$)|aria-hidden\s*=\s*["']?true|type\s*=\s*["']?hidden)`)
	reStyleAttr   = regexp.MustCompile(`(?i)\bstyle\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reHiddenStyle = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|font-size\s*:\s*0+(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|$|!|"|')|opacity\s*:\s*0+(?:\.0+)?\s*(?:;|$|!|"|')|color\s*:\s*transparent|(?:^|[;"'\s])(?:max-)?(?:width|height)\s*:\s*0+(?:px)?\s*(?:;|$|!|"|')|clip-path\s*:\s*inset\(\s*(?:50|100)%`)
	reEventAttr   = regexp.MustCompile(`(?i)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	reScriptURL   = regexp.MustCompile(`(?i)\s+(?:href|src|action|formaction|xlink:href|data)\s*=\s*(?:"\s*(?:javascript|vbscript|data):[^"]*"|'\s*(?:javascript|vbscript|data):[^']*'|(?:javascript|vbscript|data):[^\s>]*)`)
)

func cleanHTML(s string, c counts) string {
	s = removeComments(s, c)
	return removeElements(s, c)
}

// removeComments removes <!-- ... -->, abruptly closed <!--> and <!--->,
// and CDATA sections. An unterminated comment hides everything after it.
func removeComments(s string, c counts) string {
	if !strings.Contains(s, "<!") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for {
		k := strings.Index(s[i:], "<!")
		if k < 0 {
			b.WriteString(s[i:])
			return b.String()
		}
		k += i
		rest := s[k:]
		switch {
		case strings.HasPrefix(rest, "<![CDATA["):
			b.WriteString(s[i:k])
			c.add(KindHTMLComment, 1)
			body := rest[len("<![CDATA["):]
			end := strings.Index(body, "]]>")
			if end < 0 {
				return b.String()
			}
			i = k + len("<![CDATA[") + end + 3
		case strings.HasPrefix(rest, "<!--"):
			b.WriteString(s[i:k])
			c.add(KindHTMLComment, 1)
			body := rest[4:]
			switch {
			case strings.HasPrefix(body, ">"):
				i = k + 5
				continue
			case strings.HasPrefix(body, "->"):
				i = k + 6
				continue
			}
			end, n := -1, 0
			if e := strings.Index(body, "--"); e >= 0 {
				// Find the first "-->" or "--!>" at or after the first "--".
				for p := e; p < len(body); {
					q := strings.Index(body[p:], "--")
					if q < 0 {
						break
					}
					p += q
					if strings.HasPrefix(body[p:], "-->") {
						end, n = p, 3
						break
					}
					if strings.HasPrefix(body[p:], "--!>") {
						end, n = p, 4
						break
					}
					p++
				}
			}
			if end < 0 {
				return b.String()
			}
			i = k + 4 + end + n
		default:
			b.WriteString(s[i : k+2])
			i = k + 2
		}
	}
}

// tag is a parsed start tag.
type tag struct {
	start, end int // byte offsets of '<' and just after '>'
	name       string
	attrs      string
	selfClose  bool
}

// parseTag reads a start tag at s[i] == '<'. ok is false if s[i:] is not
// a well-formed start tag.
func parseTag(s string, i int) (t tag, ok bool) {
	j := i + 1
	if j >= len(s) || !isLetter(s[j]) {
		return t, false
	}
	k := j
	for k < len(s) && (isLetter(s[k]) || isDigit(s[k]) || s[k] == '-') {
		k++
	}
	name := strings.ToLower(s[j:k])
	if k < len(s) && s[k] != '>' && s[k] != '/' && !isSpace(s[k]) {
		return t, false // for example <https://...> or <a:b>
	}
	// Find the closing '>' outside quotes.
	var quote byte
	for p := k; p < len(s); p++ {
		ch := s[p]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '>':
			attrs := s[k:p]
			self := strings.HasSuffix(strings.TrimSpace(attrs), "/")
			return tag{start: i, end: p + 1, name: name, attrs: attrs, selfClose: self}, true
		case ch == '<':
			return t, false
		}
	}
	return t, false
}

// elementEnd returns the offset just after the element that starts with t,
// including its closing tag. An unclosed element runs to the end of s.
// lower must be an ASCII-lowercased copy of s with identical byte offsets.
func elementEnd(s, lower string, t tag) int {
	if t.selfClose || voidElements[t.name] {
		return t.end
	}
	open, closeTag := "<"+t.name, "</"+t.name
	depth := 1
	p := t.end
	for p < len(s) {
		nc := strings.Index(lower[p:], closeTag)
		if nc < 0 {
			return len(s)
		}
		nc += p
		if !rawTextElements[t.name] {
			if no := strings.Index(lower[p:nc], open); no >= 0 {
				at := p + no
				if after := at + len(open); after < len(s) && (s[after] == '>' || isSpace(s[after]) || s[after] == '/') {
					depth++
				}
				p = at + len(open)
				continue
			}
		}
		depth--
		gt := strings.IndexByte(s[nc:], '>')
		if gt < 0 {
			return len(s)
		}
		p = nc + gt + 1
		if depth == 0 {
			return p
		}
	}
	return len(s)
}

func isHidden(attrs string) bool {
	if reHiddenAttr.MatchString(attrs) {
		return true
	}
	for _, m := range reStyleAttr.FindAllStringSubmatch(attrs, -1) {
		if reHiddenStyle.MatchString(m[1]) {
			return true
		}
	}
	return false
}

func removeElements(s string, c counts) string {
	if !strings.Contains(s, "<") {
		return s
	}
	lower := asciiLower(s)
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		lt := strings.IndexByte(s[i:], '<')
		if lt < 0 {
			b.WriteString(s[i:])
			break
		}
		lt += i
		b.WriteString(s[i:lt])
		t, ok := parseTag(s, lt)
		if !ok {
			b.WriteByte('<')
			i = lt + 1
			continue
		}
		switch {
		case activeElements[t.name]:
			c.add(KindActiveHTML, 1)
			i = elementEnd(s, lower, t)
		case isHidden(t.attrs):
			c.add(KindHiddenHTML, 1)
			i = elementEnd(s, lower, t)
		default:
			attrs := t.attrs
			if stripped := reEventAttr.ReplaceAllString(attrs, ""); stripped != attrs {
				c.add(KindActiveHTML, len(reEventAttr.FindAllString(attrs, -1)))
				attrs = stripped
			}
			if stripped := reScriptURL.ReplaceAllString(attrs, ""); stripped != attrs {
				c.add(KindActiveHTML, len(reScriptURL.FindAllString(attrs, -1)))
				attrs = stripped
			}
			b.WriteString(s[t.start : t.start+1+len(t.name)])
			b.WriteString(attrs)
			b.WriteByte('>')
			i = t.end
		}
	}
	return b.String()
}

// asciiLower lowercases ASCII letters only, so byte offsets are preserved
// (strings.ToLower can change the length of some non-ASCII text).
func asciiLower(s string) string {
	b := []byte(s)
	for i, ch := range b {
		if ch >= 'A' && ch <= 'Z' {
			b[i] = ch + 32
		}
	}
	return string(b)
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
func isDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isSpace(b byte) bool  { return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' }
