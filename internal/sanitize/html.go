package sanitize

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// Elements removed with their content because they execute, style or embed
// rather than display text.
var activeElements = map[string]bool{
	"script": true, "style": true, "iframe": true, "frame": true, "frameset": true,
	"object": true, "embed": true, "applet": true, "template": true, "noscript": true,
	"svg": true, "math": true, "meta": true, "link": true, "base": true, "title": true,
	"noembed": true, "noframes": true, "xmp": true, "plaintext": true,
}

var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true, "param": true,
}

var (
	reHiddenStyle = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|font-size\s*:\s*0+(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|$|!|"|')|opacity\s*:\s*0+(?:\.0+)?\s*(?:;|$|!|"|')|color\s*:\s*transparent|(?:^|[;"'\s])(?:max-)?(?:width|height)\s*:\s*0+(?:px)?\s*(?:;|$|!|"|')|clip-path\s*:\s*inset\(\s*(?:50|100)%`)
)

func cleanHTML(s string, c counts) string {
	s = removeProcessingInstructions(s, c)
	s = removeComments(s, c)
	return removeElements(s, c)
}

// removeProcessingInstructions removes "<?...?>". Markdown renderers hide
// everything up to "?>" and browsers up to the first ">"; the longer span
// is removed so neither shows less than the agent reads. Unterminated, it
// hides the rest.
func removeProcessingInstructions(s string, c counts) string {
	if !strings.Contains(s, "<?") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for {
		k := strings.Index(s, "<?")
		if k < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:k])
		c.add(KindHTMLComment, 1)
		rest := s[k+2:]
		end := strings.Index(rest, "?>")
		if end >= 0 {
			end += 2
		} else if end = strings.IndexByte(rest, '>'); end >= 0 {
			end++
		} else {
			return b.String()
		}
		s = rest[end:]
	}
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

// removeElements tokenizes s the way a browser does (golang.org/x/net/html
// implements the HTML5 tokenizer, in linear time) and drops active
// elements, hidden elements with their content, comments the tokenizer
// finds (bogus comments such as "<!x>" and "</ x>", and doctypes), event
// handler attributes and script URLs. Text and kept tags are copied
// byte for byte. A tag left unfinished at the end of s is kept as text:
// Markdown renderers show "if x<y then" as written.
func removeElements(s string, c counts) string {
	if !strings.Contains(s, "<") {
		return s
	}
	z := html.NewTokenizer(strings.NewReader(s))
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	skip, depth := "", 0 // element whose content is being removed
	for {
		tt := z.Next()
		start := pos
		if tt == html.ErrorToken {
			if skip == "" && start < len(s) {
				b.WriteString(s[start:])
			}
			return b.String()
		}
		raw := z.Raw()
		pos += len(raw)
		switch tt {
		case html.TextToken:
			if skip == "" {
				b.Write(raw)
			}
		case html.CommentToken, html.DoctypeToken:
			if skip == "" {
				c.add(KindHTMLComment, 1)
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if skip == "" {
				b.Write(raw)
			} else if string(name) == skip {
				if depth--; depth == 0 {
					skip = ""
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			nameB, hasAttr := z.TagName()
			name := string(nameB)
			if skip != "" {
				if name == skip && tt == html.StartTagToken && !voidElements[name] {
					depth++
				}
				continue
			}
			var attrs []html.Attribute
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				attrs = append(attrs, html.Attribute{Key: string(k), Val: string(v)})
			}
			remove := false
			switch {
			case activeElements[name]:
				c.add(KindActiveHTML, 1)
				remove = true
			case hiddenAttrs(attrs):
				c.add(KindHiddenHTML, 1)
				remove = true
			}
			if remove {
				if tt == html.StartTagToken && !voidElements[name] {
					skip, depth = name, 1
				}
				continue
			}
			kept, stripped := stripActiveAttrs(attrs)
			if stripped == 0 {
				b.Write(raw)
				continue
			}
			c.add(KindActiveHTML, stripped)
			b.WriteString("<" + name)
			for _, a := range kept {
				b.WriteString(" " + a.Key + `="` + html.EscapeString(a.Val) + `"`)
			}
			if tt == html.SelfClosingTagToken {
				b.WriteString("/")
			}
			b.WriteString(">")
		}
	}
}

func hiddenAttrs(attrs []html.Attribute) bool {
	for _, a := range attrs {
		switch a.Key {
		case "hidden":
			return true
		case "aria-hidden":
			if strings.EqualFold(strings.TrimSpace(a.Val), "true") {
				return true
			}
		case "type":
			if strings.EqualFold(strings.TrimSpace(a.Val), "hidden") {
				return true
			}
		case "style":
			if reHiddenStyle.MatchString(normalizeCSS(a.Val)) {
				return true
			}
		}
	}
	return false
}

var scriptURLAttrs = map[string]bool{"href": true, "src": true, "action": true, "formaction": true, "xlink:href": true, "data": true, "srcdoc": true}

// stripActiveAttrs drops event handlers and script URLs. Attribute values
// arrive entity-decoded, so "jav&#x61;script:" is caught.
func stripActiveAttrs(attrs []html.Attribute) ([]html.Attribute, int) {
	kept, n := attrs[:0:0], 0
	for _, a := range attrs {
		if strings.HasPrefix(a.Key, "on") || (scriptURLAttrs[a.Key] && isScriptURL(a.Val)) {
			n++
			continue
		}
		kept = append(kept, a)
	}
	return kept, n
}

func isScriptURL(v string) bool {
	// Browsers ignore whitespace and control characters inside the scheme.
	var b strings.Builder
	for _, r := range v {
		if r > ' ' {
			b.WriteRune(r)
		}
	}
	u := strings.ToLower(b.String())
	return strings.HasPrefix(u, "javascript:") || strings.HasPrefix(u, "vbscript:") || strings.HasPrefix(u, "data:")
}

// normalizeCSS removes comments and decodes escapes (\6e, \n) so that
// "display:/**/\6e one" reads as "display:none".
func normalizeCSS(v string) string {
	for {
		i := strings.Index(v, "/*")
		if i < 0 {
			break
		}
		j := strings.Index(v[i+2:], "*/")
		if j < 0 {
			v = v[:i]
			break
		}
		v = v[:i] + v[i+2+j+2:]
	}
	if !strings.Contains(v, "\\") {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] != '\\' || i+1 >= len(v) {
			b.WriteByte(v[i])
			continue
		}
		j := i + 1
		for j < len(v) && j < i+7 && isHex(v[j]) {
			j++
		}
		if j == i+1 { // \x for a non-hex x is x
			b.WriteByte(v[j])
			i = j
			continue
		}
		n, _ := strconv.ParseUint(v[i+1:j], 16, 32)
		if n == 0 || n > unicode.MaxRune {
			n = 0xFFFD
		}
		b.WriteRune(rune(n))
		if j < len(v) && isSpace(v[j]) {
			j++ // one whitespace ends an escape
		}
		i = j - 1
	}
	return b.String()
}

func isHex(b byte) bool { return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') }

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' }
