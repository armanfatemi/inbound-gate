package sanitize

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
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

// Elements whose text is a fallback browsers do not show, or that GitHub
// hides in place (picture).
var fallbackElements = map[string]bool{
	"picture": true, "video": true, "audio": true, "canvas": true, "datalist": true, "dialog": true,
}

// The elements that do something inside a fallback element; others go with
// the text.
var mediaElements = map[string]bool{"source": true, "img": true, "track": true}

// shield stands in for the "?" of "<?" in Markdown code while the HTML steps
// run. Control characters are removed before, so the text cannot contain it.
const shield = "\x00"

// cleanHTML removes hidden and active HTML. With o.Markdown the text is
// Markdown, where a fenced "<?php" sample is visible and not an
// instruction that swallows the rest of the text.
func cleanHTML(s string, o Options, c counts) string {
	if !strings.Contains(s, "<") {
		return s
	}
	shielded := false
	if o.Markdown && strings.Contains(s, "<?") {
		var b strings.Builder
		last := 0
		for _, r := range o.code.regions(s) {
			b.WriteString(s[last:r.start])
			b.WriteString(strings.ReplaceAll(s[r.start:r.end], "<?", "<"+shield))
			last = r.end
		}
		b.WriteString(s[last:])
		s = b.String()
		shielded = strings.Contains(s, shield)
	}
	s = removeProcessingInstructions(s, c)
	s = removeComments(s, c)
	var code []span
	if o.Markdown {
		code = o.code.regions(s)
	}
	s = removeElements(s, o.Markdown, code, c)
	if shielded {
		s = strings.ReplaceAll(s, shield, "?")
	}
	return s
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
// byte for byte. A tag left unfinished at the end of s is kept as text,
// because Markdown renderers show "if x<y then" as written, except where
// they do not (see cutUnfinished).
func removeElements(s string, markdown bool, code []span, c counts) string {
	if !strings.Contains(s, "<") {
		return s
	}
	z := html.NewTokenizer(strings.NewReader(s))
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	skip, depth := "", 0 // element whose content is being removed
	in := regionIndex{spans: code}
	fallback, fallbackEnd := "", 0 // open fallback element and where it ends at the latest
	lastEnd := map[string]int{}    // by element name: found once, so many unclosed elements stay cheap
	for {
		tt := z.Next()
		start := pos
		if tt == html.ErrorToken {
			if skip == "" && start < len(s) {
				rest := s[start:]
				if markdown {
					rest = cutUnfinished(s, start, code, c)
				}
				b.WriteString(rest)
			}
			return b.String()
		}
		raw := z.Raw()
		pos += len(raw)
		if start >= fallbackEnd {
			fallback = ""
		}
		switch tt {
		case html.TextToken:
			if skip != "" {
				continue
			}
			if fallback != "" {
				hidden := raw[:min(len(raw), fallbackEnd-start)]
				if len(bytes.TrimSpace(hidden)) > 0 {
					c.add(KindHiddenHTML, 1)
					raw = raw[len(hidden):]
				}
			}
			b.Write(raw)
		case html.CommentToken, html.DoctypeToken:
			if skip == "" {
				c.add(KindHTMLComment, 1)
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if skip == "" {
				if string(name) == fallback {
					fallback = ""
				} else if fallback != "" {
					c.add(KindHiddenHTML, 1)
					continue
				}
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
			visible := in.contains(start)
			if fallback != "" && !mediaElements[name] {
				c.add(KindHiddenHTML, 1)
				continue
			}
			if fallbackElements[name] && fallback == "" && tt == html.StartTagToken && !visible && (name != "dialog" || !hasAttrKey(attrs, "open")) {
				last, ok := lastEnd[name]
				if !ok {
					last = lastEndTag(s, name)
					lastEnd[name] = last
				}
				fallback, fallbackEnd = name, fallbackLimit(s, pos, last >= pos)
			}
			kept, stripped := stripActiveAttrs(attrs)
			c.add(KindActiveHTML, stripped)
			if !visible {
				var hidden int
				kept, hidden = stripTextAttrs(name, kept, c)
				stripped += hidden
			}
			if stripped == 0 {
				b.Write(raw)
				continue
			}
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

// cutUnfinished returns s[start:], which starts with a tag that never ends,
// without the words in such tags inside HTML blocks. A renderer passes the
// block on as it is, and the browser takes "<b and these words" for a tag up
// to the end of the block, or beyond it when a quote is open. An unfinished
// tag without words is kept: it hides nothing, and the length limit can make
// one.
func cutUnfinished(s string, start int, code []span, c counts) string {
	in := regionIndex{spans: code}
	i := lineStart(s, start)
	for i > 0 && !blankLine(s[lineStart(s, i-1):i]) {
		i = lineStart(s, i-1)
	}
	var b strings.Builder
	last := start
	block, first := false, true // in an HTML block; at the first line of a paragraph
	for i < len(s) {
		end := lineEnd(s, i)
		line := s[i:end]
		if blankLine(line) {
			block, first, i = false, true, end
			continue
		}
		ct := parseContainer(line)
		text := line[ct.content:]
		if !in.contains(i) && ct.indent < 4 && (reHTMLBlock.MatchString(text) || (first && reLoneTag.MatchString(text))) {
			block = true
		}
		first = false
		at := -1
		if block {
			for k := max(i, last); k < end; k++ {
				if s[k] == '<' && reOpenTag.MatchString(s[k:min(len(s), k+2)]) && !in.contains(k) {
					at = k
					break
				}
			}
		}
		if at < 0 {
			i = end
			continue
		}
		stop := end
		for stop < len(s) && !blankLine(s[stop:lineEnd(s, stop)]) {
			stop = lineEnd(s, stop)
		}
		if html.NewTokenizer(strings.NewReader(s[at:stop]+">")).Next() == html.ErrorToken {
			stop = len(s) // a quote is open
		}
		if tagWords(s[at:stop]) {
			c.add(KindHiddenHTML, 1)
			b.WriteString(s[last:at])
			if stop < len(s) {
				b.WriteByte('\n')
			}
			last = stop
		}
		block, first, i = false, true, stop
	}
	b.WriteString(s[last:])
	return b.String()
}

// reLoneTag matches a line that holds one complete tag and nothing else,
// which starts an HTML block whatever the element.
var reLoneTag = regexp.MustCompile(`^</?[A-Za-z][^<>]*>\s*$`)

func blankLine(line string) bool { return blank(line[parseContainer(line).content:]) }

// tagWords reports whether an unfinished tag holds words that are neither
// its name nor attributes.
func tagWords(tag string) bool {
	for i, w := range strings.Fields(tag) {
		w = strings.ToLower(strings.Trim(w, `/"'>`))
		if i > 0 && w != "" && !strings.Contains(w, "=") && !booleanAttrs[w] {
			return true
		}
	}
	return false
}

// fallbackLimit returns where the content of a fallback element that opens
// before pos ends at the latest: at its last end tag or, without one, at
// the next blank line, where a renderer closes it.
func fallbackLimit(s string, pos int, closed bool) int {
	if closed {
		return len(s)
	}
	for i := pos; i < len(s); {
		n := strings.IndexByte(s[i:], '\n')
		if n < 0 {
			break
		}
		i += n + 1
		if i < len(s) && blank(s[i:lineEnd(s, i)]) {
			return i - 1
		}
	}
	return len(s)
}

// lastEndTag returns the offset of the last "</name" in s, or -1.
func lastEndTag(s, name string) int {
	for i := len(s); ; {
		i = strings.LastIndex(s[:i], "</")
		if i < 0 {
			return -1
		}
		if rest := s[i+2:]; len(rest) >= len(name) && strings.EqualFold(rest[:len(name)], name) {
			return i
		}
	}
}

func hasAttrKey(attrs []html.Attribute, key string) bool {
	for _, a := range attrs {
		if a.Key == key {
			return true
		}
	}
	return false
}

// Attributes that hold text for assistive technology or hover, which a
// reader of the page does not see. Image alt text has its own option.
var textAttrs = map[string]bool{
	"title": true, "aria-label": true, "aria-description": true, "aria-roledescription": true,
	"aria-valuetext": true, "aria-placeholder": true, "aria-braillelabel": true,
	"aria-brailleroledescription": true, "longdesc": true, "summary": true,
}

// stripTextAttrs drops textAttrs from an HTML element. Other names are left
// alone: "<Vec title=...>" is not HTML.
func stripTextAttrs(name string, attrs []html.Attribute, c counts) ([]html.Attribute, int) {
	if len(attrs) == 0 || atom.Lookup([]byte(name)) == 0 {
		return attrs, 0
	}
	kept, n := attrs[:0:0], 0
	for _, a := range attrs {
		if !textAttrs[a.Key] || strings.TrimSpace(a.Val) == "" {
			kept = append(kept, a)
			continue
		}
		n++
		if a.Key == "title" {
			c.add(KindLinkTitles, 1)
		} else {
			c.add(KindHiddenHTML, 1)
		}
	}
	return kept, n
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
			if hiddenStyle(normalizeCSS(a.Val)) {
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
	if strings.Contains(v, "/*") {
		var b strings.Builder
		for {
			i := strings.Index(v, "/*")
			if i < 0 {
				b.WriteString(v)
				break
			}
			b.WriteString(v[:i])
			j := strings.Index(v[i+2:], "*/")
			if j < 0 {
				break
			}
			v = v[i+2+j+2:]
		}
		v = b.String()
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
