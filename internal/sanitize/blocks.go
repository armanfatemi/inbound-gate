package sanitize

import (
	"regexp"
	"strings"
)

// This file finds Markdown structure: where text is certainly code, and
// where definitions that never render start and end. It is not a renderer.
// Where a construct is ambiguous, the answer is the one that removes more.

type span struct{ start, end int }

// blank reports whether a line is blank to a Markdown parser. A no-break
// space is not: it goes on with the paragraph or block it is in.
func blank(line string) bool { return strings.Trim(line, " \t\r\n") == "" }

// lineEnd returns the index just past the line starting at i, newline
// included.
func lineEnd(s string, i int) int {
	if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
		return i + n + 1
	}
	return len(s)
}

// fenceOpen parses a code fence opener at the start of line, which has no
// indentation left. info is the text after the fence.
func fenceOpen(line string) (ch byte, n int, info string) {
	if line == "" || (line[0] != '`' && line[0] != '~') {
		return 0, 0, ""
	}
	ch = line[0]
	for n < len(line) && line[n] == ch {
		n++
	}
	info = strings.TrimSpace(line[n:])
	if n < 3 || (ch == '`' && strings.IndexByte(info, '`') >= 0) {
		return 0, 0, ""
	}
	return ch, n, info
}

// fenceCloses reports whether line ends a fence of n ch characters.
func fenceCloses(line string, ch byte, n int) bool {
	t := strings.TrimRight(line, " \t\r\n")
	return len(t) >= n && strings.Trim(t, string(ch)) == ""
}

// reRawBlock matches what can open an HTML block that lasts beyond a blank
// line, in which a fence would not be a fence.
var reRawBlock = regexp.MustCompile(`(?i)<(?:[!?]|(?:pre|script|style|textarea)\b)`)

// codeRegions returns the parts of s that are code in any CommonMark
// renderer, and so visible as written: top-level fences, and code spans on
// one line. It stops at the first place where whether a fence is open
// depends on more than it tracks, because a wrong guess there would turn
// text and code around for the rest of s.
func codeRegions(s string) []span {
	if !strings.Contains(s, "`") && !strings.Contains(s, "~~~") {
		return nil
	}
	var out []span
	clean := true // nothing earlier in this paragraph can hide a backtick
	raw := false  // this paragraph may be an HTML block
	list := false // a list may be open
	for i := 0; i < len(s); {
		end := lineEnd(s, i)
		line := s[i:end]
		if blank(line) {
			clean, raw = true, false
			i = end
			continue
		}
		c := parseContainer(line)
		text := line[c.content:]
		if c.marker {
			list = true
		}
		if ch, n, _ := fenceOpen(strings.TrimRight(text, "\r\n")); n > 0 {
			if raw {
				return out
			}
			top := !c.marker && c.quotes == 0
			if top && c.indent == 0 {
				list = false
			}
			if top && c.indent <= 3 && !list {
				shut, _ := fenceEnd(s, end, ch, n, false)
				out = append(out, span{i, shut})
				i, clean = shut, true
				continue
			}
			if !top || c.indent <= 3 || list {
				// In a list or quote. Unless it closes before a line in the
				// first column, where the container may have ended is unclear.
				shut, indented := fenceEnd(s, end, ch, n, true)
				if !indented {
					return out
				}
				i, clean = shut, true
				continue
			}
		}
		if strings.HasPrefix(text, "<") {
			clean, raw = false, true // backticks may be plain text
		}
		if clean {
			out, clean = codeSpans(s, i, end, out)
		}
		if strings.Contains(line, "<") && reRawBlock.MatchString(withoutSpans(s, i, end, out)) {
			return out
		}
		i = end
	}
	return out
}

// codeCache remembers codeRegions for the last text, which most steps leave
// as it was.
type codeCache struct {
	text  string
	spans []span
}

func (x *codeCache) regions(s string) []span {
	if x == nil {
		return codeRegions(s)
	}
	if s != x.text {
		x.text, x.spans = s, codeRegions(s)
	}
	return x.spans
}

// fenceEnd returns the end of the fence whose content starts at i: after
// its closing line, or the end of s. indented is true if it has a closing
// line and every line up to there is indented or blank. A closing line has at
// most three columns of indentation, or more in a nested fence, where the
// container's own indentation comes first.
func fenceEnd(s string, i int, ch byte, n int, nested bool) (end int, indented bool) {
	indented = true
	for i < len(s) {
		end = lineEnd(s, i)
		line := s[i:end]
		i = end
		t := strings.TrimLeft(line, " \t")
		if len(t) == len(line) && !blank(line) {
			indented = false
		}
		if (leadingColumns(line, 0) <= 3 || (nested && indented)) && fenceCloses(t, ch, n) {
			return i, indented
		}
	}
	return i, false
}

// codeSpans appends the code spans of the line s[start:end]. ok is false
// once raw HTML or an unmatched backtick makes the rest uncertain.
func codeSpans(s string, start, end int, out []span) (spans []span, ok bool) {
	line := s[start:end]
	if !strings.ContainsAny(line, "`<") {
		return out, true
	}
	runs := backtickRuns(line)
	pos := 0
	for r := 0; r < len(runs); r++ {
		open := runs[r]
		if opensTag(line[pos:open.start]) {
			return out, false
		}
		if open.next < 0 || (open.start > 0 && line[open.start-1] == '\\') {
			return out, false
		}
		shut := runs[open.next]
		// A table cell ends at a bar even inside backticks.
		if strings.IndexByte(line[open.end:shut.start], '|') >= 0 {
			return out, false
		}
		out = append(out, span{start + open.start, start + shut.end})
		pos, r = shut.end, open.next
	}
	return out, !opensTag(line[pos:])
}

var (
	reClosedTag = regexp.MustCompile("<[^<>`]*>")
	reOpenTag   = regexp.MustCompile(`<[A-Za-z/!?]`)
)

// opensTag reports whether s may start a tag that runs on past its end, so
// that a backtick after s could belong to an attribute.
func opensTag(s string) bool {
	return strings.IndexByte(s, '<') >= 0 && reOpenTag.MatchString(reClosedTag.ReplaceAllString(s, ""))
}

type backticks struct{ start, end, next int }

// backtickRuns lists the runs of backticks in s; next is the index of the
// following run of the same length, or -1.
func backtickRuns(s string) []backticks {
	var runs []backticks
	for i := 0; i < len(s); {
		k := strings.IndexByte(s[i:], '`')
		if k < 0 {
			break
		}
		i += k
		j := i
		for j < len(s) && s[j] == '`' {
			j++
		}
		runs = append(runs, backticks{i, j, -1})
		i = j
	}
	last := map[int]int{}
	for r := len(runs) - 1; r >= 0; r-- {
		n := runs[r].end - runs[r].start
		if k, ok := last[n]; ok {
			runs[r].next = k
		}
		last[n] = r
	}
	return runs
}

// withoutSpans returns s[start:end] without the spans at the end of the
// list that lie in it.
func withoutSpans(s string, start, end int, spans []span) string {
	k := len(spans)
	for k > 0 && spans[k-1].start >= start {
		k--
	}
	if k == len(spans) {
		return s[start:end]
	}
	var b strings.Builder
	for _, sp := range spans[k:] {
		b.WriteString(s[start:sp.start])
		start = sp.end
	}
	b.WriteString(s[start:end])
	return b.String()
}

// regionIndex answers whether increasing offsets lie in a region.
type regionIndex struct {
	spans []span
	k     int
}

func (x *regionIndex) contains(i int) bool {
	for x.k < len(x.spans) && x.spans[x.k].end <= i {
		x.k++
	}
	return x.k < len(x.spans) && x.spans[x.k].start <= i
}

// container is what precedes the content of a line: indentation, quote
// marks and list markers.
type container struct {
	content int  // offset of the content in the line
	indent  int  // columns of indentation just before the content
	quotes  int  // number of quote marks
	marker  bool // a list item starts on this line
}

func parseContainer(line string) container {
	var c container
	i, col := 0, 0
	quoted := false // directly after a quote mark, which takes one column of space
	for {
		from := col
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			if line[i] == '\t' {
				col += 4 - col%4
			} else {
				col++
			}
			i++
		}
		c.indent = col - from
		if quoted && c.indent > 0 {
			c.indent--
		}
		c.content = i
		if i >= len(line) {
			return c
		}
		if line[i] == '>' {
			c.quotes++
			i++
			col++
			quoted = true
			continue
		}
		n := listMarker(line[i:])
		if n == 0 {
			return c
		}
		c.marker, quoted = true, false
		i += n
		col += n
	}
}

// listMarker returns the length of a list marker at the start of s, or 0.
func listMarker(s string) int {
	n := 0
	if s[0] == '-' || s[0] == '*' || s[0] == '+' {
		n = 1
	} else {
		for n < len(s) && n < 9 && isDigit(s[n]) {
			n++
		}
		if n == 0 || n >= len(s) || (s[n] != '.' && s[n] != ')') {
			return 0
		}
		n++
	}
	if n < len(s) && !isSpace(s[n]) {
		return 0
	}
	return n
}

// definition is a link reference definition or footnote definition.
type definition struct {
	start, end int // the text to remove
	destEnd    int // end of the destination; for links
	label      string
	title      bool
	footnote   bool
}

// definitions finds link reference and footnote definitions, including those
// in lists and quotes and those spanning lines, outside certain code.
func definitions(s string, code []span) []definition {
	var out []definition
	in := regionIndex{spans: code}
	para := false          // the previous line is paragraph text
	list := false          // a list may be open, so indentation is not code
	def := false           // the previous line ended a definition; the same applies
	quotes, column := 0, 0 // of the previous line's content
	for i := 0; i < len(s); {
		end := lineEnd(s, i)
		if in.contains(i) && in.spans[in.k].end >= end {
			para, def, i = false, false, end
			continue
		}
		line := s[i:end]
		c := parseContainer(line)
		text := line[c.content:]
		if blank(text) {
			para, def = false, false
			list = list || c.marker // an empty item, continued below
			i = end
			continue
		}
		// Where a quote or list item may have ended, what looks like a lazy
		// line of its paragraph can also follow a fence or HTML block in it.
		col := c.content + 3*strings.Count(line[:c.content], "\t")
		if c.marker || c.quotes != quotes || (list && col < column) {
			para = false
		}
		quotes, column = c.quotes, col
		if c.marker {
			list = true
		} else if c.indent == 0 && !para {
			list = false
		}
		at := i + c.content
		if text[0] == '[' && (c.indent < 4 || list || para || def) {
			if label, n := footnoteLabel(text); n > 0 {
				d := definition{start: at, label: label, footnote: true}
				d.end = footnoteEnd(s, end, c)
				out = append(out, d)
				i, para, def = d.end, false, true
				continue
			}
			if d, ok := linkDefinition(s, at); ok {
				// A definition cannot interrupt a paragraph: there it is
				// visible text, such as "[WARN]: slow" in a log. With a title
				// it is removed anyway, for renderers that disagree.
				single := d.end <= end
				if !para || (d.title && single && c.content <= 3) {
					out = append(out, d)
					i, def = d.end, true
					continue
				}
			}
		}
		para, def = isParagraph(text, c.indent, para), false
		i = end
	}
	return out
}

// isParagraph reports whether text continues or starts a paragraph.
func isParagraph(text string, indent int, para bool) bool {
	if indent >= 4 && !para {
		return false // indented code
	}
	if text[0] == '#' || strings.Trim(text, "=-*_ \t\r\n") == "" {
		return false // heading, underline or rule
	}
	_, n, _ := fenceOpen(strings.TrimRight(text, "\r\n"))
	return n == 0
}

// footnoteLabel parses "[^label]:" at the start of s. n is 0 if absent.
func footnoteLabel(s string) (label string, n int) {
	if !strings.HasPrefix(s, "[^") {
		return "", 0
	}
	k := strings.IndexAny(s, "] \t\r\n")
	if k < 3 || s[k] != ']' || k+1 >= len(s) || s[k+1] != ':' {
		return "", 0
	}
	return normLabel(s[1:k]), k + 2
}

// footnoteEnd returns where the footnote whose first line ends at i stops:
// after its paragraph and any further lines indented by four columns.
func footnoteEnd(s string, i int, def container) int {
	lazy := true // the last line was paragraph text, which can go on unindented
	end := i
	for i < len(s) {
		next := lineEnd(s, i)
		line := s[i:next]
		c := parseContainer(line)
		text := line[c.content:]
		if blank(text) {
			if c.quotes < def.quotes {
				return end
			}
			lazy = false
			i = next
			continue
		}
		indented := leadingColumns(line, def.quotes) >= 4
		starts := c.marker || c.quotes > def.quotes || reHTMLBlock.MatchString(text) || reRawBlock.MatchString(text[:min(len(text), 10)]) || strings.HasPrefix(text, "[^") ||
			!isParagraph(text, 0, true)
		if !indented && (!lazy || starts) {
			return end
		}
		lazy = isParagraph(text, 0, true)
		i, end = next, next
	}
	return end
}

// leadingColumns is the indentation of line after skipping quote marks.
func leadingColumns(line string, quotes int) int {
	n := 0
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == ' ':
			n++
		case line[i] == '\t':
			n += 4
		case line[i] == '>' && quotes > 0:
			quotes--
			n = 0
			if i+1 < len(line) && line[i+1] == ' ' {
				i++
			}
		default:
			return n
		}
	}
	return n
}

// maxLabel is CommonMark's limit on the length of a link label.
const maxLabel = 999

// linkDefinition parses "[label]: destination "title"" at s[at] == '['.
// The label and title may span lines, but not a blank one.
func linkDefinition(s string, at int) (definition, bool) {
	d := definition{start: at}
	i := at + 1
	for n := 0; ; n++ {
		if i >= len(s) || s[i] == '[' || n > 4*maxLabel {
			return d, false
		}
		if s[i] == ']' {
			break
		}
		if s[i] == '\n' {
			j, ok := nextLine(s, i)
			if !ok {
				return d, false
			}
			i = j
			continue
		}
		if s[i] == '\\' && i+1 < len(s) && s[i+1] != '\n' {
			i++
		}
		i++
	}
	d.label = normLabel(s[at+1 : i])
	if i+1 >= len(s) || s[i+1] != ':' {
		return d, false
	}
	i, _, ok := skipBlank(s, i+2)
	if !ok {
		return d, false
	}
	if d.destEnd = destination(s, i); d.destEnd < 0 {
		return d, false
	}
	// The definition ends after the destination, unless a title follows.
	if j, gap, ok := skipBlank(s, d.destEnd); ok && gap {
		if e := titleEnd(s, j); e >= 0 {
			if e = restOfLine(s, e); e >= 0 {
				d.end, d.title = e, true
				return d, true
			}
		}
	}
	d.end = restOfLine(s, d.destEnd)
	return d, d.end >= 0
}

// nextLine skips the newline at s[i] and the next line's indentation and
// quote marks. ok is false if that line is blank or missing.
func nextLine(s string, i int) (int, bool) {
	i++
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '>') {
		i++
	}
	return i, i < len(s) && s[i] != '\n' && s[i] != '\r'
}

// skipBlank skips spaces and at most one line break.
func skipBlank(s string, i int) (at int, gap, ok bool) {
	start := i
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	if i < len(s) && s[i] == '\n' {
		i, ok = nextLine(s, i)
		return i, true, ok
	}
	return i, i > start, i < len(s)
}

// destination returns the end of the link destination at i, or -1.
func destination(s string, i int) int {
	if i < len(s) && s[i] == '<' {
		k := strings.IndexAny(s[i+1:], "<>\n")
		if k < 0 || s[i+1+k] != '>' {
			return -1
		}
		return i + k + 2
	}
	j := i
	for j < len(s) && !isSpace(s[j]) {
		j++
	}
	if j == i {
		return -1
	}
	return j
}

// titleEnd returns the end of the quoted title at i, or -1. Scanning many
// openers stays linear: each scan stops at the next quote of its own kind.
func titleEnd(s string, i int) int {
	if i >= len(s) {
		return -1
	}
	shut := s[i]
	switch shut {
	case '"', '\'':
	case '(':
		shut = ')'
	default:
		return -1
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case shut:
			return j + 1
		case '(':
			if shut == ')' {
				return -1
			}
		case '\\':
			if j+1 < len(s) && s[j+1] != '\n' {
				j++
			}
		case '\n':
			n, ok := nextLine(s, j)
			if !ok {
				return -1
			}
			j = n - 1
		}
	}
	return -1
}

// restOfLine returns the end of the line at i if only spaces remain on it,
// or -1.
func restOfLine(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	if i == len(s) {
		return i
	}
	if s[i] != '\n' {
		return -1
	}
	return i + 1
}

// footnoteUses returns the labels of footnotes that s refers to where a
// renderer makes a link of it: not in code, not escaped, not in a tag.
func footnoteUses(s string, defs []definition) map[string]bool {
	used := map[string]bool{}
	scan := func(p string) {
		if !strings.Contains(p, "[^") {
			return
		}
		runs, r := backtickRuns(p), 0
		// The line p[i] is on, where its content starts, and how far line
		// breaks were looked for: once each, so long lines stay cheap.
		line, content, looked := 0, parseContainer(p[:lineEnd(p, 0)]).content, 0
		for i := 0; i < len(p); i++ {
			switch p[i] {
			case '\\':
				i++
			case '`':
				for r < len(runs) && runs[r].end <= i {
					r++
				}
				if r < len(runs) {
					if runs[r].next >= 0 {
						r = runs[r].next
					}
					i = runs[r].end - 1
				}
			case '<':
				if n := reInlineTag.FindStringIndex(p[i:]); n != nil {
					i += n[1] - 1
				}
			case '[':
				if i+1 >= len(p) || p[i+1] != '^' {
					continue
				}
				if k := strings.IndexAny(p[i:min(len(p), i+4*maxLabel)], "] \t\n"); k > 2 && p[i+k] == ']' {
					if nl := strings.LastIndexByte(p[looked:i], '\n'); nl >= 0 {
						line = looked + nl + 1
						content = parseContainer(p[line:lineEnd(p, line)]).content
					}
					looked = i
					if strings.HasPrefix(p[i+k:], "]:") && content == i-line {
						continue // a definition nested in another
					}
					used[normLabel(p[i+1:i+k])] = true
				}
			}
		}
	}
	d := 0
	start := 0     // start of the current paragraph
	raw := false   // in an HTML block, which ends at a blank line
	para := false  // the previous line is paragraph text
	list := false  // a list may be open, so indentation is not code
	var fence byte // open fence, or 0
	fenceLen := 0
	var fenceIn container // what the fence is in; it ends with that
	for i := 0; i < len(s); {
		end := lineEnd(s, i)
		c := parseContainer(s[i:end])
		text := s[i+c.content : end]
		for d < len(defs) && defs[d].end <= i {
			d++
		}
		if d < len(defs) && defs[d].footnote && i <= defs[d].start && defs[d].start < end {
			// Skip the marker itself; the rest of the footnote can refer.
			scan(s[start:i])
			_, n := footnoteLabel(text)
			start = i + c.content + n
			raw, fence, para = false, 0, true
			list = list || c.marker
			i = end
			continue
		}
		if fence != 0 && !blank(text) &&
			(c.quotes < fenceIn.quotes || (fenceIn.marker && c.content == 0)) {
			fence, start = 0, i
		}
		switch {
		case fence != 0:
			if fenceCloses(text, fence, fenceLen) {
				fence = 0
			}
			start = end
		case blank(text):
			scan(s[start:i])
			start, raw, para = end, false, false
			list = list || c.marker
		case raw:
			start = end
		case c.indent >= 4 && c.quotes == 0 && !para && !list && !c.marker:
			start = end // indented code
		default:
			if c.marker {
				list = true
			} else if c.indent == 0 && !para {
				list = false
			}
			para = isParagraph(text, c.indent, para)
			if ch, n, _ := fenceOpen(strings.TrimRight(text, "\r\n")); n > 0 {
				scan(s[start:i])
				fence, fenceLen, start = ch, n, end
				fenceIn = container{quotes: c.quotes, marker: c.marker || (list && c.indent > 0)}
			} else if reHTMLBlock.MatchString(text) {
				scan(s[start:i])
				raw, start = true, end
			}
		}
		i = end
	}
	if start < len(s) {
		scan(s[start:])
	}
	return used
}

var (
	reInlineTag = anchored(`</?[A-Za-z][^<>]*>`)
	reHTMLBlock = anchored(`(?i)</?(?:address|article|aside|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|ol|optgroup|option|p|param|pre|script|search|section|style|summary|table|tbody|td|textarea|tfoot|th|thead|title|tr|track|ul)(?:[\s/>]|$)`)
)
