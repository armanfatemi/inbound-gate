package sanitize

import (
	"html"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// charKind classifies a rune the sanitizer removes, or returns "".
func charKind(r rune) string {
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return ""
	case r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F):
		return KindControl
	case r == 0x2028 || r == 0x2029: // line and paragraph separators
		return KindControl
	case r >= 0xE0000 && r <= 0xE007F:
		return KindTag
	case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF), isMongolianSelector(r):
		return KindVariation
	case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C:
		return KindBidi
	case isInvisible(r):
		return KindInvisible
	}
	return ""
}

// isInvisible reports characters that render as nothing or as blank space
// indistinguishable from nothing: Unicode format characters (Cf) that have
// no glyph, the rest of Default_Ignorable_Code_Point (Unicode 18, including
// its reserved ranges, so later assignments are covered), and fillers.
func isInvisible(r rune) bool {
	switch r {
	case 0x034F, // combining grapheme joiner
		0x115F, 0x1160, 0x3164, 0xFFA0, // Hangul fillers
		0x17B4, 0x17B5, // Khmer inherent vowels
		0x180E, // Mongolian vowel separator
		0x2065, // reserved
		0x2800, // Braille blank
		0xFFFC: // object replacement character
		return true
	}
	if (r >= 0xFFF0 && r <= 0xFFF8) || (r >= 0xE0080 && r <= 0xE0FFF) {
		return true
	}
	return unicode.Is(unicode.Cf, r) && !isVisibleFormat(r)
}

// isVisibleFormat lists the format characters that draw a sign: Arabic,
// Syriac and Kaithi number, year and verse marks.
func isVisibleFormat(r rune) bool {
	return (r >= 0x0600 && r <= 0x0605) || r == 0x06DD || r == 0x070F ||
		r == 0x0890 || r == 0x0891 || r == 0x08E2 || r == 0x110BD || r == 0x110CD
}

// IsRemovedRune reports whether the sanitizer removes r where no script or
// emoji sequence needs it. Exposed for tests and fuzzing.
func IsRemovedRune(r rune) bool { return charKind(r) != "" }

// Emoji sequences legitimately use the zero-width joiner (family and
// profession emoji) and variation selector 16 (red heart, keycaps). They are
// kept only in that position: a joiner between two emoji, and one
// selector directly after an emoji or keycap base. Hidden-text encodings
// need long runs of these characters, which this does not allow.
const (
	zwj  = 0x200D
	vs15 = 0xFE0E
	vs16 = 0xFE0F
)

func isEmojiBase(r rune) bool {
	switch {
	case r >= 0x1F000 && r <= 0x1FAFF, // pictographs, emoticons, transport, symbols
		r >= 0x2600 && r <= 0x27BF, // miscellaneous symbols, dingbats
		r >= 0x2300 && r <= 0x23FF, // technical (watch, hourglass)
		r >= 0x2B00 && r <= 0x2BFF, // arrows, stars
		r >= 0x2190 && r <= 0x21FF, // arrows
		r == 0x00A9, r == 0x00AE, r == 0x203C, r == 0x2049, r == 0x2122, r == 0x2139,
		r == 0x3030, r == 0x303D, r == 0x3297, r == 0x3299, r == 0x24C2:
		return true
	}
	return false
}

func isKeycapBase(r rune) bool { return (r >= '0' && r <= '9') || r == '#' || r == '*' }

// keepInEmoji reports whether rs[i] (a joiner or selector) belongs to an
// emoji sequence. prevKept is the last rune already written.
func keepInEmoji(rs []rune, i int, prevKept rune) bool {
	switch rs[i] {
	case vs15, vs16:
		return isEmojiBase(prevKept) || isKeycapBase(prevKept)
	case zwj:
		if i+1 >= len(rs) || !isEmojiBase(rs[i+1]) {
			return false
		}
		// After a base, a skin-tone modifier or a kept selector.
		return isEmojiBase(prevKept) || prevKept == vs16
	}
	return false
}

// joinerScripts are the scripts whose spelling uses the zero-width joiner
// and non-joiner (Persian plurals, Indic conjuncts and half forms).
var joinerScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Mongolian,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya,
	unicode.Tamil, unicode.Telugu, unicode.Kannada, unicode.Malayalam, unicode.Sinhala,
	unicode.Khmer, unicode.Myanmar, unicode.Tibetan, unicode.Balinese, unicode.Javanese,
}

// spaceScripts are written without spaces and mark word breaks with U+200B.
var spaceScripts = []*unicode.RangeTable{
	unicode.Khmer, unicode.Thai, unicode.Lao, unicode.Myanmar, unicode.Tibetan, unicode.Javanese, unicode.Balinese,
}

var rtlScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana, unicode.Nko,
}

func isMongolianSelector(r rune) bool { return (r >= 0x180B && r <= 0x180D) || r == 0x180F }
func isMark(r rune) bool              { return r == 0x200E || r == 0x200F || r == 0x061C }
func isRTL(r rune) bool               { return r >= 0x0590 && !isMark(r) && unicode.In(r, rtlScripts...) }
func isWord(r rune) bool              { return unicode.IsLetter(r) || unicode.IsDigit(r) }
func isBraille(r rune) bool           { return r >= 0x2801 && r <= 0x28FF }
func isHieroglyph(r rune) bool {
	return (r >= 0x13000 && r <= 0x1342F) || (r >= 0x13440 && r <= 0x143FF)
}

// charState is what cleanChars knows about the text already written.
type charState struct {
	prev        rune // last rune written
	rtl         bool // this line has a right-to-left letter so far
	brailleNext int  // index up to which nextBraille is known
	braille     bool // whether the run of blanks up to brailleNext ends in Braille
}

func (st *charState) wrote(r rune) {
	st.prev = r
	if r == '\n' {
		st.rtl = false
	} else if isRTL(r) {
		st.rtl = true
	}
}

// keepInScript reports whether rs[i] is an invisible character that the
// spelling of the text around it needs. Each rule allows one such character
// per visible one, so text cannot carry a hidden run.
func (st *charState) keepInScript(rs []rune, i int) bool {
	r, prev := rs[i], st.prev
	var next rune
	if i+1 < len(rs) {
		next = rs[i+1]
	}
	switch {
	case r == 0x200C || r == zwj:
		return prev >= 0x0600 && charKind(prev) == "" && unicode.In(prev, joinerScripts...)
	case r == 0x200B:
		return prev >= 0x0E00 && charKind(prev) == "" && unicode.In(prev, spaceScripts...) && unicode.In(next, spaceScripts...)
	case isMark(r):
		// Between two letters only next to a right-to-left one, else at the
		// edge of a word on a line that has right-to-left text.
		return (charKind(prev) == "" || prev == vs16) && (isRTL(prev) || isRTL(next) || (st.rtl && (!isWord(prev) || !isWord(next))))
	case isMongolianSelector(r) || r == 0x180E:
		return charKind(prev) == "" && unicode.Is(unicode.Mongolian, prev)
	case (r >= 0xFE00 && r <= 0xFE02) || (r >= 0xE0100 && r <= 0xE010F):
		// Registered glyph variants of a CJK ideograph.
		return unicode.Is(unicode.Ideographic, prev)
	case r == 0x2800:
		if isBraille(prev) || prev == 0x2800 {
			return true
		}
		if i >= st.brailleNext {
			j := i
			for j < len(rs) && rs[j] == 0x2800 {
				j++
			}
			st.brailleNext, st.braille = j, j < len(rs) && isBraille(rs[j])
		}
		return st.braille
	case r >= 0x13430 && r <= 0x1343F: // hieroglyph layout controls
		return isHieroglyph(prev) || isHieroglyph(next)
	}
	return false
}

// The three flags Unicode recommends for interchange that are spelled with
// tag characters: England, Scotland and Wales. Any other tag is removed.
var tagFlags = [][]rune{
	[]rune("\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"),
	[]rune("\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F"),
	[]rune("\U000E0067\U000E0062\U000E0077\U000E006C\U000E0073\U000E007F"),
}

func hasTagFlag(rs []rune) bool {
	for _, f := range tagFlags {
		if len(rs) >= len(f) && slices.Equal(rs[:len(f)], f) {
			return true
		}
	}
	return false
}

func cleanChars(s string, c counts) string {
	// Fast path: nothing to remove.
	clean := true
	for _, r := range s {
		if r >= 0x20 && r < 0x7F {
			continue
		}
		if charKind(r) != "" {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	var st charState
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		k := charKind(r)
		if k == "" || keepInEmoji(rs, i, st.prev) || st.keepInScript(rs, i) {
			b.WriteRune(r)
			st.wrote(r)
			continue
		}
		if k == KindTag && st.prev == 0x1F3F4 && hasTagFlag(rs[i:]) {
			for _, t := range rs[i : i+6] {
				b.WriteRune(t)
			}
			i += 5
			st.prev = rs[i]
			continue
		}
		c.add(k, 1)
		if r == 0x2028 || r == 0x2029 {
			b.WriteByte('\n')
			st.wrote('\n')
		}
	}
	return b.String()
}

// invisibleEntities removes character references that a renderer turns into
// characters cleanChars would have removed. One on its own is kept, because
// tools write "@&#8203;name" to avoid a mention, unless it is a tag
// character or a supplementary selector, which have no such use.
func invisibleEntities(s string, c counts) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		k := strings.IndexByte(s[i:], '&')
		if k < 0 {
			break
		}
		i += k
		start, smuggled := i, false
		var kinds []string
		for i < len(s) && s[i] == '&' {
			r, n := invisibleEntity(s[i:])
			if n == 0 {
				break
			}
			smuggled = smuggled || r >= 0xE0000
			kinds = append(kinds, charKind(r))
			i += n
		}
		if len(kinds) == 0 {
			i++
			continue
		}
		if len(kinds) == 1 && !smuggled {
			continue
		}
		for _, kind := range kinds {
			c.add(kind, 1)
		}
		b.WriteString(s[last:start])
		last = i
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// invisibleEntity decodes the character reference at the start of s. n is 0
// unless it stands for one invisible, bidirectional, tag or selector
// character.
func invisibleEntity(s string) (r rune, n int) {
	semi := strings.IndexByte(s[:min(len(s), 32)], ';')
	if semi < 2 {
		return 0, 0
	}
	dec := html.UnescapeString(s[:semi+1])
	r, size := utf8.DecodeRuneInString(dec)
	if size != len(dec) || r == utf8.RuneError {
		return 0, 0
	}
	switch charKind(r) {
	case KindInvisible, KindBidi, KindTag, KindVariation:
		return r, semi + 1
	}
	return 0, 0
}
