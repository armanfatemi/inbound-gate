package sanitize

import (
	"strings"
	"unicode"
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
	case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF):
		return KindVariation
	case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C:
		return KindBidi
	case isInvisible(r):
		return KindInvisible
	}
	return ""
}

// isInvisible reports characters that render as nothing or as blank space
// indistinguishable from nothing: every Unicode format character (Cf) plus
// fillers and joiners outside that category.
func isInvisible(r rune) bool {
	switch r {
	case 0x034F, // combining grapheme joiner
		0x115F, 0x1160, 0x3164, 0xFFA0, // Hangul fillers
		0x17B4, 0x17B5, // Khmer inherent vowels
		0x180E, // Mongolian vowel separator
		0x2800, // Braille blank
		0xFFFC: // object replacement character
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// IsRemovedRune reports whether the sanitizer removes r outside an emoji
// sequence. Exposed for tests and fuzzing.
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

func cleanChars(s string, c counts) string {
	// Fast path: nothing to remove.
	clean := true
	for _, r := range s {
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
	var prev rune
	for i, r := range rs {
		k := charKind(r)
		if k == "" || keepInEmoji(rs, i, prev) {
			b.WriteRune(r)
			prev = r
			continue
		}
		c.add(k, 1)
		if r == 0x2028 || r == 0x2029 {
			b.WriteByte('\n')
			prev = '\n'
		}
	}
	return b.String()
}
