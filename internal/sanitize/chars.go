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

// IsRemovedRune reports whether the sanitizer always removes r. Exposed for
// tests and fuzzing.
func IsRemovedRune(r rune) bool { return charKind(r) != "" }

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
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		k := charKind(r)
		if k == "" {
			b.WriteRune(r)
			continue
		}
		c.add(k, 1)
		if r == 0x2028 || r == 0x2029 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
