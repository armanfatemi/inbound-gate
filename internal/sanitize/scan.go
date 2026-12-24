package sanitize

import (
	"regexp"
	"strings"
)

// anchored compiles pattern so it only matches at the start of the input.
func anchored(pattern string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:` + pattern + `)`)
}

// replaceAt tries re (which must be anchored) only at bytes listed in
// starts, on a window ending at the next newline or after window bytes.
// It is equivalent to a leftmost scan for patterns that cannot span lines
// and always begin with one of the start bytes, and it avoids Go's slow
// unanchored regexp search on large inputs.
func replaceAt(s, starts string, re *regexp.Regexp, window int, fn func(sub []string) string) string {
	return replaceAtFunc(s, starts, nil, re, window, func(_ int, sub []string) string { return fn(sub) })
}

// replaceAtFunc is replaceAt with the offset of the match in s, and an
// optional cheap test that must hold for the pattern to match.
func replaceAtFunc(s, starts string, may func(rest string) bool, re *regexp.Regexp, window int, fn func(at int, sub []string) string) string {
	var b strings.Builder
	last, i := 0, 0
	nl := -1 // cached index of the next newline at or after i; len(s) if none
	for i < len(s) {
		k := strings.IndexAny(s[i:], starts)
		if k < 0 {
			break
		}
		i += k
		if may != nil && !may(s[i:]) {
			i++
			continue
		}
		if nl < i {
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				nl = i + n
			} else {
				nl = len(s)
			}
		}
		end := nl
		if window > 0 && end-i > window {
			end = i + window
		}
		loc := re.FindStringSubmatchIndex(s[i:end])
		if loc == nil {
			i++
			continue
		}
		sub := make([]string, len(loc)/2)
		for g := range sub {
			if loc[2*g] >= 0 {
				sub[g] = s[i+loc[2*g] : i+loc[2*g+1]]
			}
		}
		if b.Cap() == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[last:i])
		b.WriteString(fn(i, sub))
		i += loc[1]
		if loc[1] == 0 {
			b.WriteByte(s[i])
			i++
		}
		last = i
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}
