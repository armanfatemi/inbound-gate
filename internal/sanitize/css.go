package sanitize

import (
	"regexp"
	"strconv"
	"strings"
)

// Limits below which text cannot be read and beyond which it is off-screen.
const (
	unreadablePx     = 1.0  // font-size, in px or pt
	invisibleOpacity = 0.01 // opacity
	offscreenPx      = 900  // negative offset, in px or pt
	offscreenRel     = 90   // negative offset, in em, rem, %, vw ...
)

var (
	reCSSFunc  = regexp.MustCompile(`([a-z0-9-]+)\(([^()]*)\)`)
	reFontZero = regexp.MustCompile(`(?:^|\s)[+-]?0*(?:0|\.0+|0\.0*)(?:[a-z]+|%)?(?:/|\s|$)`)
)

// hiddenStyle reports whether an inline style makes its element invisible.
// v has had its comments and escapes resolved. It judges the element alone:
// text that is the same colour as a background set elsewhere is not found.
func hiddenStyle(v string) bool {
	d := map[string]string{}
	important := map[string]bool{}
	hidden, noSize := false, false
	for _, decl := range strings.Split(strings.ToLower(v), ";") {
		name, val, ok := strings.Cut(decl, ":")
		if !ok {
			continue
		}
		name = strings.Trim(name, " \t\r\n\f\"'{}")
		val, flag, _ := strings.Cut(val, "!")
		val = strings.Trim(val, " \t\r\n\f\"'{}")
		if hiddenDeclaration(name, val) {
			if name == "width" || name == "max-width" {
				noSize = true
			} else {
				hidden = true
			}
		}
		// The shorthand sets the colour too, to none if it names none.
		if name == "background" {
			name, val = "background-color", backgroundColor(val)
		}
		// The last one counts, unless an earlier one is important.
		strong := strings.HasPrefix(strings.TrimSpace(flag), "important")
		if !important[name] || strong {
			d[name], important[name] = val, strong
		}
	}
	if hidden || (noSize && !wide(d["min-width"])) {
		return true
	}
	if p := d["position"]; p == "absolute" || p == "fixed" || p == "relative" {
		for _, side := range []string{"left", "top", "right", "bottom"} {
			if offscreen(d[side]) {
				return true
			}
		}
	}
	switch d["color"] {
	case "inherit", "initial", "unset", "revert", "revert-layer":
		return false // means another colour for the text than for the background
	}
	// Text in the colour of its own background.
	return d["color"] != "" && canonicalColor(d["color"]) == canonicalColor(d["background-color"])
}

// backgroundColor finds the colour in a background shorthand. It is the word
// that is not a position, size, repeat, box or image.
func backgroundColor(v string) string {
	if strings.Contains(v, "gradient(") {
		return "" // an image, drawn over the colour
	}
	if len(strings.Fields(v)) < 2 {
		return v // the colour alone
	}
	for _, w := range strings.Fields(reCSSURL.ReplaceAllString(v, " ")) {
		if w[0] == '#' || cssColorName(w) {
			return w
		}
	}
	if m := reColorFunc.FindString(v); m != "" {
		return m
	}
	return ""
}

var (
	reCSSURL    = regexp.MustCompile(`url\([^)]*\)`)
	reColorFunc = regexp.MustCompile(`(?:rgb|hsl)a?\([^()]*\)`)
	// Words a background shorthand can hold that are no colours.
	backgroundWords = map[string]bool{
		"none": true, "repeat": true, "no-repeat": true, "repeat-x": true, "repeat-y": true, "space": true, "round": true,
		"scroll": true, "fixed": true, "local": true, "left": true, "right": true, "top": true, "bottom": true, "center": true,
		"cover": true, "contain": true, "auto": true, "border-box": true, "padding-box": true, "content-box": true, "text": true,
	}
)

func cssColorName(w string) bool {
	return strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") == "" && !backgroundWords[w]
}

// wide reports whether a min-width clearly undoes a width of nothing.
func wide(v string) bool {
	n, unit, ok := cssNumber(v)
	return ok && ((unit == "px" && n >= 100) || ((unit == "%" || unit == "vw") && n >= 50))
}

func hiddenDeclaration(name, val string) bool {
	switch name {
	case "display":
		return val == "none"
	case "visibility":
		return val == "hidden" || val == "collapse"
	case "content-visibility":
		return val == "hidden"
	case "mso-hide":
		return val == "all"
	case "font-size":
		n, unit, ok := cssNumber(val)
		return ok && (n == 0 || (n > 0 && n <= unreadablePx && (unit == "px" || unit == "pt")))
	case "font":
		return reFontZero.MatchString(val)
	case "opacity":
		return faint(val)
	case "color", "-webkit-text-fill-color":
		return transparent(val)
	case "width", "height", "max-width", "max-height":
		n, _, ok := cssNumber(val)
		return ok && n == 0
	case "text-indent", "margin-left", "margin-top", "margin-right":
		return offscreen(val)
	case "scale", "zoom":
		n, _, ok := cssNumber(val)
		return ok && n == 0
	case "clip", "clip-path", "transform", "filter":
		for _, m := range reCSSFunc.FindAllStringSubmatch(val, -1) {
			if hiddenFunction(m[1], strings.FieldsFunc(m[2], func(r rune) bool { return r == ',' || r == ' ' })) {
				return true
			}
		}
	}
	return false
}

func hiddenFunction(name string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	n, unit, ok := cssNumber(args[0])
	switch name {
	case "opacity":
		return faint(args[0])
	case "scale", "scalex", "scaley", "circle":
		return ok && n == 0
	case "inset":
		return ok && unit == "%" && n >= 50
	case "translate", "translatex", "translatey":
		for _, a := range args {
			if offscreen(a) {
				return true
			}
		}
	case "rect": // clip: an empty rectangle, as in "visually hidden" classes
		if !ok || len(args) != 4 {
			return false
		}
		var side [4]float64
		for i, a := range args {
			if side[i], _, ok = cssNumber(a); !ok {
				return false
			}
		}
		return side[0] >= side[2] || side[1] <= side[3]
	}
	return false
}

// cssNumber parses a number with an optional unit.
func cssNumber(v string) (n float64, unit string, ok bool) {
	i := 0
	for i < len(v) && (isDigit(v[i]) || v[i] == '.' || v[i] == '-' || v[i] == '+') {
		i++
	}
	// An exponent, but not the unit em or ex.
	if i > 0 && i+1 < len(v) && (v[i] == 'e' || v[i] == 'E') {
		j := i + 1
		if v[j] == '-' || v[j] == '+' {
			j++
		}
		if j < len(v) && isDigit(v[j]) {
			for i = j; i < len(v) && isDigit(v[i]); {
				i++
			}
		}
	}
	n, err := strconv.ParseFloat(v[:i], 64)
	return n, strings.TrimSpace(v[i:]), err == nil
}

func faint(v string) bool {
	n, unit, ok := cssNumber(v)
	if unit == "%" {
		n /= 100
	}
	return ok && n <= invisibleOpacity
}

func offscreen(v string) bool {
	n, unit, ok := cssNumber(v)
	if unit == "px" || unit == "pt" {
		return ok && n <= -offscreenPx
	}
	return ok && n <= -offscreenRel && unit != ""
}

func transparent(v string) bool {
	if v == "transparent" {
		return true
	}
	if strings.HasPrefix(v, "#") {
		return (len(v) == 5 && v[4] == '0') || (len(v) == 9 && v[7:] == "00")
	}
	for _, m := range reCSSFunc.FindAllStringSubmatch(v, 1) {
		args := strings.FieldsFunc(m[2], func(r rune) bool { return r == ',' || r == ' ' || r == '/' })
		if len(args) == 4 && (strings.HasPrefix(m[1], "rgb") || strings.HasPrefix(m[1], "hsl")) {
			return faint(args[3])
		}
	}
	return false
}

// canonicalColor makes the common spellings of one colour equal.
func canonicalColor(v string) string {
	switch v {
	case "white":
		return "#ffffff"
	case "black":
		return "#000000"
	}
	if len(v) == 4 && v[0] == '#' {
		return string([]byte{'#', v[1], v[1], v[2], v[2], v[3], v[3]})
	}
	return strings.Join(strings.Fields(v), "")
}
