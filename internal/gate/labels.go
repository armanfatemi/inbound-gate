package gate

import (
	"strings"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/sanitize"
)

// Longest field name and author id, in characters.
const (
	maxNameChars   = 1024
	maxAuthorChars = 256
)

// cleanLabel cleans a field name or author id. Both can come from the
// payload: a name can hold a JSON key, an id whatever author_path points at.
// A label that something was removed from ends in "~", so that it cannot pass
// for another one: "ad<!-- -->min" must not become "admin". What was removed
// is added to mods.
func cleanLabel(s string, maxChars int, mods *[]envelope.Modification) string {
	if s == "" {
		return s
	}
	r := sanitize.Clean(s, sanitize.Options{HTML: true, Markdown: true, RoleTokens: true, Links: "keep", Images: "keep", MaxChars: maxChars})
	changed := false
	for _, m := range r.Modifications {
		if m.Kind != sanitize.KindNormalized && !strings.HasSuffix(m.Kind, "_found") {
			addModification(mods, m)
			changed = true
		}
	}
	line := strings.Join(strings.FieldsFunc(r.Text, func(c rune) bool { return c == '\n' || c == '\r' || c == '\t' }), " ")
	if changed || line != r.Text {
		line += "~"
	}
	return line
}

func addModification(mods *[]envelope.Modification, m envelope.Modification) {
	for i := range *mods {
		if (*mods)[i].Kind == m.Kind {
			(*mods)[i].Count += m.Count
			return
		}
	}
	*mods = append(*mods, m)
}
