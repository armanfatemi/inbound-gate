// Package jsonpath resolves the small path language used in the config to
// point at values in a JSON payload:
//
//	ticket.subject          object keys separated by dots
//	comments[0].body        an array index
//	comments[*].body        every element of an array
//	data["odd.key"].value   a quoted key containing dots or brackets
package jsonpath

import (
	"fmt"
	"strconv"
	"strings"
)

type step struct {
	key   string
	index int // -1: not an index step; -2: wildcard
}

// Path is a compiled path.
type Path struct {
	raw   string
	steps []step
}

// String returns the path as written.
func (p Path) String() string { return p.raw }

// Compile parses a path expression.
func Compile(expr string) (Path, error) {
	if strings.TrimSpace(expr) == "" {
		return Path{}, fmt.Errorf("jsonpath: empty path")
	}
	var steps []step
	i := 0
	for i < len(expr) {
		switch expr[i] {
		case '.':
			if i == 0 || i == len(expr)-1 || expr[i+1] == '.' {
				return Path{}, fmt.Errorf("jsonpath: %q: misplaced dot at %d", expr, i)
			}
			i++
		case '[':
			end := strings.IndexByte(expr[i:], ']')
			if end < 0 {
				return Path{}, fmt.Errorf("jsonpath: %q: unclosed [", expr)
			}
			inner := expr[i+1 : i+end]
			switch {
			case inner == "*":
				steps = append(steps, step{index: -2})
			case len(inner) >= 2 && (inner[0] == '"' || inner[0] == '\'') && inner[len(inner)-1] == inner[0]:
				steps = append(steps, step{key: inner[1 : len(inner)-1], index: -1})
			default:
				n, err := strconv.Atoi(inner)
				if err != nil || n < 0 {
					return Path{}, fmt.Errorf("jsonpath: %q: bad index [%s]", expr, inner)
				}
				steps = append(steps, step{index: n})
			}
			i += end + 1
		default:
			j := i
			for j < len(expr) && expr[j] != '.' && expr[j] != '[' {
				j++
			}
			steps = append(steps, step{key: expr[i:j], index: -1})
			i = j
		}
	}
	return Path{raw: expr, steps: steps}, nil
}

// MustCompile is Compile for paths known to be valid.
func MustCompile(expr string) Path {
	p, err := Compile(expr)
	if err != nil {
		panic(err)
	}
	return p
}

// Match is one value a path resolved to.
type Match struct {
	// Path is the concrete location, with wildcards replaced by indexes,
	// for example comments[2].body.
	Path  string
	Value any
}

// Find returns every value the path resolves to in doc, in document order.
func (p Path) Find(doc any) []Match {
	var out []Match
	var walk func(v any, i int, at string)
	walk = func(v any, i int, at string) {
		if i == len(p.steps) {
			out = append(out, Match{Path: at, Value: v})
			return
		}
		s := p.steps[i]
		switch {
		case s.index == -1:
			m, ok := v.(map[string]any)
			if !ok {
				return
			}
			child, ok := m[s.key]
			if !ok {
				return
			}
			walk(child, i+1, join(at, s.key))
		case s.index == -2:
			arr, ok := v.([]any)
			if !ok {
				return
			}
			for k, child := range arr {
				walk(child, i+1, at+"["+strconv.Itoa(k)+"]")
			}
		default:
			arr, ok := v.([]any)
			if !ok || s.index >= len(arr) {
				return
			}
			walk(arr[s.index], i+1, at+"["+strconv.Itoa(s.index)+"]")
		}
	}
	walk(doc, 0, "")
	return out
}

// First returns the first match's value.
func (p Path) First(doc any) (any, bool) {
	m := p.Find(doc)
	if len(m) == 0 {
		return nil, false
	}
	return m[0].Value, true
}

func join(at, key string) string {
	if strings.ContainsAny(key, ".[]") {
		return at + `["` + key + `"]`
	}
	if at == "" {
		return key
	}
	return at + "." + key
}

// Leaves walks doc and calls fn for every scalar value with its path.
// Objects are visited in sorted key order so output is deterministic.
func Leaves(doc any, fn func(path string, v any)) {
	var walk func(v any, at string)
	walk = func(v any, at string) {
		switch t := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(t) {
				walk(t[k], join(at, k))
			}
		case []any:
			for i, c := range t {
				walk(c, at+"["+strconv.Itoa(i)+"]")
			}
		default:
			fn(at, v)
		}
	}
	walk(doc, "")
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// Insertion sort keeps this dependency-free; maps here are small.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// Generalize replaces every array index in a concrete path with [*], so
// comments[3].body matches the configured pattern comments[*].body.
func Generalize(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '[' {
			end := strings.IndexByte(path[i:], ']')
			if end > 0 {
				inner := path[i+1 : i+end]
				if _, err := strconv.Atoi(inner); err == nil {
					b.WriteString("[*]")
					i += end
					continue
				}
			}
		}
		b.WriteByte(path[i])
	}
	return b.String()
}
