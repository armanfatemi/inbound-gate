// Package adapter turns a provider's webhook payload into a normalized event:
// an event type, provider-generated structural values, and authored text
// fields each with an author and a trust level.
//
// The classification rule: a value is structural only if the adapter knows
// the provider generated it (an id, a state, a timestamp, a URL). Everything
// a person typed is authored. Anything the adapter does not know is either
// dropped or, with unmapped: untrusted, delivered as authored by an unknown
// author. Nothing unknown is ever delivered as structural.
package adapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/jsonpath"
)

// ErrMalformed means the request could not be read as an event.
var ErrMalformed = errors.New("malformed payload")

// ErrUnsupportedMedia means the content type is not one the source accepts.
var ErrUnsupportedMedia = errors.New("unsupported content type")

// Request is the verified webhook.
type Request struct {
	Header http.Header
	Body   []byte
}

// Field is one authored value before sanitizing.
type Field struct {
	Name   string
	Text   string
	Author string
	Trust  envelope.Trust
}

// Event is the normalized result.
type Event struct {
	Type       string
	DeliveryID string
	Structural map[string]any
	Fields     []Field
	// Reply, when set, means the request is the provider checking the
	// endpoint, not an event. The gate answers with this text, only if the
	// request's signature was checked, and records nothing but an audit line.
	Reply string
	// Doc is the decoded payload, kept for callers that need it.
	Doc any
}

// Adapter classifies one source's payloads.
type Adapter interface {
	Adapt(r Request) (*Event, error)
}

// ForSource builds the adapter for a configured source.
func ForSource(src *config.Source) (Adapter, error) {
	switch src.Kind {
	case config.KindGitHub:
		return newGitHub(src), nil
	case config.KindGeneric:
		return newGeneric(src)
	case config.KindSlack:
		return newSlack(src), nil
	case config.KindGitLab:
		return newGitLab(src), nil
	case config.KindLinear:
		return newLinear(src), nil
	}
	return nil, fmt.Errorf("adapter: unknown kind %q", src.Kind)
}

var (
	reEventType  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$`)
	reDeliveryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// validType checks an event type is an identifier, not free text: event
// types come from the sender and end up in policy and in the envelope.
func validType(t string) error {
	if !reEventType.MatchString(t) {
		return fmt.Errorf("%w: event type %q is not an identifier", ErrMalformed, truncateForError(t))
	}
	return nil
}

func validDeliveryID(id string) error {
	if id != "" && !reDeliveryID.MatchString(id) {
		return fmt.Errorf("%w: delivery id %q is not an identifier", ErrMalformed, truncateForError(id))
	}
	return nil
}

func truncateForError(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// MediaType returns the request's media type, lowercased, without
// parameters. An empty Content-Type is treated as JSON.
func MediaType(h http.Header) string {
	ct := h.Get("Content-Type")
	if ct == "" {
		return "application/json"
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(ct))
	}
	return mt
}

// AcceptsMedia reports whether a source of kind accepts media type mt.
// GitHub can be configured to send form-encoded payloads.
func AcceptsMedia(kind, mt string) bool {
	if mt == "application/json" || strings.HasSuffix(mt, "+json") {
		return true
	}
	return kind == config.KindGitHub && mt == "application/x-www-form-urlencoded"
}

// decode parses the body as JSON, or as a form with a JSON "payload" field.
// Numbers become int64 when integral and float64 otherwise.
func decode(h http.Header, body []byte) (any, error) {
	raw := body
	if MediaType(h) == "application/x-www-form-urlencoded" {
		form, err := url.ParseQuery(string(body))
		if err != nil || form.Get("payload") == "" {
			return nil, fmt.Errorf("%w: form body has no payload field", ErrMalformed)
		}
		raw = []byte(form.Get("payload"))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data after JSON value", ErrMalformed)
	}
	if _, ok := doc.(map[string]any); !ok {
		return nil, fmt.Errorf("%w: payload must be a JSON object", ErrMalformed)
	}
	return normalizeNumbers(doc), nil
}

func normalizeNumbers(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			t[k] = normalizeNumbers(c)
		}
		return t
	case []any:
		for i, c := range t {
			t[i] = normalizeNumbers(c)
		}
		return t
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i
		}
		f, _ := t.Float64()
		return f
	}
	return v
}

// scalar reports whether v is a JSON scalar (string, number, bool, null).
func scalar(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}

// collect evaluates structural paths. A path with [*] yields a list.
func collectStructural(doc any, out map[string]any, used map[string]bool, key string, p jsonpath.Path) {
	matches := p.Find(doc)
	wild := strings.Contains(p.String(), "[*]")
	var list []any
	for _, m := range matches {
		if !scalar(m.Value) {
			continue
		}
		used[m.Path] = true
		if wild {
			list = append(list, m.Value)
		} else {
			out[key] = m.Value
		}
	}
	if wild && len(list) > 0 {
		out[key] = list
	}
}

// addUnmapped appends every unclaimed string leaf as an authored field of
// unknown authorship.
func addUnmapped(doc any, used map[string]bool, fields []Field) []Field {
	jsonpath.Leaves(doc, func(path string, v any) {
		s, ok := v.(string)
		if !ok || s == "" || used[path] {
			return
		}
		fields = append(fields, Field{Name: path, Text: s, Trust: envelope.TrustUnknown})
	})
	return fields
}

func sortFields(fs []Field) {
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Name < fs[j].Name })
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}
