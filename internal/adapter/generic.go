package adapter

import (
	"fmt"
	"strings"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/jsonpath"
)

type genericField struct {
	path       jsonpath.Path
	structural bool
	author     *jsonpath.Path
	staticAuth string
	trust      envelope.Trust
	trustPath  *jsonpath.Path
	trustMap   map[string]envelope.Trust
}

type generic struct {
	eventType  config.Locator
	typePath   *jsonpath.Path
	deliveryID config.Locator
	idPath     *jsonpath.Path
	fields     []genericField
	untrusted  bool
}

func newGeneric(src *config.Source) (*generic, error) {
	g := &generic{eventType: src.EventType, deliveryID: src.DeliveryID, untrusted: src.Unmapped == "untrusted"}
	var err error
	if src.EventType.Path != "" {
		if g.typePath, err = compilePtr(src.EventType.Path); err != nil {
			return nil, fmt.Errorf("source %q: event_type.path: %w", src.ID, err)
		}
	}
	if src.DeliveryID.Path != "" {
		if g.idPath, err = compilePtr(src.DeliveryID.Path); err != nil {
			return nil, fmt.Errorf("source %q: delivery_id.path: %w", src.ID, err)
		}
	}
	for i, f := range src.Fields {
		p, err := jsonpath.Compile(f.Path)
		if err != nil {
			return nil, fmt.Errorf("source %q: fields[%d].path: %w", src.ID, i, err)
		}
		gf := genericField{path: p, structural: f.Class == "structural", staticAuth: f.Author, trust: envelope.TrustUnknown}
		if f.AuthorPath != "" {
			if gf.author, err = compilePtr(f.AuthorPath); err != nil {
				return nil, fmt.Errorf("source %q: fields[%d].author_path: %w", src.ID, i, err)
			}
		}
		if f.Trust != "" {
			gf.trust = envelope.Trust(f.Trust)
		}
		if f.TrustPath != "" {
			if gf.trustPath, err = compilePtr(f.TrustPath); err != nil {
				return nil, fmt.Errorf("source %q: fields[%d].trust_path: %w", src.ID, i, err)
			}
			gf.trustMap = map[string]envelope.Trust{}
			for k, v := range f.TrustMap {
				gf.trustMap[k] = envelope.Trust(v)
			}
		}
		g.fields = append(g.fields, gf)
	}
	return g, nil
}

func compilePtr(expr string) (*jsonpath.Path, error) {
	p, err := jsonpath.Compile(expr)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (g *generic) locate(l config.Locator, p *jsonpath.Path, r Request, doc any) string {
	switch {
	case l.Value != "":
		return l.Value
	case l.Header != "":
		return strings.TrimSpace(r.Header.Get(l.Header))
	case p != nil:
		v, _ := p.First(doc)
		if scalar(v) {
			return str(v)
		}
	}
	return ""
}

func (g *generic) Adapt(r Request) (*Event, error) {
	doc, err := decode(r.Header, r.Body)
	if err != nil {
		return nil, err
	}
	typ := g.locate(g.eventType, g.typePath, r, doc)
	if typ == "" {
		if g.eventType.IsZero() {
			typ = "event"
		} else {
			return nil, fmt.Errorf("%w: event type not found", ErrMalformed)
		}
	}
	if err := validType(typ); err != nil {
		return nil, err
	}
	id := g.locate(g.deliveryID, g.idPath, r, doc)
	if err := validDeliveryID(id); err != nil {
		return nil, err
	}

	ev := &Event{Type: typ, DeliveryID: id, Structural: map[string]any{}, Doc: doc}
	used := map[string]bool{}
	if g.typePath != nil {
		markUsed(doc, *g.typePath, used)
	}
	if g.idPath != nil {
		markUsed(doc, *g.idPath, used)
	}
	for _, f := range g.fields {
		if f.structural {
			collectStructural(doc, ev.Structural, used, f.path.String(), f.path)
			continue
		}
		for _, m := range f.path.Find(doc) {
			for _, leaf := range stringLeaves(m) {
				used[leaf.Path] = true
				ev.Fields = append(ev.Fields, Field{
					Name:   leaf.Path,
					Text:   leaf.Value.(string),
					Author: g.author(doc, f, m.Path),
					Trust:  g.trust(doc, f, m.Path),
				})
			}
		}
	}
	if g.untrusted {
		ev.Fields = addUnmapped(doc, used, ev.Fields)
	}
	sortFields(ev.Fields)
	return ev, nil
}

func (g *generic) author(doc any, f genericField, at string) string {
	if f.author != nil {
		return str(firstAt(doc, *f.author, at))
	}
	return f.staticAuth
}

func (g *generic) trust(doc any, f genericField, at string) envelope.Trust {
	if f.trustPath == nil {
		return f.trust
	}
	v := str(firstAt(doc, *f.trustPath, at))
	if t, ok := f.trustMap[v]; ok {
		return t
	}
	if t := envelope.Trust(v); t.Valid() {
		return t
	}
	return envelope.TrustUnknown
}

// stringLeaves returns the scalar values at or below a match as text.
// Numbers and booleans in an authored location are delivered as text.
func stringLeaves(m jsonpath.Match) []jsonpath.Match {
	if scalar(m.Value) {
		if m.Value == nil {
			return nil
		}
		return []jsonpath.Match{{Path: m.Path, Value: str(m.Value)}}
	}
	var out []jsonpath.Match
	jsonpath.Leaves(m.Value, func(p string, v any) {
		if s := str(v); v != nil && s != "" {
			full := m.Path
			if strings.HasPrefix(p, "[") {
				full += p
			} else {
				full += "." + p
			}
			out = append(out, jsonpath.Match{Path: full, Value: s})
		}
	})
	return out
}

func markUsed(doc any, p jsonpath.Path, used map[string]bool) {
	for _, m := range p.Find(doc) {
		used[m.Path] = true
	}
}
