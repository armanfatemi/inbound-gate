// Package envelope defines the message Inbound Gate delivers to an agent, and
// the functions an agent uses to verify it.
//
// The envelope is the gate's contract with its consumers. Its rules:
//
//   - Text written by a person appears only in Untrusted, never in
//     Event.Structural.
//   - Every untrusted field names its author and that author's trust level.
//   - The gate never produces prompt text. How untrusted text is shown to a
//     model is the consumer's decision.
package envelope

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"
)

// SchemaVersion is the envelope contract version. It changes only when the
// shape of the envelope changes.
const SchemaVersion = "1"

// Envelope is what the gate delivers to the agent for one inbound event.
type Envelope struct {
	GateVersion   string           `json:"gate_version"`
	EnvelopeID    string           `json:"envelope_id"`
	ReceivedAt    time.Time        `json:"received_at"`
	Source        Source           `json:"source"`
	Event         Event            `json:"event"`
	Untrusted     []Field          `json:"untrusted"`
	Detectors     []DetectorResult `json:"detectors"`
	Policy        Decision         `json:"policy"`
	ContentSHA256 string           `json:"content_sha256"`
}

// Source describes where the event came from.
type Source struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Verified means a signature over the body was checked and matched.
	Verified bool `json:"verified"`
	// Auth is "token" when the sender presented a shared token instead of a
	// signature: Verified is then false, because nothing covers the body.
	Auth       string `json:"auth,omitempty"`
	DeliveryID string `json:"delivery_id,omitempty"`
}

// Event carries the event type and the provider-generated fields the source
// adapter classified as structural: identifiers, enums, counts, timestamps
// and URLs the provider built.
type Event struct {
	Type       string         `json:"type"`
	Structural map[string]any `json:"structural"`
	// Modifications lists hidden characters removed from structural values.
	// Provider-generated values rarely contain any; when they do, the value
	// was probably chosen by a person (a label or category name).
	Modifications []StructuralModification `json:"modifications,omitempty"`
}

// StructuralModification records a change to one structural value.
type StructuralModification struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

// Author identifies who wrote an untrusted field.
type Author struct {
	ID    string `json:"id"`
	Trust Trust  `json:"trust"`
}

// Field is one piece of authored text, after sanitizing.
type Field struct {
	Name           string         `json:"name"`
	Author         Author         `json:"author"`
	Text           string         `json:"text"`
	OriginalSHA256 string         `json:"original_sha256"`
	Modifications  []Modification `json:"modifications"`
	Truncated      bool           `json:"truncated"`
	Redacted       bool           `json:"redacted,omitempty"`
}

// Modification records one kind of change the sanitizer made to a field.
type Modification struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

// DetectorResult is the signal from one detector plug-in. Detectors inform
// policy; they are not a security boundary.
type DetectorResult struct {
	Detector string   `json:"detector"`
	Score    float64  `json:"score"`
	Labels   []string `json:"labels,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// Action is a policy outcome.
type Action string

// Policy actions.
const (
	ActionDeliver    Action = "deliver"
	ActionDrop       Action = "drop"
	ActionQuarantine Action = "quarantine"
)

// Decision records which policy rule matched and what it decided.
type Decision struct {
	Rule     string   `json:"rule"`
	Action   Action   `json:"action"`
	Reason   string   `json:"reason,omitempty"`
	Redacted []string `json:"redacted,omitempty"`
	Released bool     `json:"released,omitempty"`
}

// MarshalJSON writes nil lists as [] so consumers can always iterate.
func (e Envelope) MarshalJSON() ([]byte, error) {
	type plain Envelope
	p := plain(e)
	if p.Untrusted == nil {
		p.Untrusted = []Field{}
	}
	if p.Detectors == nil {
		p.Detectors = []DetectorResult{}
	}
	if p.Event.Structural == nil {
		p.Event.Structural = map[string]any{}
	}
	for i := range p.Untrusted {
		if p.Untrusted[i].Modifications == nil {
			p.Untrusted[i].Modifications = []Modification{}
		}
	}
	return json.Marshal(p)
}

// Decode parses an envelope strictly: unknown top-level or nested fields are
// an error, so a consumer notices when the contract changes under it.
func Decode(raw []byte) (*Envelope, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var e Envelope
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	return &e, nil
}

//go:embed schema.json
var schema []byte

// Schema returns the envelope's JSON Schema (draft 2020-12).
func Schema() []byte {
	out := make([]byte, len(schema))
	copy(out, schema)
	return out
}
