// Package audit writes one JSON line per gate decision and exposes metrics.
//
// By default no payload text is written: records carry hashes, field names,
// authors, rule names and counts. Set include_content to add the sanitized
// text of untrusted fields.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
)

// Stages of an event's life.
const (
	StageRejected       = "rejected"        // failed an ingress or authentication check
	StageDuplicate      = "duplicate"       // already accepted inside the dedupe window
	StageHandshake      = "handshake"       // the provider checked the endpoint; answered, no event
	StageDecided        = "decided"         // policy decided; envelope queued, held or dropped
	StageDelivered      = "delivered"       // agent accepted the envelope
	StageDeliveryRetry  = "delivery_retry"  // an attempt failed; will retry
	StageDeliveryFailed = "delivery_failed" // gave up; moved to quarantine
	StageReleased       = "released"        // operator released from quarantine
	StageDropped        = "dropped"         // operator dropped from quarantine
	StageExpired        = "expired"         // held longer than quarantine.retention; text deleted
	StageError          = "error"           // internal failure

	// These two are about the gate itself, not about an event.
	StageConfigReloaded     = "config_reloaded"
	StageConfigReloadFailed = "config_reload_failed" // the running config stays in use
)

// Record is one audit line.
type Record struct {
	Time          time.Time                 `json:"time"`
	Stage         string                    `json:"stage"`
	Source        string                    `json:"source,omitempty"`
	EnvelopeID    string                    `json:"envelope_id,omitempty"`
	DeliveryID    string                    `json:"delivery_id,omitempty"`
	EventType     string                    `json:"event_type,omitempty"`
	Verified      *bool                     `json:"verified,omitempty"`
	Auth          string                    `json:"auth,omitempty"` // "token" when a shared token was accepted instead of a signature
	Action        string                    `json:"action,omitempty"`
	Rule          string                    `json:"rule,omitempty"`
	Reason        string                    `json:"reason,omitempty"`
	MinTrust      string                    `json:"min_trust,omitempty"`
	HTTPStatus    int                       `json:"http_status,omitempty"`
	RemoteIP      string                    `json:"remote_ip,omitempty"`
	ContentSHA256 string                    `json:"content_sha256,omitempty"`
	BodyBytes     int                       `json:"body_bytes,omitempty"`
	Fields        []Field                   `json:"fields,omitempty"`
	Redacted      []string                  `json:"redacted,omitempty"`
	Detectors     []envelope.DetectorResult `json:"detectors,omitempty"`
	Destination   string                    `json:"destination,omitempty"` // where it is being delivered: a name from destinations, or "default"
	Attempt       int                       `json:"attempt,omitempty"`
	LatencyMS     float64                   `json:"latency_ms,omitempty"`
	DryRun        bool                      `json:"dry_run,omitempty"`
	ConfigSHA256  string                    `json:"config_sha256,omitempty"` // for a config reload: the start of the file's hash

	// Envelope is the stored envelope, when the stage changed it. It is
	// never written to the log; sinks such as the UI's event history use it.
	Envelope []byte `json:"-"`
}

// Field summarises one untrusted field without its text.
type Field struct {
	Name           string                  `json:"name"`
	Author         string                  `json:"author"`
	Trust          envelope.Trust          `json:"trust"`
	OriginalSHA256 string                  `json:"original_sha256"`
	Modifications  []envelope.Modification `json:"modifications,omitempty"`
	Truncated      bool                    `json:"truncated,omitempty"`
	Text           string                  `json:"text,omitempty"`
}

// Fields summarises an envelope's untrusted fields for the log.
func Fields(fs []envelope.Field, includeContent bool) []Field {
	out := make([]Field, 0, len(fs))
	for _, f := range fs {
		a := Field{
			Name:           f.Name,
			Author:         f.Author.ID,
			Trust:          f.Author.Trust,
			OriginalSHA256: f.OriginalSHA256,
			Modifications:  f.Modifications,
			Truncated:      f.Truncated,
		}
		if includeContent {
			a.Text = f.Text
		}
		out = append(out, a)
	}
	return out
}

// Logger writes records as JSON lines to every writer.
type Logger struct {
	mu      sync.Mutex
	writers []io.Writer
	sinks   []func(Record)
	now     func() time.Time
	// IncludeContent is the configured include_content setting.
	IncludeContent bool
}

// New returns a Logger writing to ws. With no writers it discards.
func New(includeContent bool, ws ...io.Writer) *Logger {
	return &Logger{writers: ws, now: time.Now, IncludeContent: includeContent}
}

// AddSink calls fn with every record after it is written, in log order.
// fn runs on the caller's goroutine while the logger is locked, so it must
// return quickly; hand the record to a queue rather than doing I/O.
func (l *Logger) AddSink(fn func(Record)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sinks = append(l.sinks, fn)
}

// Log writes r, filling in Time if unset. Write errors are ignored after
// the first writer so one broken sink does not stop the others.
func (l *Logger) Log(r Record) {
	if l == nil {
		return
	}
	if r.Time.IsZero() {
		r.Time = l.now().UTC()
	}
	var b []byte
	if len(l.writers) > 0 {
		var err error
		if b, err = json.Marshal(r); err != nil {
			return
		}
		b = append(b, '\n')
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, w := range l.writers {
		_, _ = w.Write(b)
	}
	for _, fn := range l.sinks {
		fn(r)
	}
}
