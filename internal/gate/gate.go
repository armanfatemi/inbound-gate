// Package gate is the pipeline: it takes a received webhook through
// authentication, classification, sanitizing, detection and policy, and
// records the outcome durably before the sender gets its response.
package gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/adapter"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/auth"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/detector"
	"github.com/armanfatemi/inbound-gate/internal/policy"
	"github.com/armanfatemi/inbound-gate/internal/sanitize"
	"github.com/armanfatemi/inbound-gate/internal/store"
	"github.com/armanfatemi/inbound-gate/internal/version"
)

// Gate holds the compiled configuration and its collaborators.
type Gate struct {
	live    atomic.Pointer[snapshot]
	store   *store.Store
	audit   *audit.Logger
	metrics *audit.Metrics
	limits  *ipLimits // outlives a reload, so nobody gets a fresh budget from one

	now   func() time.Time
	newID func() string
	wake  chan struct{}
}

// snapshot is one config and everything compiled from it. It never changes:
// a reload replaces it whole. Each webhook loads it once and uses it to the
// end, so no decision mixes two configs.
type snapshot struct {
	cfg       *config.Config
	detectors *detector.Set
	policy    *policy.Engine
	sources   map[string]*source
}

type source struct {
	cfg      *config.Source
	verifier auth.Verifier
	adapter  adapter.Adapter
	sanitize sanitize.Options
}

// Options are the collaborators New does not build itself.
type Options struct {
	Audit   *audit.Logger  // nil discards
	Metrics *audit.Metrics // nil creates a private registry
	Now     func() time.Time
	NewID   func() string
}

// New compiles everything the config describes. It fails on any problem
// that would otherwise surface on the first webhook.
func New(cfg *config.Config, st *store.Store, opts Options) (*Gate, error) {
	g := &Gate{
		store:   st,
		audit:   opts.Audit,
		metrics: opts.Metrics,
		limits:  newIPLimits(),
		now:     opts.Now,
		newID:   opts.NewID,
		wake:    make(chan struct{}, 1),
	}
	if g.audit == nil {
		g.audit = audit.New(false)
	}
	if g.metrics == nil {
		g.metrics = audit.NewMetrics()
	}
	if g.now == nil {
		g.now = time.Now
	}
	if st != nil {
		g.metrics.WatchQuarantine(st.HeldStats)
	}
	if g.newID == nil {
		g.newID = NewEnvelopeID
	}
	s, err := g.compile(cfg)
	if err != nil {
		return nil, err
	}
	g.live.Store(s)
	return g, nil
}

// Config returns the config in use. Do not change it. Call it again rather
// than keep the result: a reload replaces it.
func (g *Gate) Config() *config.Config { return g.live.Load().cfg }

// Reload switches to cfg, or returns every problem that prevents it as a
// *config.Error and changes nothing. Webhooks already being handled finish
// with the config they started with.
func (g *Gate) Reload(cfg *config.Config) error {
	problems := config.NeedsRestart(g.Config(), cfg)
	s, err := g.compile(cfg)
	if err != nil {
		problems = append(problems, config.Problems(err)...)
	}
	if len(problems) > 0 {
		return &config.Error{Problems: problems}
	}
	g.live.Store(s)
	return nil
}

func (g *Gate) compile(cfg *config.Config) (*snapshot, error) {
	s := &snapshot{cfg: cfg, detectors: detector.Build(cfg.Detectors), sources: map[string]*source{}}
	s.detectors.Observe = func(name, result string, d time.Duration) {
		g.metrics.Detector.WithLabelValues(name, result).Observe(d.Seconds())
	}
	var problems []string
	var err error
	if s.policy, err = policy.Compile(cfg.Policy, s.detectors.Names()); err != nil {
		problems = config.Problems(err)
	}
	for i := range cfg.Sources {
		sc := &cfg.Sources[i]
		ad, err := adapter.ForSource(sc)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		s.sources[sc.ID] = &source{
			cfg:      sc,
			verifier: auth.ForSource(sc),
			adapter:  ad,
			sanitize: sanitize.FromConfig(sc.Sanitize),
		}
	}
	if len(problems) > 0 {
		return nil, &config.Error{Problems: problems}
	}
	return s, nil
}

// Wake returns a channel that receives when an envelope is queued.
func (g *Gate) Wake() <-chan struct{} { return g.wake }

func (g *Gate) notify() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// Input is one received webhook.
type Input struct {
	SourceID string
	Header   http.Header
	Body     []byte
	RemoteIP string
	// SkipVerify treats the request as correctly signed. For gate test.
	SkipVerify bool
	// DryRun decides without recording anything or writing the audit log.
	DryRun bool

	snap *snapshot // what decides it; Process fills it in when unset
}

// Outcome is what happened to one webhook.
type Outcome struct {
	Status   int    // HTTP status for the sender
	Stage    string // audit stage
	Reason   string
	Reply    string // plain text to answer a handshake with
	Envelope *envelope.Envelope
	// Destination is where a delivered event goes: a name from the config's
	// destinations, or config.DefaultDestination.
	Destination string
}

// Accepted reports whether the sender should consider the webhook received.
func (o Outcome) Accepted() bool {
	return o.Stage == audit.StageDecided || o.Stage == audit.StageDuplicate
}

// Process runs the pipeline for one webhook.
func (g *Gate) Process(ctx context.Context, in Input) Outcome {
	start := time.Now()
	received := g.now().UTC()
	sum := sha256.Sum256(in.Body)
	contentHash := hex.EncodeToString(sum[:])
	rec := audit.Record{Source: in.SourceID, RemoteIP: in.RemoteIP, ContentSHA256: contentHash, BodyBytes: len(in.Body), DryRun: in.DryRun}

	if in.snap == nil {
		in.snap = g.live.Load()
	}
	snap := in.snap
	src, ok := snap.sources[in.SourceID]
	if !ok {
		return g.reject(in, rec, start, http.StatusNotFound, "unknown source")
	}
	if !adapter.AcceptsMedia(src.cfg.Kind, adapter.MediaType(in.Header)) {
		return g.reject(in, rec, start, http.StatusUnsupportedMediaType, "unsupported content type "+adapter.MediaType(in.Header))
	}

	// 1. Authenticate.
	res := auth.Result{Verified: true}
	if src.cfg.TokenOnly() {
		res = auth.Result{Method: auth.MethodToken}
	}
	if !in.SkipVerify {
		var err error
		if res, err = src.verifier.Verify(in.Header, in.Body, received); err != nil {
			return g.reject(in, rec, start, http.StatusUnauthorized, "authentication failed: "+err.Error())
		}
	}
	rec.Verified, rec.Auth = &res.Verified, res.Method

	// 2. Classify.
	ev, err := src.adapter.Adapt(adapter.Request{Header: in.Header, Body: in.Body})
	if err != nil {
		return g.reject(in, rec, start, http.StatusBadRequest, err.Error())
	}
	if ev.DeliveryID == "" {
		ev.DeliveryID = res.DeliveryID
	}
	rec.EventType, rec.DeliveryID = ev.Type, ev.DeliveryID

	if ev.Reply != "" {
		if !res.Verified {
			return g.reject(in, rec, start, http.StatusUnauthorized, "authentication failed: a handshake must be signed")
		}
		return g.handshake(in, rec, start, ev.Reply)
	}

	// 3. Replay and duplicate check. A replay with a forged delivery id
	// still has the same body; a replay with a changed body fails the
	// signature. (Not so for scheme: token, which signs nothing.)
	keys := dedupeKeys(res, in.Body, ev.DeliveryID)
	after := received.Add(-snap.cfg.Storage.DedupeWindow.D())
	if g.store != nil {
		if dup, err := g.store.Seen(ctx, src.cfg.ID, keys, after); err != nil {
			return g.fail(in, rec, start, err)
		} else if dup {
			return g.duplicate(in, src, rec, start)
		}
	}

	// 4. Sanitize.
	env := &envelope.Envelope{
		GateVersion:   version.Version,
		EnvelopeID:    g.newID(),
		ReceivedAt:    received,
		Source:        envelope.Source{ID: src.cfg.ID, Kind: src.cfg.Kind, Verified: res.Verified, Auth: res.Method, DeliveryID: ev.DeliveryID},
		Event:         envelope.Event{Type: ev.Type, Structural: ev.Structural},
		ContentSHA256: contentHash,
	}
	env.Event.Modifications = cleanStructural(ev.Structural)
	for _, f := range ev.Fields {
		osum := sha256.Sum256([]byte(f.Text))
		r := sanitize.Clean(f.Text, src.sanitize)
		trust := f.Trust
		if !trust.Valid() {
			trust = envelope.TrustUnknown
		}
		name := cleanLabel(f.Name, maxNameChars, &r.Modifications)
		author := cleanLabel(f.Author, maxAuthorChars, &r.Modifications)
		env.Untrusted = append(env.Untrusted, envelope.Field{
			Name:           name,
			Author:         envelope.Author{ID: author, Trust: trust},
			Text:           r.Text,
			OriginalSHA256: hex.EncodeToString(osum[:]),
			Modifications:  r.Modifications,
			Truncated:      r.Truncated,
		})
	}

	// 5. Detectors.
	var failedClosed []string
	if snap.detectors.Len() > 0 && len(env.Untrusted) > 0 {
		din := detector.Input{Source: src.cfg.ID, EventType: ev.Type}
		for _, f := range env.Untrusted {
			din.Fields = append(din.Fields, detector.InputField{Name: f.Name, Text: f.Text, Author: f.Author.ID, Trust: string(f.Author.Trust)})
		}
		dr := snap.detectors.Run(ctx, din)
		env.Detectors, failedClosed = dr.Results, dr.FailedClosed
	}

	// 6. Policy.
	d := snap.policy.Decide(policy.Input{
		Source: env.Source, EventType: ev.Type, Structural: ev.Structural, StructuralMods: env.Event.Modifications,
		Fields: env.Untrusted, Detectors: env.Detectors, BodyBytes: len(in.Body),
	})
	if len(failedClosed) > 0 && d.Action == envelope.ActionDeliver {
		// Keep the destination and redactions the policy chose, so a release
		// sends the same thing to the same place.
		d = policy.Decision{Rule: "detector-error", Action: envelope.ActionQuarantine, To: d.To, Redact: d.Redact,
			Reason: "detector failed with on_error: quarantine: " + strings.Join(failedClosed, ", ")}
	}
	env.Policy = envelope.Decision{Rule: d.Rule, Action: d.Action, Reason: d.Reason}
	for i := range env.Untrusted {
		if policy.Matches(d.Redact, env.Untrusted[i].Name) {
			env.Untrusted[i].Text = ""
			env.Untrusted[i].Redacted = true
			env.Policy.Redacted = append(env.Policy.Redacted, env.Untrusted[i].Name)
		}
	}

	rec.EnvelopeID = env.EnvelopeID
	rec.Action, rec.Rule, rec.Reason = string(d.Action), d.Rule, d.Reason
	rec.MinTrust = minTrust(env.Untrusted)
	rec.Fields = audit.Fields(env.Untrusted, g.audit.IncludeContent)
	rec.Redacted = env.Policy.Redacted
	rec.Detectors = env.Detectors
	lane := store.Lane{Destination: d.To}
	if d.To == "" {
		lane.URL = src.cfg.DeliverURL
	}
	if d.Action == envelope.ActionDeliver {
		rec.Destination = destinationName(lane)
	}

	if in.DryRun {
		return Outcome{Status: src.cfg.AcceptedStatus(), Stage: audit.StageDecided, Reason: d.Reason, Envelope: env, Destination: rec.Destination}
	}

	// 7. Record durably, then answer the sender.
	raw, err := json.Marshal(env)
	if err != nil {
		return g.fail(in, rec, start, err)
	}
	c := store.Commit{
		Source: src.cfg.ID, Keys: keys, DedupeAfter: after, At: received, Action: string(d.Action),
		EnvelopeID: env.EnvelopeID, EventType: ev.Type, Rule: d.Rule, Destination: lane.Destination, URL: lane.URL, Envelope: raw, Reason: d.Reason,
	}
	if d.Action == envelope.ActionQuarantine && src.cfg.Sanitize.RetainOriginal {
		c.Original = in.Body
	}
	if err := g.store.Commit(ctx, c); err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			return g.duplicate(in, src, rec, start)
		}
		return g.fail(in, rec, start, err)
	}
	rec.Stage, rec.HTTPStatus = audit.StageDecided, src.cfg.AcceptedStatus()
	rec.LatencyMS = ms(time.Since(start))
	rec.Envelope = raw
	g.audit.Log(rec)
	// Wake the deliverer after logging, so "decided" is usually recorded
	// before "delivered".
	if d.Action == envelope.ActionDeliver {
		g.notify()
	}
	g.metrics.Requests.WithLabelValues(src.cfg.ID, "accepted").Inc()
	g.metrics.Decisions.WithLabelValues(src.cfg.ID, string(d.Action), d.Rule).Inc()
	g.metrics.Latency.WithLabelValues(src.cfg.ID).Observe(time.Since(start).Seconds())
	return Outcome{Status: src.cfg.AcceptedStatus(), Stage: audit.StageDecided, Reason: d.Reason, Envelope: env, Destination: rec.Destination}
}

// destinationName is what audit records call a lane.
func destinationName(l store.Lane) string {
	if l.Destination == "" {
		return config.DefaultDestination
	}
	return l.Destination
}

// minTrust is the lowest trust among the fields, as policy rules see it.
func minTrust(fields []envelope.Field) string {
	ts := make([]envelope.Trust, len(fields))
	for i, f := range fields {
		ts[i] = f.Author.Trust
	}
	return string(envelope.Lowest(ts))
}

// dedupeKeys are the keys an event is remembered by: the delivery id and a
// hash of everything signed (timestamp, message id where the scheme has one,
// and body), so a replay with a forged delivery id is still caught. The
// cost: for a sender that signs neither timestamp nor id, two distinct
// events with byte-identical bodies inside dedupe_window count as one,
// because nothing signed tells them apart from a replay. Where the sending
// time is inside the body, it is left out, so a retry with a new time and a
// new delivery id is still the same event.
func dedupeKeys(signed auth.Result, body []byte, deliveryID string) []string {
	if signed.Content != "" {
		body = []byte(signed.Content)
	}
	h := sha256.New()
	h.Write([]byte(signed.Timestamp))
	h.Write([]byte{0})
	if signed.DeliveryID != "" {
		h.Write([]byte(signed.DeliveryID))
		h.Write([]byte{0})
	}
	h.Write(body)
	keys := []string{"body:" + hex.EncodeToString(h.Sum(nil))}
	if deliveryID != "" {
		keys = append(keys, "id:"+deliveryID)
	}
	return keys
}

func (g *Gate) reject(in Input, rec audit.Record, start time.Time, status int, reason string) Outcome {
	rec.Stage, rec.HTTPStatus, rec.Reason = audit.StageRejected, status, reason
	g.finish(in, rec, start, outcomeLabel(status))
	return Outcome{Status: status, Stage: audit.StageRejected, Reason: reason}
}

// handshake answers a provider checking the endpoint. Nothing is stored or
// delivered.
func (g *Gate) handshake(in Input, rec audit.Record, start time.Time, reply string) Outcome {
	rec.Stage, rec.HTTPStatus, rec.Reason = audit.StageHandshake, http.StatusOK, "endpoint check answered"
	g.finish(in, rec, start, "handshake")
	return Outcome{Status: http.StatusOK, Stage: audit.StageHandshake, Reason: rec.Reason, Reply: reply}
}

func (g *Gate) duplicate(in Input, src *source, rec audit.Record, start time.Time) Outcome {
	rec.Stage, rec.HTTPStatus, rec.Reason = audit.StageDuplicate, src.cfg.AcceptedStatus(), "already received"
	rec.EnvelopeID = ""
	g.finish(in, rec, start, "duplicate")
	return Outcome{Status: src.cfg.AcceptedStatus(), Stage: audit.StageDuplicate, Reason: "already received"}
}

func (g *Gate) fail(in Input, rec audit.Record, start time.Time, err error) Outcome {
	rec.Stage, rec.HTTPStatus, rec.Reason = audit.StageError, http.StatusServiceUnavailable, err.Error()
	g.finish(in, rec, start, "error")
	// 503 tells the sender to retry later; nothing was recorded.
	return Outcome{Status: http.StatusServiceUnavailable, Stage: audit.StageError, Reason: "temporarily unavailable"}
}

func (g *Gate) finish(in Input, rec audit.Record, start time.Time, outcome string) {
	if in.DryRun {
		return
	}
	rec.LatencyMS = ms(time.Since(start))
	g.audit.Log(rec)
	label := in.SourceID
	if _, ok := in.snap.sources[label]; !ok {
		label = "unknown" // bound the metric's cardinality
	}
	g.metrics.Requests.WithLabelValues(label, outcome).Inc()
}

func outcomeLabel(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "unauthenticated"
	case http.StatusNotFound:
		return "unknown_source"
	case http.StatusUnsupportedMediaType:
		return "unsupported_media"
	case http.StatusBadRequest:
		return "malformed"
	case http.StatusRequestEntityTooLarge:
		return "too_large"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusMethodNotAllowed:
		return "bad_method"
	}
	return fmt.Sprintf("status_%d", status)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewEnvelopeID returns "env_" plus a 26-character, time-sortable id
// (48-bit millisecond timestamp and 80 random bits, Crockford base32).
func NewEnvelopeID() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	_, _ = rand.Read(b[6:])
	out := make([]byte, 26)
	// 128 bits -> 26 base32 characters: start with 2 implicit zero bits
	// so 130 bits divide evenly into 5-bit groups.
	var acc uint64
	bits, idx := 2, 0
	for _, x := range b {
		acc = acc<<8 | uint64(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[idx] = crockford[(acc>>uint(bits))&31]
			idx++
		}
	}
	return "env_" + string(out)
}

// cleanStructural removes hidden characters from structural string values
// (and strings in structural lists) in place, and reports what it removed.
// Normalisation alone is not reported: it hides nothing.
func cleanStructural(st map[string]any) []envelope.StructuralModification {
	var out []envelope.StructuralModification
	clean := func(name, s string) string {
		r := sanitize.Clean(s, sanitize.CharsOnly)
		for _, m := range r.Modifications {
			if m.Kind != sanitize.KindNormalized {
				out = append(out, envelope.StructuralModification{Name: name, Kind: m.Kind, Count: m.Count})
			}
		}
		return r.Text
	}
	names := make([]string, 0, len(st))
	for k := range st {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		switch v := st[k].(type) {
		case string:
			st[k] = clean(k, v)
		case []any:
			for i, e := range v {
				if s, ok := e.(string); ok {
					v[i] = clean(k, s)
				}
			}
		}
	}
	return out
}
