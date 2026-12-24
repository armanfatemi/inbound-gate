// Package deliver sends queued envelopes to the agent, signed, with retries.
//
// Delivery reads from the durable outbox, so envelopes accepted before a
// restart are still delivered after it. An envelope the agent rejects with a
// permanent error, or that fails every attempt, moves to quarantine.
package deliver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/store"
	"github.com/armanfatemi/inbound-gate/internal/version"
)

// Deliverer drains the outbox.
type Deliverer struct {
	Store       *store.Store
	Client      *http.Client
	Keys        [][]byte
	MaxAttempts int
	Audit       *audit.Logger
	Metrics     *audit.Metrics
	Log         *slog.Logger
	Wake        <-chan struct{}
	Now         func() time.Time
	// Backoff returns the wait before attempt n+1 after n failures.
	Backoff func(n int) time.Duration
	// Poll is the longest the loop sleeps without checking the outbox.
	Poll time.Duration
}

// DefaultBackoff is 1s, 2s, 4s ... capped at 5 minutes, with 20% jitter.
func DefaultBackoff(n int) time.Duration {
	d := time.Second << min(n-1, 9)
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	jitter := time.Duration(rand.Int64N(int64(d) / 5))
	return d - d/10 + jitter
}

func (d *Deliverer) defaults() {
	if d.Client == nil {
		d.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Backoff == nil {
		d.Backoff = DefaultBackoff
	}
	if d.Poll == 0 {
		d.Poll = time.Second
	}
	if d.Log == nil {
		d.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if d.MaxAttempts < 1 {
		d.MaxAttempts = 1
	}
}

// Run delivers until ctx is cancelled.
func (d *Deliverer) Run(ctx context.Context) {
	d.defaults()
	for {
		n, err := d.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			d.Log.Error("delivery loop", "error", err)
		}
		if ctx.Err() != nil {
			return
		}
		if n > 0 {
			continue // there may be more due
		}
		wait := d.Poll
		if next, ok, err := d.Store.NextDue(ctx); err == nil && ok {
			if until := next.Sub(d.Now()); until < wait {
				wait = max(until, 0)
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-d.Wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// RunOnce attempts every due envelope once and returns how many it tried.
func (d *Deliverer) RunOnce(ctx context.Context) (int, error) {
	d.defaults()
	due, err := d.Store.Due(ctx, d.Now(), 50)
	if err != nil {
		return 0, err
	}
	if d.Metrics != nil {
		if n, err := d.Store.OutboxDepth(ctx); err == nil {
			d.Metrics.Outbox.Set(float64(n))
		}
	}
	for _, it := range due {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		d.attempt(ctx, it)
	}
	return len(due), nil
}

func (d *Deliverer) attempt(ctx context.Context, it store.OutboxItem) {
	attempt := it.Attempts + 1
	status, err := d.post(ctx, it)
	rec := audit.Record{Source: it.SourceID, EnvelopeID: it.EnvelopeID, Attempt: attempt, HTTPStatus: status}

	if err == nil {
		if derr := d.Store.Delivered(ctx, it.EnvelopeID); derr != nil {
			d.Log.Error("mark delivered", "envelope_id", it.EnvelopeID, "error", derr)
		}
		rec.Stage = audit.StageDelivered
		d.Audit.Log(rec)
		d.count("delivered")
		return
	}

	reason := err.Error()
	if permanent(status) || attempt >= d.MaxAttempts {
		why := "delivery_failed: " + reason
		if permanent(status) {
			why = "agent rejected envelope: " + reason
		}
		env, info := quarantinedEnvelope(it.Envelope, why)
		if qerr := d.Store.FailToQuarantine(ctx, it.EnvelopeID, info.eventType, why, env, d.Now()); qerr != nil {
			d.Log.Error("move to quarantine", "envelope_id", it.EnvelopeID, "error", qerr)
			// Never leave it due now: that would spin. Try again later.
			if rerr := d.Store.Retry(ctx, it.EnvelopeID, attempt, d.Now().Add(d.Backoff(attempt)), reason); rerr != nil {
				d.Log.Error("schedule retry", "envelope_id", it.EnvelopeID, "error", rerr)
			}
			return
		}
		rec.Stage, rec.Reason, rec.Action, rec.Envelope = audit.StageDeliveryFailed, why, string(envelope.ActionQuarantine), env
		rec.EventType, rec.Rule, rec.MinTrust = info.eventType, info.rule, info.minTrust
		d.Audit.Log(rec)
		d.count("failed")
		return
	}

	next := d.Now().Add(d.Backoff(attempt))
	if rerr := d.Store.Retry(ctx, it.EnvelopeID, attempt, next, reason); rerr != nil {
		d.Log.Error("schedule retry", "envelope_id", it.EnvelopeID, "error", rerr)
	}
	rec.Stage, rec.Reason = audit.StageDeliveryRetry, reason
	d.Audit.Log(rec)
	d.count("retry")
}

func (d *Deliverer) count(result string) {
	if d.Metrics != nil {
		d.Metrics.Delivery.WithLabelValues(result).Inc()
	}
}

func (d *Deliverer) post(ctx context.Context, it store.OutboxItem) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, it.URL, bytes.NewReader(it.Envelope))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "inbound-gate/"+version.Version)
	req.Header.Set(envelope.EnvelopeIDHeader, it.EnvelopeID)
	req.Header.Set(envelope.SignatureHeader, envelope.Sign(it.Envelope, d.Now(), d.Keys...))
	resp, err := d.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
}

// permanent reports statuses that retrying will not fix. 408, 425 and 429
// are worth retrying; other 4xx mean the agent refused this envelope (for
// example a signature mismatch from a misconfigured secret).
func permanent(status int) bool {
	if status < 400 || status > 499 {
		return false
	}
	switch status {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return false
	}
	return true
}

// envelopeInfo is what the audit record of a failed delivery says about the
// envelope.
type envelopeInfo struct{ eventType, rule, minTrust string }

// quarantinedEnvelope marks the stored envelope as quarantined, so an
// operator reading it sees why. It returns the original bytes if they do
// not decode.
func quarantinedEnvelope(raw []byte, reason string) ([]byte, envelopeInfo) {
	var env envelope.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return raw, envelopeInfo{eventType: "unknown"}
	}
	trusts := make([]envelope.Trust, len(env.Untrusted))
	for i, f := range env.Untrusted {
		trusts[i] = f.Author.Trust
	}
	info := envelopeInfo{eventType: env.Event.Type, rule: env.Policy.Rule, minTrust: string(envelope.Lowest(trusts))}
	env.Policy.Action = envelope.ActionQuarantine
	env.Policy.Reason = reason
	out, err := json.Marshal(env)
	if err != nil {
		return raw, info
	}
	return out, info
}
