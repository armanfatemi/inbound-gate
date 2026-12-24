// Package deliver sends queued envelopes to the agents, signed, with retries.
//
// Delivery reads from the durable outbox, so envelopes accepted before a
// restart are still delivered after it. An envelope the agent rejects with a
// permanent error, or that fails every attempt, moves to quarantine.
//
// Envelopes for different destinations never wait for each other: one
// goroutine (Run) finds the destinations with work due, and each of those
// gets a goroutine of its own that sends its envelopes in order.
package deliver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/store"
	"github.com/armanfatemi/inbound-gate/internal/version"
)

// Destination is a named agent endpoint.
type Destination struct {
	URL     string
	Keys    [][]byte
	Timeout time.Duration
}

// Settings are what delivery takes from the config.
type Settings struct {
	// Keys and Timeout are for envelopes with no named destination.
	Keys    [][]byte
	Timeout time.Duration
	// Destinations are the named ones in the current config. Envelopes for
	// any other name go to quarantine, never to the default.
	Destinations map[string]Destination
	// DefaultURL returns the current address for a source's envelopes with no
	// named destination, given the one stored with the envelope. An envelope
	// stored for another address goes to quarantine. Nil skips the check.
	DefaultURL func(source, stored string) (string, bool)
	// Concurrency is how many envelopes one destination is sent at once.
	// With 1, the default, they arrive in order.
	Concurrency int
	MaxAttempts int
}

// Deliverer drains the outbox.
type Deliverer struct {
	Store  *store.Store
	Client *http.Client // its redirect policy is ignored: redirects are never followed
	// Settings returns the ones in use now. Each attempt asks once and keeps
	// to the answer, so a config reload applies from the next attempt on.
	Settings func() Settings
	Audit    *audit.Logger
	Metrics  *audit.Metrics
	Log      *slog.Logger
	Wake     <-chan struct{}
	Now      func() time.Time
	// Backoff returns the wait before attempt n+1 after n failures.
	Backoff func(n int) time.Duration
	// Poll is the longest the loop sleeps without checking the outbox.
	Poll time.Duration
	// Grace is how long requests in progress may run on after Run is told
	// to stop, so an envelope the agent is just accepting is not sent again
	// after a restart.
	Grace time.Duration

	// unrecorded holds ids the agent accepted but the database could not
	// mark as delivered. They are marked later, not sent again.
	unrecorded sync.Map
}

const (
	// maxRetryAfter caps the wait an agent can ask for with Retry-After.
	maxRetryAfter = time.Hour
	// errorPause is how long a destination rests after a database error.
	errorPause = time.Second
	// recordTimeout bounds writing down the outcome of an attempt.
	recordTimeout = 10 * time.Second
)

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
	client := http.Client{}
	if d.Client != nil {
		client = *d.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d.Client = &client
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Backoff == nil {
		d.Backoff = DefaultBackoff
	}
	if d.Poll == 0 {
		d.Poll = time.Second
	}
	if d.Grace == 0 {
		d.Grace = 5 * time.Second
	}
	if d.Log == nil {
		d.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
}

func (d *Deliverer) settings() Settings {
	var s Settings
	if d.Settings != nil {
		s = d.Settings()
	}
	if s.Timeout == 0 {
		s.Timeout = 10 * time.Second
	}
	s.Concurrency = max(s.Concurrency, 1)
	s.MaxAttempts = max(s.MaxAttempts, 1)
	return s
}

// Run delivers until ctx is cancelled, then gives requests in progress
// Grace to finish and returns.
//
// It alone looks for work, so the number of database queries does not grow
// with the queue, and there is at most one worker per destination.
func (d *Deliverer) Run(ctx context.Context) {
	d.defaults()
	sendCtx, abort := context.WithCancel(context.WithoutCancel(ctx))
	defer abort()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(d.Grace, abort) })
	defer stop()

	type result struct {
		lane store.Lane
		err  error
	}
	done := make(chan result)
	running := map[store.Lane]bool{}
	paused := map[store.Lane]time.Time{} // after a database error
	finish := func(r result) {
		delete(running, r.lane)
		delete(paused, r.lane)
		if r.err != nil {
			d.Log.Error("delivery", "destination", laneName(r.lane), "error", r.err)
			paused[r.lane] = d.Now().Add(errorPause)
		}
	}
	var measured time.Time
	for {
		wait := d.Poll
		lanes, err := d.Store.Lanes(ctx)
		if err != nil && ctx.Err() == nil {
			d.Log.Error("delivery loop", "error", err)
		}
		if ctx.Err() == nil {
			now := d.Now()
			if now.Sub(measured) >= time.Second { // counting reads the whole queue
				d.measure(ctx)
				measured = now
			}
			for _, l := range lanes {
				if running[l.Lane] {
					continue
				}
				start := l.Next
				if p := paused[l.Lane]; p.After(start) {
					start = p
				}
				if until := start.Sub(now); until > 0 {
					wait = min(wait, until)
					continue
				}
				running[l.Lane] = true
				go func() { done <- result{l.Lane, d.drain(ctx, sendCtx, l.Lane)} }()
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			for len(running) > 0 {
				finish(<-done)
			}
			return
		case r := <-done:
			finish(r)
		case <-d.Wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// drain sends a lane's due envelopes until there are none, ctx is cancelled
// or the database fails.
func (d *Deliverer) drain(ctx, sendCtx context.Context, lane store.Lane) error {
	for ctx.Err() == nil {
		c := d.settings().Concurrency
		n, err := d.sendDue(ctx, sendCtx, lane, c, c)
		if errors.Is(err, context.Canceled) {
			return nil // stopping
		}
		if err != nil || n == 0 {
			return err
		}
	}
	return nil
}

// sendDue attempts up to limit of a lane's due envelopes, at most
// concurrency at a time, and returns how many it tried.
func (d *Deliverer) sendDue(ctx, sendCtx context.Context, lane store.Lane, limit, concurrency int) (int, error) {
	due, err := d.Store.Due(ctx, lane, d.Now(), limit)
	if err != nil {
		return 0, err
	}
	errs := make([]error, len(due))
	slots := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, it := range due {
		slots <- struct{}{}
		if err := ctx.Err(); err != nil {
			errs[i] = err
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			errs[i] = d.attempt(sendCtx, it)
		}()
	}
	wg.Wait()
	return len(due), errors.Join(errs...)
}

// RunOnce attempts every due envelope once, one destination after another,
// and returns how many it tried. Tests use it to step through deliveries.
func (d *Deliverer) RunOnce(ctx context.Context) (int, error) {
	d.defaults()
	lanes, err := d.Store.Lanes(ctx)
	if err != nil {
		return 0, err
	}
	d.measure(ctx)
	total := 0
	for _, l := range lanes {
		n, err := d.sendDue(ctx, ctx, l.Lane, 50, d.settings().Concurrency)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func (d *Deliverer) measure(ctx context.Context) {
	if d.Metrics == nil {
		return
	}
	if n, err := d.Store.OutboxDepth(ctx); err == nil {
		d.Metrics.Outbox.Set(float64(n))
	}
}

// laneName is what logs, audit records and metrics call a lane.
func laneName(l store.Lane) string {
	if l.Destination == "" {
		return config.DefaultDestination
	}
	return l.Destination
}

// target is where a lane's envelopes go and how they are signed, according
// to the current config. A name the config no longer has gives false: there
// is no safe guess about where to send it or which secret to use.
func (s Settings) target(l store.Lane) (Destination, bool) {
	if l.Destination == "" {
		return Destination{URL: l.URL, Keys: s.Keys, Timeout: s.Timeout}, true
	}
	t, ok := s.Destinations[l.Destination]
	return t, ok
}

// attempt sends one envelope and records the outcome. It returns an error
// only if the database could not record it.
func (d *Deliverer) attempt(ctx context.Context, it store.OutboxItem) error {
	attempt := it.Attempts + 1
	rec := audit.Record{Source: it.SourceID, EnvelopeID: it.EnvelopeID, Destination: laneName(it.Lane)}

	// Before looking at the config, which may have changed since the agent
	// accepted it.
	if _, sent := d.unrecorded.Load(it.EnvelopeID); sent {
		return d.markDelivered(context.WithoutCancel(ctx), it)
	}
	cfg := d.settings()
	to, ok := cfg.target(it.Lane)
	why := fmt.Sprintf("destination %q is no longer in the config", it.Destination)
	if ok && it.Destination == "" && cfg.DefaultURL != nil {
		var url string
		url, ok = cfg.DefaultURL(it.SourceID, it.URL)
		ok = ok && url == it.URL
		why = "its source's delivery address was changed or removed in the config while it was queued"
	}
	if !ok {
		return d.quarantine(context.WithoutCancel(ctx), cfg, it, rec, it.Attempts, why)
	}
	rec.Attempt = attempt
	status, retryAfter, err := d.post(ctx, it, to)
	rec.HTTPStatus = status
	// Once the agent has answered, write that down even if the gate is
	// stopping.
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if err == nil {
		rec.Stage = audit.StageDelivered
		merr := d.markDelivered(recCtx, it)
		d.Audit.Log(rec)
		d.count(cfg, it.Lane, "delivered")
		return merr
	}
	if ctx.Err() != nil {
		return nil // cut off by shutdown: still queued, does not count as an attempt
	}

	reason := err.Error()
	if permanent(status) {
		return d.quarantine(recCtx, cfg, it, rec, attempt, "agent rejected envelope: "+reason)
	}
	if attempt >= cfg.MaxAttempts {
		return d.quarantine(recCtx, cfg, it, rec, attempt, "delivery_failed: "+reason)
	}
	wait := max(d.Backoff(attempt), retryAfter)
	rerr := d.Store.Retry(recCtx, it.EnvelopeID, attempt, d.Now().Add(wait), reason)
	rec.Stage, rec.Reason = audit.StageDeliveryRetry, reason
	d.Audit.Log(rec)
	d.count(cfg, it.Lane, "retry")
	if rerr != nil {
		return fmt.Errorf("schedule retry of %s: %w", it.EnvelopeID, rerr)
	}
	return nil
}

func (d *Deliverer) markDelivered(ctx context.Context, it store.OutboxItem) error {
	if err := d.Store.Delivered(ctx, it.EnvelopeID); err != nil && !errors.Is(err, store.ErrNotFound) {
		d.unrecorded.Store(it.EnvelopeID, true)
		return fmt.Errorf("mark %s delivered: %w", it.EnvelopeID, err)
	}
	d.unrecorded.Delete(it.EnvelopeID)
	return nil
}

// quarantine gives up on an envelope and holds it for an operator.
func (d *Deliverer) quarantine(ctx context.Context, cfg Settings, it store.OutboxItem, rec audit.Record, attempts int, why string) error {
	env, info := quarantinedEnvelope(it.Envelope, why)
	if err := d.Store.FailToQuarantine(ctx, it.EnvelopeID, info.eventType, why, env, d.Now()); err != nil {
		// Never leave it due now: that would spin. Try again later.
		rerr := d.Store.Retry(ctx, it.EnvelopeID, attempts, d.Now().Add(d.Backoff(max(attempts, 1))), why)
		return fmt.Errorf("move %s to quarantine: %w", it.EnvelopeID, errors.Join(err, rerr))
	}
	rec.Stage, rec.Reason, rec.Action, rec.Envelope = audit.StageDeliveryFailed, why, string(envelope.ActionQuarantine), env
	rec.EventType, rec.Rule, rec.MinTrust = info.eventType, info.rule, info.minTrust
	d.Audit.Log(rec)
	d.count(cfg, it.Lane, "failed")
	return nil
}

func (d *Deliverer) count(cfg Settings, l store.Lane, result string) {
	if d.Metrics == nil {
		return
	}
	d.Metrics.Delivery.WithLabelValues(result).Inc()
	name := laneName(l)
	if _, ok := cfg.target(l); !ok {
		name = "unknown" // only configured names become label values
	}
	d.Metrics.ByDest.WithLabelValues(name, result).Inc()
}

// post sends one envelope. The second result is the wait the agent asked
// for with Retry-After, or 0.
func (d *Deliverer) post(ctx context.Context, it store.OutboxItem, to Destination) (int, time.Duration, error) {
	reqCtx, cancel := context.WithTimeout(ctx, to.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, to.URL, bytes.NewReader(it.Envelope))
	if err != nil {
		return 0, 0, withoutURL(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "inbound-gate/"+version.Version)
	req.Header.Set(envelope.EnvelopeIDHeader, it.EnvelopeID)
	req.Header.Set(envelope.SignatureHeader, envelope.Sign(it.Envelope, d.Now(), to.Keys...))
	resp, err := d.Client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, 0, fmt.Errorf("no answer within %s", to.Timeout)
		}
		return 0, 0, withoutURL(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch s := resp.StatusCode; {
	case s >= 200 && s <= 299:
		return s, 0, nil
	case s >= 300 && s <= 399:
		return s, 0, fmt.Errorf("HTTP %d: redirects are not followed; configure the final URL", s)
	case s == http.StatusTooManyRequests || s == http.StatusServiceUnavailable:
		return s, parseRetryAfter(resp.Header.Get("Retry-After"), d.Now()), fmt.Errorf("HTTP %d", s)
	default:
		return s, 0, fmt.Errorf("HTTP %d", s)
	}
}

// withoutURL drops the URL that net/http puts in its errors: it may hold
// credentials, and the reason ends up in logs and the UI.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// parseRetryAfter reads a Retry-After header, in seconds or as an HTTP
// date, and caps it at maxRetryAfter. It returns 0 if there is none, or it
// makes no sense.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if n, err := strconv.ParseUint(v, 10, 32); err == nil || errors.Is(err, strconv.ErrRange) {
		return time.Duration(min(n, uint64(maxRetryAfter/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), maxRetryAfter)
	}
	return 0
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
