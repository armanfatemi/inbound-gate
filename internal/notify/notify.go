// Package notify tells operators about newly held events, by posting to the
// HTTP targets in quarantine.notify.
//
// It is fed by the audit log. Adding a record only updates a small
// in-memory summary per target, so neither the webhook response nor delivery
// ever waits for an alert. One goroutine per target sends that summary at
// most once per interval, however many events were held meanwhile.
//
// Alerts carry metadata only, never authored text. A few of the values can
// still be influenced by the sender (a generic source reads its event type
// from the body), so they are shortened and, for Slack, written so that they
// cannot mention anyone or become links.
//
// Alerts are a convenience: they live in memory and are given up after a few
// attempts. The quarantine itself is the record of what is held.
package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/policy"
	"github.com/armanfatemi/inbound-gate/internal/version"
)

// Kinds of alert.
const (
	KindPolicy         = "policy_hold"     // a rule, or the default action, held the event
	KindDetector       = "detector_error"  // a detector with on_error: quarantine failed
	KindDeliveryFailed = "delivery_failed" // the agent did not accept the envelope
)

const (
	maxListed      = 50               // events described in one json alert; the rest are only counted
	maxListedSlack = 10               // and in one Slack message
	collect        = 2 * time.Second  // wait after the first event, so a burst starts with one message
	attemptTimeout = 10 * time.Second // per attempt
	maxAttempts    = 4
	flushTimeout   = 3 * time.Second // for everything still to send at shutdown
)

// Event describes one held event without its text.
type Event struct {
	EnvelopeID  string    `json:"envelope_id"`
	Kind        string    `json:"kind"`
	Source      string    `json:"source"`
	EventType   string    `json:"event_type"`
	Rule        string    `json:"rule"`
	Reason      string    `json:"reason"`
	MinTrust    string    `json:"min_trust"`
	Destination string    `json:"destination,omitempty"` // for delivery_failed: which agent
	Time        time.Time `json:"time"`
}

// Alert is the body of a json alert.
type Alert struct {
	Type        string         `json:"type"` // always "quarantine.alert"
	AlertID     string         `json:"alert_id"`
	GateVersion string         `json:"gate_version"`
	SentAt      time.Time      `json:"sent_at"`
	Count       int            `json:"count"`  // events held since the last alert
	Counts      map[string]int `json:"counts"` // the same, by kind
	Events      []Event        `json:"events"` // the first of them
	Omitted     int            `json:"omitted"`
}

// Notifier posts alerts to every configured target.
type Notifier struct {
	targets []*target
	flush   time.Duration
}

type target struct {
	cfg      config.NotifyTarget
	interval time.Duration
	collect  time.Duration
	backoff  func(attempt int) time.Duration
	client   *http.Client
	metrics  *audit.Metrics
	log      *slog.Logger
	wake     chan struct{}

	mu      sync.Mutex
	pending batch
}

type batch struct {
	count  int
	counts map[string]int
	events []Event
}

// New returns a Notifier for cfg, or nil when it has no targets.
func New(cfg config.Notify, metrics *audit.Metrics, log *slog.Logger) *Notifier {
	if len(cfg.Targets) == 0 {
		return nil
	}
	client := &http.Client{
		Timeout: attemptTimeout,
		// A redirect could send the alert, and its signature, anywhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	n := &Notifier{flush: flushTimeout}
	for _, t := range cfg.Targets {
		n.targets = append(n.targets, &target{
			cfg: t, interval: cfg.Interval.D(), collect: min(collect, cfg.Interval.D()), client: client, metrics: metrics, log: log,
			backoff: func(attempt int) time.Duration { return time.Second << (2 * (attempt - 1)) }, // 1s, 4s, 16s
			wake:    make(chan struct{}, 1),
		})
	}
	return n
}

// Add takes an audit record and, if it says an event was held, counts it for
// the next alert. It does no I/O and never blocks.
func (n *Notifier) Add(rec audit.Record) {
	ev, ok := eventOf(rec)
	if !ok {
		return
	}
	for _, t := range n.targets {
		t.mu.Lock()
		if t.pending.counts == nil {
			t.pending.counts = map[string]int{}
		}
		t.pending.count++
		t.pending.counts[ev.Kind]++
		if len(t.pending.events) < maxListed {
			t.pending.events = append(t.pending.events, ev)
		}
		t.mu.Unlock()
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

// Run sends alerts until ctx is cancelled, then makes one last attempt to
// send what is pending. It returns at most a few seconds after that.
func (n *Notifier) Run(ctx context.Context) {
	// final is for what is sent after ctx ends.
	final, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(n.flush, cancel) })()
	var wg sync.WaitGroup
	for _, t := range n.targets {
		wg.Go(func() { t.run(ctx, final) })
	}
	wg.Wait()
}

// eventOf picks out the records that mean an event was put in quarantine.
func eventOf(rec audit.Record) (Event, bool) {
	ev := Event{
		EnvelopeID: clean(rec.EnvelopeID, 64), Source: clean(rec.Source, 64), EventType: clean(rec.EventType, 128),
		Rule: clean(rec.Rule, 100), MinTrust: clean(rec.MinTrust, 20), Time: rec.Time,
	}
	switch {
	case rec.DryRun:
		return Event{}, false
	case rec.Stage == audit.StageDecided && rec.Action == string(envelope.ActionQuarantine):
		ev.Kind, ev.Reason = KindPolicy, rec.Reason
		if rec.Rule == "detector-error" {
			ev.Kind = KindDetector
		}
		if strings.HasPrefix(rec.Reason, policy.ErrorReason) {
			// The full error can quote authored text.
			ev.Reason = "the rule failed to evaluate; see the event in quarantine"
		}
	case rec.Stage == audit.StageDeliveryFailed:
		// The recorded reason can contain deliver.url, so say it again here.
		ev.Kind = KindDeliveryFailed
		ev.Reason = fmt.Sprintf("delivery failed after %d attempts", rec.Attempt)
		ev.Destination = clean(rec.Destination, 64)
		if rec.Attempt == 0 {
			ev.Reason = "not sent: its destination was removed or its address changed in the config"
			break
		}
		if rec.Attempt == 1 {
			ev.Reason = "delivery failed after 1 attempt"
		}
		if rec.HTTPStatus > 0 {
			ev.Reason += fmt.Sprintf("; the agent answered HTTP %d", rec.HTTPStatus)
		} else {
			ev.Reason += "; no answer from the agent"
		}
	default:
		return Event{}, false
	}
	ev.Reason = clean(ev.Reason, 200)
	return ev, true
}

// clean makes s one line of printable characters, at most limit runes long.
func clean(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == limit {
			b.WriteString("…")
			break
		}
		if unicode.IsSpace(r) {
			r = ' '
		}
		if !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func (t *target) run(ctx, final context.Context) {
	var next time.Time // no message before this
	for {
		select {
		case <-ctx.Done():
			t.sendPending(ctx, final)
			return
		case <-t.wake:
		}
		if !sleep(ctx, max(t.collect, time.Until(next))) {
			t.sendPending(ctx, final)
			return
		}
		if t.sendPending(ctx, final) {
			next = time.Now().Add(t.interval)
		}
	}
}

// sendPending sends what has been counted so far, if anything.
func (t *target) sendPending(ctx, final context.Context) bool {
	b := t.take()
	if b.count > 0 {
		t.send(ctx, final, b)
	}
	return b.count > 0
}

func (t *target) take() batch {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.pending
	t.pending = batch{}
	return b
}

// send posts one alert, with a few retries. If ctx ends first it makes one
// last attempt under final. Failures are logged and counted, and go no further:
// they are not audit records, so they cannot cause more alerts.
func (t *target) send(ctx, final context.Context, b batch) {
	body, err := t.body(b)
	if err != nil {
		t.fail(b, 0, err)
		return
	}
	for attempt := 1; ; attempt++ {
		last, pctx := attempt >= maxAttempts, ctx
		if ctx.Err() != nil {
			last, pctx = true, final
		}
		retryable, err := t.post(pctx, body)
		if err == nil {
			t.countResult("sent")
			return
		}
		if last || !retryable {
			t.fail(b, attempt, err)
			return
		}
		t.countResult("retry")
		sleep(ctx, t.backoff(attempt))
	}
}

func (t *target) fail(b batch, attempts int, err error) {
	t.countResult("failed")
	t.log.Error("quarantine alert not sent", "target", t.cfg.Name, "events", b.count, "attempts", attempts, "error", err)
}

func (t *target) countResult(result string) {
	if t.metrics != nil {
		t.metrics.Notify.WithLabelValues(t.cfg.Name, result).Inc()
	}
}

func (t *target) body(b batch) ([]byte, error) {
	if t.cfg.Format == config.NotifySlack {
		return json.Marshal(map[string]string{"text": slackText(b)})
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	return json.Marshal(Alert{
		Type: "quarantine.alert", AlertID: hex.EncodeToString(id[:]), GateVersion: version.Version, SentAt: time.Now().UTC(),
		Count: b.count, Counts: b.counts, Events: b.events, Omitted: b.count - len(b.events),
	})
}

// post makes one attempt. Its errors never contain the target's URL.
func (t *target) post(ctx context.Context, body []byte) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("the target URL is not usable")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "inbound-gate/"+version.Version)
	if t.cfg.Format == config.NotifyJSON {
		req.Header.Set(envelope.SignatureHeader, envelope.Sign(body, time.Now(), t.cfg.Key))
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return true, describe(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch s := resp.StatusCode; {
	case s >= 200 && s <= 299:
		return false, nil
	case s >= 300 && s <= 399:
		return false, fmt.Errorf("HTTP %d; redirects are not followed", s)
	default:
		return s >= 500 || s == http.StatusRequestTimeout || s == http.StatusTooEarly || s == http.StatusTooManyRequests, fmt.Errorf("HTTP %d", s)
	}
}

// describe says what went wrong in fixed words. The original error is not
// used because url.Error contains the whole URL, and the errors inside it
// can contain the host.
func describe(err error) error {
	var dns *net.DNSError
	var ne net.Error
	var errno syscall.Errno
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.Canceled):
		return errors.New("interrupted by shutdown or a reload")
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("timed out")
	case errors.As(err, &dns):
		return errors.New("host name lookup failed")
	case errors.As(err, &cert):
		return errors.New("TLS certificate not accepted")
	case errors.As(err, &errno):
		return errors.New(errno.Error())
	}
	return errors.New("request failed")
}

// sleep waits for d and reports false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
