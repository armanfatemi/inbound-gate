package gate

import (
	"context"
	"log/slog"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/audit"
)

// expireBatch bounds how long one expiry statement holds the database's
// write lock.
const expireBatch = 100

// ExpireQuarantine applies quarantine.retention once: it drops events held
// for longer, with an audit record each, and deletes the stored text of
// events released or dropped that long ago. It returns how many expired.
func (g *Gate) ExpireQuarantine(ctx context.Context) (int, error) {
	keep := g.cfg.Quarantine.Retention.D()
	if keep <= 0 {
		return 0, nil
	}
	now := g.now()
	before := now.Add(-keep)
	total := 0
	for {
		expired, err := g.store.ExpireQuarantine(ctx, before, now, expireBatch)
		if err != nil {
			return total, err
		}
		for _, q := range expired {
			g.audit.Log(audit.Record{Stage: audit.StageExpired, Source: q.SourceID, EnvelopeID: q.EnvelopeID, EventType: q.EventType, Rule: q.Rule,
				Reason: "held longer than quarantine.retention (" + keep.String() + "); text deleted"})
		}
		total += len(expired)
		if len(expired) < expireBatch {
			break
		}
		if err := pause(ctx); err != nil {
			return total, err
		}
	}
	for {
		n, err := g.store.WipeFinished(ctx, before, expireBatch)
		if err != nil || n < expireBatch {
			return total, err
		}
		if err := pause(ctx); err != nil {
			return total, err
		}
	}
}

// pause leaves room for webhooks to write, and for the UI's history queue to
// drain, between batches of a large backlog.
func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(50 * time.Millisecond):
		return nil
	}
}

// RunExpiry applies quarantine.retention every minute until ctx is
// cancelled. It returns at once when no retention is set.
func (g *Gate) RunExpiry(ctx context.Context, log *slog.Logger) {
	if g.cfg.Quarantine.Retention <= 0 {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		n, err := g.ExpireQuarantine(ctx)
		if n > 0 {
			log.Info("expired held events", "count", n, "retention", g.cfg.Quarantine.Retention.D().String())
		}
		if err != nil && ctx.Err() == nil {
			log.Error("expire quarantine", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
