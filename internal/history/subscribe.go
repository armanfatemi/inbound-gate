package history

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
)

// subBuffer is how many updates a subscriber may fall behind before it is
// marked as lagged and further updates are skipped.
const subBuffer = 64

// Subscription receives every event the recorder writes, as it is after the
// write. C is closed when the recorder stops or Close is called.
type Subscription struct {
	C      <-chan Event
	c      chan Event
	r      *Recorder
	lagged atomic.Bool
	once   sync.Once
}

// Subscribe starts a subscription. Call Close when done.
func (r *Recorder) Subscribe() *Subscription {
	s := &Subscription{c: make(chan Event, subBuffer), r: r}
	s.C = s.c
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		close(s.c)
		s.once.Do(func() {})
		return s
	}
	r.subs[s] = struct{}{}
	return s
}

// TakeLagged reports whether updates were skipped since the last call,
// because the subscriber was not reading fast enough. A subscriber that
// lagged should reload what it shows.
func (s *Subscription) TakeLagged() bool { return s.lagged.Swap(false) }

// Close ends the subscription.
func (s *Subscription) Close() {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	s.closeLocked()
}

func (s *Subscription) closeLocked() {
	s.once.Do(func() {
		delete(s.r.subs, s)
		close(s.c)
	})
}

// CloseSubscriptions ends every subscription, so long-lived streams return.
// The server calls it when it shuts down.
func (r *Recorder) CloseSubscriptions() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range r.subs {
		s.closeLocked()
	}
}

func (r *Recorder) stop() {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
	r.CloseSubscriptions()
}

// publish sends the current state of the given events to subscribers.
func (r *Recorder) publish(ctx context.Context, ids []int64) {
	r.mu.Lock()
	n := len(r.subs)
	r.mu.Unlock()
	if n == 0 || len(ids) == 0 {
		return
	}
	seen := map[int64]bool{}
	var uniq []any
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	rows, err := r.db.QueryContext(ctx, `SELECT `+eventCols+` FROM ui_events WHERE id IN (?`+strings.Repeat(",?", len(uniq)-1)+`) ORDER BY id`, uniq...)
	if err != nil {
		return
	}
	var events []Event
	for rows.Next() {
		if e, err := scanEvent(rows); err == nil {
			events = append(events, e)
		}
	}
	_ = rows.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range r.subs {
		for _, e := range events {
			select {
			case s.c <- e:
			default:
				s.lagged.Store(true)
			}
		}
	}
}
