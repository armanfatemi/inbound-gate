package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// maxStreams bounds open live-update streams; each holds a goroutine and a
// subscription.
const maxStreams = 32

// heartbeat keeps idle streams open through proxies and lets the server
// notice a client that went away.
var heartbeat = 20 * time.Second

// stream sends history updates as Server-Sent Events: one "event" message
// per changed event, with the event's summary as data, and a "resync"
// message when this client fell behind and should reload.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if s.streams.Add(1) > maxStreams {
		s.streams.Add(-1)
		writeError(w, http.StatusServiceUnavailable, "too many open streams")
		return
	}
	defer s.streams.Add(-1)

	sub := s.opts.History.Subscribe()
	defer sub.Close()
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	send := func(format string, args ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: 3000\n\n: connected\n\n") {
		return
	}
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if !send("event: event\nid: %d\ndata: %s\n\n", ev.ID, b) {
				return
			}
		case <-tick.C:
			if !send(": ping\n\n") {
				return
			}
		}
		if sub.TakeLagged() && !send("event: resync\ndata: {}\n\n") {
			return
		}
	}
}
