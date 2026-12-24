package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/history"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

const apiPrefix = "/ui/api/v1"

// route is one API endpoint. Every route the UI serves is listed in
// routes(): to add a page, add its handler in a new file and a line here.
type route struct {
	method string
	path   string // below /ui/api/v1
	write  bool   // changes state; registered only when an admin token is set
	handle func(s *Server, w http.ResponseWriter, r *http.Request)
}

func (s *Server) routes() []route {
	return []route{
		{"GET", "/meta", false, (*Server).meta},
		{"GET", "/events", false, (*Server).listEvents},
		{"GET", "/events/{ref}", false, (*Server).getEvent},
		{"GET", "/facets", false, (*Server).facets},
		{"GET", "/stats", false, (*Server).stats},
		{"GET", "/config", false, (*Server).configView},
		{"GET", "/quarantine", false, (*Server).listQuarantine},
		{"POST", "/quarantine/{id}/release", true, (*Server).release},
		{"POST", "/quarantine/{id}/drop", true, (*Server).drop},
		{"GET", "/stream", false, (*Server).stream},
	}
}

// registered reports whether a route is served: write routes need a token.
func (s *Server) registered(rt route) bool { return !rt.write || s.token != "" }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) serverError(w http.ResponseWriter, err error) {
	writeError(w, http.StatusInternalServerError, err.Error())
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	cfg := s.opts.Config()
	auth := "none"
	if s.token != "" {
		auth = "token"
	}
	sources := make([]map[string]string, 0, len(cfg.Sources))
	for _, src := range cfg.Sources {
		sources = append(sources, map[string]string{"id": src.ID, "kind": src.Kind})
	}
	var oldest any
	if t, ok, err := s.opts.History.Oldest(r.Context()); err == nil && ok {
		oldest = t
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"oldest_event_at":   oldest,
		"version":           s.opts.Version,
		"auth":              auth,
		"can_write":         s.token != "",
		"store_content":     *cfg.UI.StoreContent,
		"retention_seconds": int64(cfg.UI.Retention.D() / time.Second),
		"max_events":        cfg.UI.MaxEvents,
		"config_path":       cfg.Path,
		"listen":            cfg.Server.Listen,
		"sources":           sources,
		"history_dropped":   s.opts.History.Dropped(),
	})
}

// windows are the time ranges the overview offers, with their bucket size.
var windows = map[string]time.Duration{"1h": time.Minute, "6h": 5 * time.Minute, "24h": 15 * time.Minute, "7d": 2 * time.Hour}

func parseWindow(s string) (time.Duration, time.Duration, bool) {
	step, ok := windows[s]
	if !ok {
		return 0, 0, false
	}
	if s == "7d" {
		return 7 * 24 * time.Hour, step, true
	}
	d, _ := time.ParseDuration(s)
	return d, step, true
}

func parseTime(s string) (time.Time, error) {
	if ms, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.UnixMilli(ms), nil
	}
	return time.Parse(time.RFC3339, s)
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := history.Filter{Source: q.Get("source"), EventType: q.Get("type"), Action: q.Get("action"), Query: q.Get("q")}
	if v := q.Get("status"); v != "" {
		f.Status = strings.Split(v, ",")
		for _, st := range f.Status {
			if !history.ValidStatus(st) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown status %q", st))
				return
			}
		}
	}
	if v := q.Get("window"); v != "" {
		d, _, ok := parseWindow(v)
		if !ok {
			writeError(w, http.StatusBadRequest, "window must be 1h, 6h, 24h or 7d")
			return
		}
		f.Since = s.opts.Now().Add(-d)
	}
	for _, p := range []struct {
		name string
		dst  *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := q.Get(p.name); v != "" {
			t, err := parseTime(v)
			if err != nil {
				writeError(w, http.StatusBadRequest, p.name+" must be RFC 3339 or Unix milliseconds")
				return
			}
			*p.dst = t
		}
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusBadRequest, "limit must be 1 to 500")
			return
		}
		f.Limit = n
	}
	if v := q.Get("cursor"); v != "" {
		n, err := history.ParseCursor(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		f.Before = n
	}
	page, err := s.opts.History.List(r.Context(), f)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

type quarantineState struct {
	Status      string    `json:"status"`
	Reason      string    `json:"reason"`
	HeldSince   time.Time `json:"held_since"`
	UpdatedAt   time.Time `json:"updated_at"`
	HasOriginal bool      `json:"has_original"`
	Destination string    `json:"destination,omitempty"` // where a release sends it; empty for the default
}

func (s *Server) getEvent(w http.ResponseWriter, r *http.Request) {
	d, err := s.opts.History.Get(r.Context(), r.PathValue("ref"))
	if errors.Is(err, history.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no event with that id in the history")
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := struct {
		*history.Detail
		Quarantine *quarantineState `json:"quarantine,omitempty"`
	}{Detail: d}
	if d.EnvelopeID != "" {
		if q, err := s.opts.Store.GetQuarantine(r.Context(), d.EnvelopeID); err == nil {
			out.Quarantine = &quarantineState{Status: q.Status, Reason: q.Reason, HeldSince: q.HeldSince(), UpdatedAt: q.UpdatedAt, HasOriginal: len(q.Original) > 0, Destination: q.Destination}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) facets(w http.ResponseWriter, r *http.Request) {
	f, err := s.opts.History.Facets(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	win := r.URL.Query().Get("window")
	if win == "" {
		win = "24h"
	}
	d, step, ok := parseWindow(win)
	if !ok {
		writeError(w, http.StatusBadRequest, "window must be 1h, 6h, 24h or 7d")
		return
	}
	until := s.opts.Now().Truncate(step).Add(step)
	st, err := s.opts.History.Stats(r.Context(), until.Add(-d), until, step)
	if err != nil {
		s.serverError(w, err)
		return
	}
	depth, err := s.opts.Store.OutboxDepth(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	counts, err := s.opts.Store.QuarantineCounts(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*history.Stats
		Window         string         `json:"window"`
		OutboxDepth    int            `json:"outbox_depth"`
		Quarantine     map[string]int `json:"quarantine"`
		HistoryDropped int64          `json:"history_dropped"`
	}{st, win, depth, counts, s.opts.History.Dropped()})
}

type quarantineItem struct {
	store.Quarantined
	Author   string `json:"author,omitempty"`
	Trust    string `json:"trust,omitempty"`
	Removals int    `json:"removals"`
	InUI     bool   `json:"in_history"`
}

func (s *Server) listQuarantine(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	switch status {
	case "":
		status = store.StatusHeld
	case "all":
		status = ""
	case store.StatusHeld, store.StatusReleased, store.StatusDropped, store.StatusExpired:
	default:
		writeError(w, http.StatusBadRequest, "status must be held, released, dropped, expired or all")
		return
	}
	list, err := s.opts.Store.ListQuarantine(r.Context(), status, 500)
	if err != nil {
		s.serverError(w, err)
		return
	}
	ids := make([]string, len(list))
	for i, q := range list {
		ids[i] = q.EnvelopeID
	}
	known, err := s.opts.History.Lookup(r.Context(), ids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	items := make([]quarantineItem, 0, len(list))
	for _, q := range list {
		it := quarantineItem{Quarantined: q}
		if e, ok := known[q.EnvelopeID]; ok {
			it.Author, it.Trust, it.Removals, it.InUI = e.Author, e.Trust, e.Removals, true
		}
		items = append(items, it)
	}
	counts, err := s.opts.Store.QuarantineCounts(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "counts": counts})
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "released", s.opts.Actions.Release)
}

func (s *Server) drop(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "dropped", s.opts.Actions.Drop)
}

func (s *Server) act(w http.ResponseWriter, r *http.Request, done string, fn func(ctx context.Context, id, by string) error) {
	by := "ui"
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		by = "ui from " + host
	}
	err := fn(r.Context(), r.PathValue("id"), by)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"status": done})
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no quarantined event with that id")
	case errors.Is(err, config.ErrNoDestination):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrNotHeld):
		writeError(w, http.StatusConflict, "this event was already released or dropped, or has expired")
	default:
		s.serverError(w, err)
	}
}
