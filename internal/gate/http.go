package gate

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

// Handler serves the webhook listener: POST /in/{source} and GET /healthz.
func (g *Gate) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/in/{source}", g.serveIngress)
	mux.HandleFunc("GET /healthz", g.serveHealth)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found; webhooks go to POST /in/<source-id>"})
	})
	return mux
}

func (g *Gate) serveIngress(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := r.PathValue("source")
	snap := g.live.Load()
	in := Input{SourceID: id, Header: r.Header, RemoteIP: snap.clientIP(r), snap: snap}
	rec := audit.Record{Source: id, RemoteIP: in.RemoteIP}
	rejectWith := func(status int, reason string) {
		out := g.reject(in, rec, start, status, reason)
		writeJSON(w, out.Status, map[string]string{"error": out.Reason})
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		rejectWith(http.StatusMethodNotAllowed, "method "+r.Method+" not allowed; use POST")
		return
	}
	src, ok := snap.sources[id]
	if !ok {
		rejectWith(http.StatusNotFound, "unknown source")
		return
	}
	if len(src.cfg.AllowNets) > 0 && !allowed(src.cfg.AllowNets, in.RemoteIP) {
		rejectWith(http.StatusForbidden, "client address not in allow_ips")
		return
	}
	if !g.limits.allow(id, in.RemoteIP, src.cfg.RateLimit.PerSecond, src.cfg.RateLimit.Burst, g.now()) {
		w.Header().Set("Retry-After", "1")
		rejectWith(http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	max := snap.cfg.Server.MaxBodyBytes
	if r.ContentLength > max {
		rejectWith(http.StatusRequestEntityTooLarge, "body larger than "+strconv.FormatInt(max, 10)+" bytes")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			rejectWith(http.StatusRequestEntityTooLarge, "body larger than "+strconv.FormatInt(max, 10)+" bytes")
			return
		}
		rejectWith(http.StatusBadRequest, "could not read body")
		return
	}
	in.Body = body

	out := g.Process(r.Context(), in)
	if out.Stage == audit.StageHandshake {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(out.Status)
		_, _ = io.WriteString(w, out.Reply)
		return
	}
	if out.Accepted() {
		resp := map[string]string{"status": "accepted"}
		if out.Stage == audit.StageDuplicate {
			resp["status"] = "duplicate"
		} else if out.Envelope != nil {
			resp["id"] = out.Envelope.EnvelopeID
		}
		writeJSON(w, out.Status, resp)
		return
	}
	if out.Status == http.StatusTooManyRequests || out.Status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, out.Status, map[string]string{"error": out.Reason})
}

func (g *Gate) serveHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := g.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "error": "storage unreachable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// clientIP is the connection's address, or, when the connection comes from
// a trusted proxy, the rightmost X-Forwarded-For address that is not itself
// a trusted proxy.
func (s *snapshot) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	trusted := s.cfg.Server.TrustedPrefixes
	if !allowedAddr(trusted, addr) {
		return addr.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !allowedAddr(trusted, a) {
			return a.String()
		}
	}
	return addr.String()
}

func allowed(nets []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return allowedAddr(nets, a.Unmap())
}

func allowedAddr(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// AdminHandler serves /metrics, /healthz and, when an admin token is
// configured, the quarantine API under /admin/.
func (g *Gate) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", g.metrics.Handler())
	mux.HandleFunc("GET /healthz", g.serveHealth)
	if g.Config().Server.AdminToken != "" {
		mux.HandleFunc("GET /admin/quarantine", g.Admin(g.serveList))
		mux.HandleFunc("GET /admin/quarantine/{id}", g.Admin(g.serveShow))
		mux.HandleFunc("POST /admin/quarantine/{id}/release", g.Admin(g.serveRelease))
		mux.HandleFunc("POST /admin/quarantine/{id}/drop", g.Admin(g.serveDrop))
	} else {
		mux.HandleFunc("/admin/", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin API disabled; set server.admin_token_env"})
		})
	}
	return mux
}

// Admin wraps a handler so that it needs the admin token, which the config
// must have. A reload cannot change the token.
func (g *Gate) Admin(next http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + g.Config().Server.AdminToken)
	return func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("Authorization"))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong admin token"})
			return
		}
		next(w, r)
	}
}

func (g *Gate) serveList(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if status == "" {
		status = store.StatusHeld
	}
	if status == "all" {
		status = ""
	}
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	list, err := g.store.ListQuarantine(r.Context(), status, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []store.Quarantined{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (g *Gate) serveShow(w http.ResponseWriter, r *http.Request) {
	q, err := g.store.GetQuarantine(r.Context(), r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var env json.RawMessage // null once the stored text was deleted
	if len(q.Envelope) > 0 {
		env = q.Envelope
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": q, "envelope": env})
}

func (g *Gate) serveRelease(w http.ResponseWriter, r *http.Request) {
	if err := g.Release(r.Context(), r.PathValue("id"), "admin-api"); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "released"})
}

func (g *Gate) serveDrop(w http.ResponseWriter, r *http.Request) {
	if err := g.Drop(r.Context(), r.PathValue("id"), "admin-api"); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "dropped"})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no quarantined event with that id"})
	case errors.Is(err, config.ErrNoDestination):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrNotHeld):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "event was already released or dropped, or has expired"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
}

// Release queues a quarantined event for delivery to the destination it is
// held for: the one its delivery failed at, or its source's default when a
// rule held it. by names who released it, for the audit log.
func (g *Gate) Release(ctx context.Context, id, by string) error {
	_, err := g.ReleaseTo(ctx, id, by, "")
	return err
}

// ReleaseTo is Release to another destination: a name from the config, or
// config.DefaultDestination for the source's default. If the destination is
// not in the config, the event stays held and the error is
// config.ErrNoDestination. It returns the name of the destination used.
func (g *Gate) ReleaseTo(ctx context.Context, id, by, to string) (string, error) {
	q, err := g.store.GetQuarantine(ctx, id)
	if err != nil {
		return "", err
	}
	if q.Status != store.StatusHeld {
		return "", store.ErrNotHeld
	}
	lane, err := g.releaseLane(q, to)
	if err != nil {
		return "", err
	}
	var env envelope.Envelope
	if err := json.Unmarshal(q.Envelope, &env); err != nil {
		return "", err
	}
	env.Policy.Action = envelope.ActionDeliver
	env.Policy.Released = true
	env.Policy.Reason = "released by operator; held because: " + q.Reason
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	if err := g.store.Release(ctx, id, lane, raw, g.now()); err != nil {
		return "", err
	}
	g.audit.Log(audit.Record{Stage: audit.StageReleased, Source: q.SourceID, EnvelopeID: id, EventType: q.EventType, Destination: destinationName(lane), Reason: "released by " + by, Envelope: raw})
	g.notify()
	return destinationName(lane), nil
}

// releaseLane is where to send a released event.
func (g *Gate) releaseLane(q *store.Quarantined, to string) (store.Lane, error) {
	cfg := g.Config()
	name := to
	if to == "" {
		name = q.Destination
	}
	if name != "" && name != config.DefaultDestination {
		if cfg.Destinations[name] == nil {
			return store.Lane{}, fmt.Errorf("%w: %q is not in destinations, so the event stays held; add it back, or use gate quarantine release --to NAME (or --to %s)",
				config.ErrNoDestination, name, config.DefaultDestination)
		}
		return store.Lane{Destination: name}, nil
	}
	// The address in the current config, not the one stored with the event:
	// that one may no longer be the agent's.
	url, ok := cfg.DefaultURL(q.SourceID, q.URL)
	if !ok {
		return store.Lane{}, fmt.Errorf("%w: source %q is not in the config, so its default destination is not known; the event stays held; use gate quarantine release --to NAME",
			config.ErrNoDestination, q.SourceID)
	}
	return store.Lane{URL: url}, nil
}

// Drop discards a quarantined event; the record is kept for audit.
func (g *Gate) Drop(ctx context.Context, id, by string) error {
	q, err := g.store.GetQuarantine(ctx, id)
	if err != nil {
		return err
	}
	if err := g.store.Drop(ctx, id, g.now()); err != nil {
		return err
	}
	g.audit.Log(audit.Record{Stage: audit.StageDropped, Source: q.SourceID, EnvelopeID: id, EventType: q.EventType, Reason: "dropped by " + by})
	return nil
}
