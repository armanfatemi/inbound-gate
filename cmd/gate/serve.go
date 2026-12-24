package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/deliver"
	"github.com/armanfatemi/inbound-gate/internal/gate"
	"github.com/armanfatemi/inbound-gate/internal/history"
	"github.com/armanfatemi/inbound-gate/internal/store"
	"github.com/armanfatemi/inbound-gate/internal/ui"
	"github.com/armanfatemi/inbound-gate/internal/version"
)

func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "Run the gate: receive webhooks, decide, deliver.")
	cfgPath := configFlag(fs)
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	return serve(ctx, cfg, stdout, stderr, nil)
}

// serve runs until ctx is cancelled. ready, if not nil, receives the bound
// webhook and admin addresses once both listeners are up. SIGHUP reloads the
// config from cfg.Path. Windows never delivers that signal; the admin API can
// reload there.
func serve(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer, ready chan<- [2]string) error {
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	hup := make(chan os.Signal, 1) // several signals during a reload count as one more
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	var sinks []io.Writer
	if *cfg.Audit.Stdout {
		sinks = append(sinks, stdout)
	}
	if cfg.Audit.File != "" {
		f, err := os.OpenFile(cfg.Audit.File, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("audit file: %w", err)
		}
		defer func() { _ = f.Close() }()
		sinks = append(sinks, f)
	}
	auditLog := audit.New(cfg.Audit.IncludeContent, sinks...)
	metrics := audit.NewMetrics()

	st, err := store.Open(cfg.Storage.Path)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	g, err := gate.New(cfg, st, gate.Options{Audit: auditLog, Metrics: metrics})
	if err != nil {
		return err
	}
	metrics.Loaded.Set(float64(cfg.LoadedAt.Unix()))
	hist, err := openHistory(ctx, g, st, auditLog)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("webhook listener: %w", err)
	}
	adminLn, err := net.Listen("tcp", cfg.Server.AdminListen)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("admin listener: %w", err)
	}

	srv := &http.Server{
		Handler:           g.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	// The history and alerts stop last, so that they still hear of a delivery
	// that ends during shutdown.
	lateCtx, cancelLate := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelLate()
	var late sync.WaitGroup
	alerts := &alerter{ctx: lateCtx, wg: &late, metrics: metrics, log: log}
	alerts.use(cfg.Quarantine.Notify)
	auditLog.AddSink(alerts.add)
	if hist != nil {
		late.Go(func() { hist.Run(lateCtx) })
	}
	rel := &reloader{gate: g, alerts: alerts, audit: auditLog, metrics: metrics, log: log}

	adminMux := http.NewServeMux()
	adminMux.Handle("/", g.AdminHandler())
	if cfg.Server.AdminToken != "" {
		adminMux.HandleFunc("POST /admin/reload", g.Admin(rel.serveReload))
	}
	adminSrv := &http.Server{Handler: adminMux, ReadHeaderTimeout: 10 * time.Second}
	if hist != nil {
		uiSrv := ui.New(ui.Options{Config: g.Config, Store: st, History: hist, Actions: g, Version: version.Version})
		adminSrv.Handler = ui.Mount(adminSrv.Handler, uiSrv)
		adminSrv.RegisterOnShutdown(uiSrv.CloseStreams) // live streams would otherwise hold shutdown open
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 2)

	d := &deliver.Deliverer{
		Store:    st,
		Settings: func() deliver.Settings { return deliverSettings(g.Config()) },
		Audit:    auditLog,
		Metrics:  metrics,
		Log:      log,
		Wake:     g.Wake(),
	}
	wg.Add(3)
	go func() { defer wg.Done(); d.Run(runCtx) }()
	go func() { defer wg.Done(); prune(runCtx, st, g, log) }()
	go func() { defer wg.Done(); g.RunExpiry(runCtx, log) }()

	for _, s := range []struct {
		srv *http.Server
		ln  net.Listener
	}{{srv, ln}, {adminSrv, adminLn}} {
		go func(s *http.Server, l net.Listener) {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}(s.srv, s.ln)
	}

	log.Info("inbound gate started", "version", version.Version, "webhooks", ln.Addr().String(), "admin", adminLn.Addr().String(),
		"storage", cfg.Storage.Path, "deliver_to", config.SafeURL(cfg.Deliver.URL), "policy_rules", len(cfg.Policy.Rules), "default_action", cfg.Policy.Default, "config_sha256", cfg.Hash)
	logConfig(log, cfg)
	if hist != nil {
		auth := "read-only, no sign-in (set server.admin_token_env to sign in and release or drop events)"
		if cfg.Server.AdminToken != "" {
			auth = "sign in with the admin token"
		}
		log.Info("web UI ready", "url", "http://"+localAddr(adminLn.Addr().String())+"/ui/", "access", auth,
			"retention", cfg.UI.Retention.D().String(), "store_content", *cfg.UI.StoreContent)
	}
	if ready != nil {
		ready <- [2]string{ln.Addr().String(), adminLn.Addr().String()}
	}

	var runErr error
	for running := true; running; {
		select {
		case <-hup:
			rel.reload("SIGHUP")
			continue
		case <-ctx.Done():
			log.Info("shutting down")
		case runErr = <-errs:
			log.Error("listener failed", "error", runErr)
		}
		running = false
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	_ = srv.Shutdown(shutdownCtx)
	_ = adminSrv.Shutdown(shutdownCtx)
	cancel()
	wg.Wait()
	rel.stop()
	cancelLate()
	late.Wait()
	return runErr
}

// logConfig describes a config that was just put in use, with a warning for
// everything in it that weakens the gate.
func logConfig(log *slog.Logger, cfg *config.Config) {
	for _, src := range cfg.Sources {
		log.Info("source ready", "id", src.ID, "kind", src.Kind, "path", "/in/"+src.ID, "signed", src.Signed())
		if src.InsecureAllowUnsigned {
			log.Warn("source accepts unsigned requests; anyone who can reach the gate can send events", "id", src.ID)
		}
		if src.TokenOnly() {
			log.Warn(tokenWarning, "id", src.ID)
		}
		if src.Rotating() {
			log.Info("secret rotation active; the previous secret is accepted too", "id", src.ID)
		}
	}
	if insecureURL(cfg.Deliver.URL) {
		log.Warn("deliver.url uses plain http to a non-local host; envelopes are signed but not encrypted in transit", "url", config.SafeURL(cfg.Deliver.URL))
	}
	for _, name := range cfg.DestinationNames() {
		dest := cfg.Destinations[name]
		log.Info("destination ready", "name", name, "url", config.SafeURL(dest.URL))
		if with := sharedSecret(cfg, name); len(with) > 0 {
			log.Warn("destination shares its signing secret, so whoever holds it can forge envelopes for each of them; give it its own secret_env", "name", name, "shared_with", strings.Join(with, ", "))
		}
		if insecureURL(dest.URL) {
			log.Warn("destination url uses plain http to a non-local host; envelopes are signed but not encrypted in transit", "name", name, "url", config.SafeURL(dest.URL))
		}
	}
	if keep := cfg.Quarantine.Retention.D(); keep > 0 {
		log.Info("held events expire", "retention", keep.String())
	}
	for _, t := range cfg.Quarantine.Notify.Targets {
		log.Info("quarantine alerts on", "target", t.Name, "format", t.Format) // never the URL
		if insecureURL(t.URL) {
			log.Warn("quarantine alert target uses plain http to a non-local host; alerts, and the URL itself, can be read in transit", "target", t.Name)
		}
	}
}

func deliverSettings(cfg *config.Config) deliver.Settings {
	s := deliver.Settings{
		Keys:         cfg.Deliver.Keys,
		Timeout:      cfg.Deliver.Timeout.D(),
		Destinations: map[string]deliver.Destination{},
		DefaultURL:   cfg.DefaultURL,
		Concurrency:  cfg.Deliver.Concurrency,
		MaxAttempts:  cfg.Deliver.MaxAttempts,
	}
	for name, dest := range cfg.Destinations {
		s.Destinations[name] = deliver.Destination{URL: dest.URL, Keys: dest.Keys, Timeout: dest.Timeout.D()}
	}
	return s
}

// openHistory starts recording the event history when the UI is on, by
// adding the recorder as a sink of the audit log. When the UI is off it
// deletes any history left from when it was on, so stored content does not
// outlive the setting.
func openHistory(ctx context.Context, g *gate.Gate, st *store.Store, auditLog *audit.Logger) (*history.Recorder, error) {
	cfg := g.Config()
	if !cfg.UI.Enabled {
		return nil, history.Purge(ctx, st.DB())
	}
	hist, err := history.Open(ctx, st.DB(), history.Options{
		Retention: cfg.UI.Retention.D(), MaxEvents: cfg.UI.MaxEvents, StoreContent: *cfg.UI.StoreContent,
		Known: func(id string) bool { return g.Config().SourceByID(id) != nil },
	})
	if err != nil {
		return nil, err
	}
	auditLog.AddSink(hist.Add)
	return hist, nil
}

// prune removes expired dedupe keys every hour.
func prune(ctx context.Context, st *store.Store, g *gate.Gate, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := st.PruneSeen(ctx, time.Now().Add(-g.Config().Storage.DedupeWindow.D())); err != nil && ctx.Err() == nil {
			log.Error("prune dedupe keys", "error", err)
		} else if n > 0 {
			log.Debug("pruned dedupe keys", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sharedSecret lists the other destinations that have a signing secret in
// common with the named one.
func sharedSecret(cfg *config.Config, name string) []string {
	mine := cfg.Destinations[name].Keys
	overlap := func(keys [][]byte) bool {
		for _, a := range mine {
			for _, b := range keys {
				if bytes.Equal(a, b) {
					return true
				}
			}
		}
		return false
	}
	var out []string
	if overlap(cfg.Deliver.Keys) {
		out = append(out, config.DefaultDestination)
	}
	for _, other := range cfg.DestinationNames() {
		if other != name && overlap(cfg.Destinations[other].Keys) {
			out = append(out, other)
		}
	}
	return out
}

func insecureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
		return false
	}
	// Single-label names such as "agent" are usually container networks.
	return strings.Contains(h, ".")
}
