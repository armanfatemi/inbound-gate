package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/deliver"
	"github.com/armanfatemi/inbound-gate/internal/gate"
	"github.com/armanfatemi/inbound-gate/internal/store"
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
// webhook and admin addresses once both listeners are up.
func serve(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer, ready chan<- [2]string) error {
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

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
	adminSrv := &http.Server{Handler: g.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 2)

	d := &deliver.Deliverer{
		Store:       st,
		Client:      &http.Client{Timeout: cfg.Deliver.Timeout.D()},
		Keys:        cfg.Deliver.Keys,
		MaxAttempts: cfg.Deliver.MaxAttempts,
		Audit:       auditLog,
		Metrics:     metrics,
		Log:         log,
		Wake:        g.Wake(),
	}
	wg.Add(2)
	go func() { defer wg.Done(); d.Run(runCtx) }()
	go func() { defer wg.Done(); prune(runCtx, st, cfg.Storage.DedupeWindow.D(), log) }()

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
		"storage", cfg.Storage.Path, "deliver_to", cfg.Deliver.URL, "policy_rules", len(cfg.Policy.Rules), "default_action", cfg.Policy.Default)
	for _, src := range cfg.Sources {
		log.Info("source ready", "id", src.ID, "kind", src.Kind, "path", "/in/"+src.ID, "signed", len(src.Secrets) > 0)
		if src.InsecureAllowUnsigned {
			log.Warn("source accepts unsigned requests; anyone who can reach the gate can send events", "id", src.ID)
		}
	}
	if insecureURL(cfg.Deliver.URL) {
		log.Warn("deliver.url uses plain http to a non-local host; envelopes are signed but not encrypted in transit", "url", cfg.Deliver.URL)
	}
	if ready != nil {
		ready <- [2]string{ln.Addr().String(), adminLn.Addr().String()}
	}

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case runErr = <-errs:
		log.Error("listener failed", "error", runErr)
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	_ = srv.Shutdown(shutdownCtx)
	_ = adminSrv.Shutdown(shutdownCtx)
	cancel()
	wg.Wait()
	return runErr
}

// prune removes expired dedupe keys every hour.
func prune(ctx context.Context, st *store.Store, window time.Duration, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := st.PruneSeen(ctx, time.Now().Add(-window)); err != nil && ctx.Err() == nil {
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
