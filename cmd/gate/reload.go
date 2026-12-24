package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"sync"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
	"github.com/armanfatemi/inbound-gate/internal/notify"
)

// reloader replaces the running config with what is in the file now. The
// swap itself is gate.Reload; everything that reads its settings through
// gate.Config follows by itself.
type reloader struct {
	gate    *gate.Gate
	alerts  *alerter
	audit   *audit.Logger
	metrics *audit.Metrics
	log     *slog.Logger

	mu      sync.Mutex // one reload at a time
	stopped bool
}

// reloadResult answers POST /admin/reload.
type reloadResult struct {
	Status   string   `json:"status"` // success, unchanged or failed
	Hash     string   `json:"config_sha256,omitempty"`
	Problems []string `json:"problems,omitempty"`
}

// reload loads and checks the whole file before it changes anything. by says
// what asked for it.
func (r *reloader) reload(by string) reloadResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return reloadResult{Status: audit.ReloadFailed, Problems: []string{"the gate is shutting down"}}
	}
	old := r.gate.Config()
	res := reloadResult{Status: audit.ReloadSuccess}
	next, err := r.load(old.Path, &res)
	if err == nil {
		err = r.gate.Reload(next)
	}
	if err != nil {
		res.Status, res.Problems = audit.ReloadFailed, config.Problems(err)
		for _, p := range res.Problems {
			r.log.Error("config problem", "path", old.Path, "problem", p)
		}
		r.log.Error("config not reloaded; the running config stays in use", "by", by, "problems", len(res.Problems),
			"config_sha256", res.Hash, "running_sha256", old.Hash)
		r.metrics.Reloads.WithLabelValues(res.Status).Inc()
		r.audit.Log(audit.Record{Stage: audit.StageConfigReloadFailed, ConfigSHA256: res.Hash,
			Reason: "asked for by " + by + "; the config has problems, listed in the gate's log, so the running one stays in use"})
		return res
	}

	reason := "asked for by " + by
	if config.Same(old, next) {
		res.Status = audit.ReloadUnchanged
		reason += "; nothing changed"
		r.log.Warn("config reloaded, but nothing changed; a running gate cannot see new values of environment variables: restart it, or keep secrets in files",
			"by", by, "config_sha256", next.Hash)
	} else {
		if !reflect.DeepEqual(old.Quarantine.Notify, next.Quarantine.Notify) {
			r.alerts.use(next.Quarantine.Notify)
		}
		r.log.Info("config reloaded", "by", by, "config_sha256", next.Hash, "previous_sha256", old.Hash,
			"deliver_to", config.SafeURL(next.Deliver.URL), "policy_rules", len(next.Policy.Rules), "default_action", next.Policy.Default)
		logConfig(r.log, next)
	}
	r.metrics.Reloads.WithLabelValues(res.Status).Inc()
	r.metrics.Loaded.Set(float64(next.LoadedAt.Unix()))
	r.audit.Log(audit.Record{Stage: audit.StageConfigReloaded, ConfigSHA256: next.Hash, Reason: reason})
	return res
}

func (r *reloader) load(path string, res *reloadResult) (*config.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res.Hash = config.Fingerprint(raw) // also of a file that does not parse
	return config.LoadBytes(path, raw)
}

// stop waits for a reload in progress and refuses later ones.
func (r *reloader) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
}

func (r *reloader) serveReload(w http.ResponseWriter, _ *http.Request) {
	res := r.reload("the admin API")
	status := http.StatusOK
	if res.Status == audit.ReloadFailed {
		status = http.StatusUnprocessableEntity
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(res)
}

// alerter passes audit records to the notifier of the config in use.
type alerter struct {
	ctx     context.Context // ends every notifier
	wg      *sync.WaitGroup
	metrics *audit.Metrics
	log     *slog.Logger

	mu     sync.Mutex
	now    *notify.Notifier // nil when the config has no targets
	cancel context.CancelFunc
}

// use replaces the notifier. The old one sends what it had counted, to its
// own targets, and ends within seconds.
func (a *alerter) use(cfg config.Notify) {
	next := notify.New(cfg, a.metrics, a.log)
	ctx, cancel := context.WithCancel(a.ctx)
	if next != nil {
		a.wg.Go(func() { next.Run(ctx) })
	}
	// Once the lock is free again nobody can add to the old one, so nothing
	// is added after its last look.
	a.mu.Lock()
	old := a.cancel
	a.now, a.cancel = next, cancel
	a.mu.Unlock()
	if old != nil {
		old()
	}
}

func (a *alerter) add(rec audit.Record) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.now != nil {
		a.now.Add(rec)
	}
}
