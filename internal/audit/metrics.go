package audit

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics are the gate's Prometheus metrics, on their own registry so tests
// and embedders do not collide with the global one.
type Metrics struct {
	Registry  *prometheus.Registry
	Requests  *prometheus.CounterVec   // inbound requests by source and outcome
	Decisions *prometheus.CounterVec   // policy decisions by source, action and rule
	Latency   *prometheus.HistogramVec // time from request to response by source
	Delivery  *prometheus.CounterVec   // delivery attempts by result
	ByDest    *prometheus.CounterVec   // the same attempts by destination and result
	Outbox    prometheus.Gauge         // envelopes waiting for delivery
	Detector  *prometheus.HistogramVec // detector latency by detector
	Notify    *prometheus.CounterVec   // quarantine alerts by target and result
	Reloads   *prometheus.CounterVec   // config reloads by result
	Loaded    prometheus.Gauge         // when the config was last loaded without problems
}

// Results of a config reload.
const (
	ReloadSuccess   = "success"
	ReloadUnchanged = "unchanged"
	ReloadFailed    = "failed"
)

// NewMetrics registers the gate's metrics.
func NewMetrics() *Metrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	m := &Metrics{
		Registry: r,
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gate_requests_total",
			Help: "Inbound webhook requests by source and outcome (accepted, duplicate, or a rejection reason).",
		}, []string{"source", "outcome"}),
		Decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gate_decisions_total",
			Help: "Policy decisions by source, action and rule.",
		}, []string{"source", "action", "rule"}),
		Latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gate_request_duration_seconds",
			Help:    "Time from receiving a webhook to responding to the sender.",
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5},
		}, []string{"source"}),
		Delivery: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gate_delivery_attempts_total",
			Help: "Delivery attempts to the agent by result (delivered, retry, failed).",
		}, []string{"result"}),
		// A separate metric, so gate_delivery_attempts_total keeps its series.
		ByDest: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gate_destination_attempts_total",
			Help: "Delivery attempts by destination (a name from the config, default, or unknown for one since removed) and result.",
		}, []string{"destination", "result"}),
		Outbox: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gate_outbox_depth",
			Help: "Envelopes waiting for delivery.",
		}),
		Detector: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gate_detector_duration_seconds",
			Help:    "Detector call latency.",
			Buckets: prometheus.DefBuckets,
		}, []string{"detector", "result"}),
		Notify: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gate_notifications_total",
			Help: "Quarantine alert messages by target and result (sent, retry, failed).",
		}, []string{"target", "result"}),
		Reloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gate_config_reloads_total",
			Help: "Config reloads by result (success, unchanged, or failed, which leaves the running config in use).",
		}, []string{"result"}),
		Loaded: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gate_config_last_load_success_timestamp_seconds",
			Help: "When the config was last loaded without problems, at start-up or by a reload, as a Unix time.",
		}),
	}
	for _, r := range []string{ReloadSuccess, ReloadUnchanged, ReloadFailed} {
		m.Reloads.WithLabelValues(r) // so that the first failure is an increase
	}
	r.MustRegister(m.Requests, m.Decisions, m.Latency, m.Delivery, m.ByDest, m.Outbox, m.Detector, m.Notify, m.Reloads, m.Loaded)
	return m
}

// WatchQuarantine adds the gauges for held events. stats is called on every
// scrape, so the numbers include changes made by the CLI, which writes to
// the database from another process.
func (m *Metrics) WatchQuarantine(stats func(context.Context) (held int, oldest time.Time, err error)) {
	_ = m.Registry.Register(&heldCollector{stats: stats})
}

type heldCollector struct {
	stats func(context.Context) (int, time.Time, error)
}

var (
	heldDesc = prometheus.NewDesc("gate_quarantine_held", "Events held in quarantine.", nil, nil)
	ageDesc  = prometheus.NewDesc("gate_quarantine_oldest_age_seconds", "How long the oldest held event has been waiting; 0 when none is.", nil, nil)
)

// Describe implements prometheus.Collector.
func (c *heldCollector) Describe(ch chan<- *prometheus.Desc) { ch <- heldDesc; ch <- ageDesc }

// Collect implements prometheus.Collector. If the database cannot be read
// the gauges are left out rather than reported as zero.
func (c *heldCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	held, oldest, err := c.stats(ctx)
	if err != nil {
		return
	}
	age := 0.0
	if !oldest.IsZero() {
		age = max(time.Since(oldest).Seconds(), 0)
	}
	ch <- prometheus.MustNewConstMetric(heldDesc, prometheus.GaugeValue, float64(held))
	ch <- prometheus.MustNewConstMetric(ageDesc, prometheus.GaugeValue, age)
}

// Handler serves the metrics in Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}
