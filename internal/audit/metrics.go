package audit

import (
	"net/http"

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
}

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
	}
	r.MustRegister(m.Requests, m.Decisions, m.Latency, m.Delivery, m.ByDest, m.Outbox, m.Detector)
	return m
}

// Handler serves the metrics in Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}
