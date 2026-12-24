package ui

import (
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
)

// The configuration view is built field by field from the loaded config
// rather than by serialising it, so a secret added to config.Config later
// cannot appear here by accident. It never includes secrets, the names of
// the variables or files that hold them, detector headers or credentials
// in URLs.

type sourceView struct {
	ID              string            `json:"id"`
	Kind            string            `json:"kind"`
	Path            string            `json:"path"`
	Signed          bool              `json:"signed"`
	TokenOnly       bool              `json:"token_only,omitempty"`
	Rotating        bool              `json:"rotating,omitempty"` // a previous secret is accepted too
	Signature       *signatureView    `json:"signature,omitempty"`
	AllowIPs        []string          `json:"allow_ips"`
	RateLimit       rateLimitView     `json:"rate_limit"`
	Unmapped        string            `json:"unmapped"`
	DeliverURL      string            `json:"deliver_url"`
	Sanitize        sanitizeView      `json:"sanitize"`
	TrustedUsers    map[string]string `json:"trusted_users,omitempty"`
	TrustedBots     map[string]string `json:"trusted_bots,omitempty"`
	TeamTrust       map[string]string `json:"team_trust,omitempty"`
	AgentUsers      []string          `json:"agent_users,omitempty"`
	OwnApp          []string          `json:"own_app,omitempty"`
	ExtraStructural []string          `json:"extra_structural,omitempty"`
	EventType       *locatorView      `json:"event_type,omitempty"`
	DeliveryID      *locatorView      `json:"delivery_id,omitempty"`
	Fields          []fieldView       `json:"fields,omitempty"`
}

type signatureView struct {
	Scheme          string `json:"scheme,omitempty"`
	Header          string `json:"header"`
	Algorithm       string `json:"algorithm,omitempty"`
	Encoding        string `json:"encoding,omitempty"`
	TimestampHeader string `json:"timestamp_header,omitempty"`
	TimestampField  string `json:"timestamp_field,omitempty"` // in the signed body
	Tolerance       string `json:"tolerance,omitempty"`
}

type rateLimitView struct {
	PerSecond float64 `json:"per_second"`
	Burst     int     `json:"burst"`
}

type sanitizeView struct {
	MaxFieldChars  int    `json:"max_field_chars"`
	HTML           bool   `json:"html"`
	Markdown       bool   `json:"markdown"`
	RoleTokens     bool   `json:"role_tokens"`
	StripImageAlt  bool   `json:"strip_image_alt"`
	Links          string `json:"links"`
	Images         string `json:"images"`
	RetainOriginal bool   `json:"retain_original"`
}

type fieldView struct {
	Path       string `json:"path"`
	Class      string `json:"class"`
	Author     string `json:"author,omitempty"`
	AuthorPath string `json:"author_path,omitempty"`
	Trust      string `json:"trust,omitempty"`
	TrustPath  string `json:"trust_path,omitempty"`
}

type ruleView struct {
	Name   string   `json:"name"`
	When   string   `json:"when"`
	Action string   `json:"action"`
	To     string   `json:"to,omitempty"`
	Reason string   `json:"reason,omitempty"`
	Redact []string `json:"redact,omitempty"`
}

type destinationView struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Timeout     string `json:"timeout"`
	SigningKeys int    `json:"signing_keys"`
	OwnSecret   bool   `json:"own_secret"`
}

type detectorView struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Target    string `json:"target"` // URL without credentials, or the program name
	Timeout   string `json:"timeout"`
	OnError   string `json:"on_error"`
}

type alertView struct {
	Name   string `json:"name"`
	Format string `json:"format"`
}

func (s *Server) configView(w http.ResponseWriter, _ *http.Request) {
	cfg := s.opts.Config()
	sources := make([]sourceView, 0, len(cfg.Sources))
	for i := range cfg.Sources {
		sources = append(sources, viewSource(&cfg.Sources[i]))
	}
	rules := make([]ruleView, 0, len(cfg.Policy.Rules))
	for _, r := range cfg.Policy.Rules {
		rules = append(rules, ruleView{Name: r.Name, When: r.When, Action: r.Action, To: r.To, Reason: r.Reason, Redact: r.Redact})
	}
	destinations := make([]destinationView, 0, len(cfg.Destinations))
	for _, name := range cfg.DestinationNames() {
		d := cfg.Destinations[name]
		destinations = append(destinations, destinationView{
			Name: name, URL: config.SafeURL(d.URL), Timeout: shortDuration(d.Timeout.D()),
			SigningKeys: len(d.Keys), OwnSecret: d.SecretEnv != "" || d.SecretFile != "",
		})
	}
	detectors := make([]detectorView, 0, len(cfg.Detectors))
	for _, d := range cfg.Detectors {
		v := detectorView{Name: d.Name, Timeout: shortDuration(d.Timeout.D()), OnError: d.OnError}
		switch {
		case d.HTTP != nil:
			v.Transport, v.Target = "http", config.SafeURL(d.HTTP.URL)
		case d.Exec != nil && len(d.Exec.Command) > 0:
			v.Transport, v.Target = "exec", filepath.Base(d.Exec.Command[0])
		}
		detectors = append(detectors, v)
	}
	// Alert URLs are secrets, so only names and formats are shown.
	alerts := make([]alertView, 0, len(cfg.Quarantine.Notify.Targets))
	for _, t := range cfg.Quarantine.Notify.Targets {
		alerts = append(alerts, alertView{Name: t.Name, Format: t.Format})
	}
	retention := ""
	if cfg.Quarantine.Retention > 0 {
		retention = shortDuration(cfg.Quarantine.Retention.D())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"loaded_at": cfg.LoadedAt.UTC(),
		"sha256":    cfg.Hash,
		"sources":   sources,
		"policy":    map[string]any{"default": cfg.Policy.Default, "rules": rules},
		"detectors": detectors,
		"deliver": map[string]any{
			"url":          config.SafeURL(cfg.Deliver.URL),
			"timeout":      shortDuration(cfg.Deliver.Timeout.D()),
			"max_attempts": cfg.Deliver.MaxAttempts,
			"concurrency":  cfg.Deliver.Concurrency,
			"signing_keys": len(cfg.Deliver.Keys),
		},
		"destinations": destinations,
		"server": map[string]any{
			"listen":          cfg.Server.Listen,
			"admin_listen":    cfg.Server.AdminListen,
			"max_body_bytes":  cfg.Server.MaxBodyBytes,
			"trusted_proxies": nonNil(cfg.Server.TrustedProxies),
			"admin_token":     cfg.Server.AdminToken != "",
		},
		"quarantine": map[string]any{
			"retention": retention,
			"alerts":    alerts,
		},
		"storage": map[string]any{"dedupe_window": shortDuration(cfg.Storage.DedupeWindow.D())},
		"audit":   map[string]any{"stdout": *cfg.Audit.Stdout, "file": cfg.Audit.File != "", "include_content": cfg.Audit.IncludeContent},
		"ui": map[string]any{
			"retention":     shortDuration(cfg.UI.Retention.D()),
			"max_events":    cfg.UI.MaxEvents,
			"store_content": *cfg.UI.StoreContent,
		},
	})
}

func viewSource(src *config.Source) sourceView {
	v := sourceView{
		ID: src.ID, Kind: src.Kind, Path: "/in/" + src.ID, Signed: src.Signed(),
		TokenOnly: src.TokenOnly(), Rotating: src.Rotating(),
		AllowIPs:   nonNil(src.AllowIPs),
		RateLimit:  rateLimitView{PerSecond: src.RateLimit.PerSecond, Burst: src.RateLimit.Burst},
		Unmapped:   src.Unmapped,
		DeliverURL: config.SafeURL(src.DeliverURL),
		Sanitize: sanitizeView{
			MaxFieldChars: src.Sanitize.MaxFieldChars, HTML: src.Sanitize.HTML, Markdown: src.Sanitize.Markdown,
			RoleTokens: src.Sanitize.RoleTokens, StripImageAlt: src.Sanitize.ImageAlt, Links: src.Sanitize.Links,
			Images: src.Sanitize.Images, RetainOriginal: src.Sanitize.RetainOriginal,
		},
		TrustedUsers:    src.GitHub.TrustedUsers,
		ExtraStructural: src.GitHub.ExtraStructural,
	}
	switch src.Kind {
	case config.KindGitHub:
		if v.Signed {
			v.Signature = &signatureView{Header: "X-Hub-Signature-256", Algorithm: "sha256", Encoding: "hex"}
		}
	case config.KindSlack:
		if v.Signed {
			v.Signature = &signatureView{Header: "X-Slack-Signature", Algorithm: "sha256", Encoding: "hex", TimestampHeader: "X-Slack-Request-Timestamp", Tolerance: "5m"}
		}
		v.TrustedUsers, v.TrustedBots, v.TeamTrust = src.Slack.TrustedUsers, src.Slack.TrustedBots, src.Slack.TeamTrust
	case config.KindGitLab:
		if sig := src.Signature; len(src.Secrets) > 0 {
			v.Signature = &signatureView{Scheme: sig.Scheme, Header: sig.Header, Algorithm: sig.Algorithm, Encoding: sig.Encoding, TimestampHeader: sig.TimestampHeader}
			if sig.Tolerance > 0 {
				v.Signature.Tolerance = shortDuration(sig.Tolerance.D())
			}
		}
		v.TrustedUsers, v.AgentUsers = src.GitLab.TrustedUsers, src.GitLab.AgentUsers
	case config.KindLinear:
		if v.Signed {
			v.Signature = &signatureView{Header: "Linear-Signature", Algorithm: "sha256", Encoding: "hex", TimestampField: "webhookTimestamp", Tolerance: shortDuration(src.Linear.Tolerance.D())}
		}
		v.TrustedUsers, v.TeamTrust, v.OwnApp = src.Linear.TrustedUsers, src.Linear.WorkspaceTrust, src.Linear.OwnApp
	case config.KindGeneric:
		sig := src.Signature
		if len(src.Secrets) > 0 {
			v.Signature = &signatureView{Scheme: sig.Scheme, Header: sig.Header, Algorithm: sig.Algorithm, Encoding: sig.Encoding, TimestampHeader: sig.TimestampHeader}
			if sig.Tolerance > 0 {
				v.Signature.Tolerance = shortDuration(sig.Tolerance.D())
			}
		}
		if !src.EventType.IsZero() {
			v.EventType = &locatorView{src.EventType.Header, src.EventType.Path, src.EventType.Value}
		}
		if !src.DeliveryID.IsZero() {
			v.DeliveryID = &locatorView{src.DeliveryID.Header, src.DeliveryID.Path, src.DeliveryID.Value}
		}
		for _, f := range src.Fields {
			v.Fields = append(v.Fields, fieldView{Path: f.Path, Class: f.Class, Author: f.Author, AuthorPath: f.AuthorPath, Trust: f.Trust, TrustPath: f.TrustPath})
		}
	}
	return v
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// locatorView says where a value comes from: a header, a body path or a
// fixed value.
type locatorView struct {
	Header string `json:"header,omitempty"`
	Path   string `json:"path,omitempty"`
	Value  string `json:"value,omitempty"`
}

// shortDuration writes 72h rather than 72h0m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
