package ui

import (
	"net/http"
	"net/url"
	"path/filepath"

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
	Signature       *signatureView    `json:"signature,omitempty"`
	AllowIPs        []string          `json:"allow_ips"`
	RateLimit       rateLimitView     `json:"rate_limit"`
	Unmapped        string            `json:"unmapped"`
	DeliverURL      string            `json:"deliver_url"`
	Sanitize        sanitizeView      `json:"sanitize"`
	TrustedUsers    map[string]string `json:"trusted_users,omitempty"`
	ExtraStructural []string          `json:"extra_structural,omitempty"`
	EventType       *config.Locator   `json:"event_type,omitempty"`
	DeliveryID      *config.Locator   `json:"delivery_id,omitempty"`
	Fields          []fieldView       `json:"fields,omitempty"`
}

type signatureView struct {
	Header          string `json:"header"`
	Algorithm       string `json:"algorithm"`
	Encoding        string `json:"encoding,omitempty"`
	TimestampHeader string `json:"timestamp_header,omitempty"`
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
	Reason string   `json:"reason,omitempty"`
	Redact []string `json:"redact,omitempty"`
}

type detectorView struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Target    string `json:"target"` // URL without credentials, or the program name
	Timeout   string `json:"timeout"`
	OnError   string `json:"on_error"`
}

func (s *Server) configView(w http.ResponseWriter, _ *http.Request) {
	cfg := s.opts.Config
	sources := make([]sourceView, 0, len(cfg.Sources))
	for i := range cfg.Sources {
		sources = append(sources, viewSource(&cfg.Sources[i]))
	}
	rules := make([]ruleView, 0, len(cfg.Policy.Rules))
	for _, r := range cfg.Policy.Rules {
		rules = append(rules, ruleView{Name: r.Name, When: r.When, Action: r.Action, Reason: r.Reason, Redact: r.Redact})
	}
	detectors := make([]detectorView, 0, len(cfg.Detectors))
	for _, d := range cfg.Detectors {
		v := detectorView{Name: d.Name, Timeout: d.Timeout.D().String(), OnError: d.OnError}
		switch {
		case d.HTTP != nil:
			v.Transport, v.Target = "http", safeURL(d.HTTP.URL)
		case d.Exec != nil && len(d.Exec.Command) > 0:
			v.Transport, v.Target = "exec", filepath.Base(d.Exec.Command[0])
		}
		detectors = append(detectors, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sources":   sources,
		"policy":    map[string]any{"default": cfg.Policy.Default, "rules": rules},
		"detectors": detectors,
		"deliver": map[string]any{
			"url":          safeURL(cfg.Deliver.URL),
			"timeout":      cfg.Deliver.Timeout.D().String(),
			"max_attempts": cfg.Deliver.MaxAttempts,
			"signing_keys": len(cfg.Deliver.Keys),
		},
		"server": map[string]any{
			"listen":          cfg.Server.Listen,
			"admin_listen":    cfg.Server.AdminListen,
			"max_body_bytes":  cfg.Server.MaxBodyBytes,
			"trusted_proxies": nonNil(cfg.Server.TrustedProxies),
			"admin_token":     cfg.Server.AdminToken != "",
		},
		"storage": map[string]any{"dedupe_window": cfg.Storage.DedupeWindow.D().String()},
		"audit":   map[string]any{"stdout": *cfg.Audit.Stdout, "file": cfg.Audit.File != "", "include_content": cfg.Audit.IncludeContent},
		"ui": map[string]any{
			"retention":     cfg.UI.Retention.D().String(),
			"max_events":    cfg.UI.MaxEvents,
			"store_content": *cfg.UI.StoreContent,
		},
	})
}

func viewSource(src *config.Source) sourceView {
	v := sourceView{
		ID: src.ID, Kind: src.Kind, Path: "/in/" + src.ID, Signed: len(src.Secrets) > 0,
		AllowIPs:   nonNil(src.AllowIPs),
		RateLimit:  rateLimitView{PerSecond: src.RateLimit.PerSecond, Burst: src.RateLimit.Burst},
		Unmapped:   src.Unmapped,
		DeliverURL: safeURL(src.DeliverURL),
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
	case config.KindGeneric:
		sig := src.Signature
		if v.Signed {
			v.Signature = &signatureView{Header: sig.Header, Algorithm: sig.Algorithm, Encoding: sig.Encoding, TimestampHeader: sig.TimestampHeader}
			if sig.Tolerance > 0 {
				v.Signature.Tolerance = sig.Tolerance.D().String()
			}
		}
		if !src.EventType.IsZero() {
			et := src.EventType
			v.EventType = &et
		}
		if !src.DeliveryID.IsZero() {
			id := src.DeliveryID
			v.DeliveryID = &id
		}
		for _, f := range src.Fields {
			v.Fields = append(v.Fields, fieldView{Path: f.Path, Class: f.Class, Author: f.Author, AuthorPath: f.AuthorPath, Trust: f.Trust, TrustPath: f.TrustPath})
		}
	}
	return v
}

// safeURL drops credentials and the query string, which may hold tokens.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URL)"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "…"
	}
	u.Fragment = ""
	return u.String()
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
