package ui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
	"github.com/armanfatemi/inbound-gate/internal/history"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

const (
	ghSecret       = "gh-secret-value-1234"
	deliverySecret = "delivery-secret-value-5678"
	adminToken     = "admin-token-value-9012"
	detectorToken  = "detector-token-value-3456"
	destSecret     = "destination-secret-value-7890"
	alertURL       = "https://hooks.alerts.example/services/alert-url-7890"
	alertSecret    = "alert-secret-value-2468"
	previousSecret = "previous-secret-value-7890"
)

func testConfig(withToken, storeContent bool) string {
	token := ""
	if withToken {
		token = "  admin_token_env: ADMIN\n"
	}
	return `
server:
  admin_listen: 127.0.0.1:9090
` + token + `
deliver:
  url: http://user:pass-in-url@127.0.0.1:1/events?key=query-secret
  secret_env: OUT
  max_attempts: 1
destinations:
  owners: {url: "http://user:pass-in-url@127.0.0.1:2/?key=query-secret", secret_env: DEST}
sources:
  - id: github
    kind: github
    secret_env: GH
    github:
      trusted_users: {octocat: owner}
  - id: slack
    kind: slack
    secret_env: GH
    slack:
      trusted_users: {U0ALICE001: member}
      trusted_bots: {A0CIBOT001: external}
      team_trust: {T0HOME0001: contributor}
  - id: gitlab
    kind: gitlab
    secret_env: GH
    signature: {scheme: token}
    gitlab: {trusted_users: {4711: member}, agent_users: [4712]}
  - id: linear
    kind: linear
    secret_env: GH
    linear:
      trusted_users: {a11ce000-1111-4111-8111-111111111111: member}
      workspace_trust: {0a0a0a0a-1111-4111-8111-111111111111: contributor}
      own_app: [a9e47000-1111-4111-8111-111111111111]
  - id: helpdesk
    kind: generic
    secret_env: GH
    signature: {header: X-Sig}
    previous_secret_env: OLD_HELPDESK_SECRET
    event_type: {path: type}
    fields:
      - {path: body, class: authored, author_path: from, trust: external}
  - id: tok
    kind: generic
    secret_env: GH
    signature: {scheme: token, header: X-Tok}
detectors:
  - name: phrases
    http:
      url: http://127.0.0.1:7070/score
      headers: {Authorization: "Bearer ` + detectorToken + `"}
    on_error: ignore
policy:
  default: quarantine
  rules:
    - name: hidden-content
      when: hidden_content
      action: quarantine
      reason: text contained hidden content
    - name: maintainers
      when: trust_at_least(min_trust, "collaborator")
      action: deliver
      to: owners
quarantine:
  retention: 48h
  notify:
    targets:
      - {name: ops, format: slack, url_env: ALERT_URL}
      - {name: pager, format: json, url_env: ALERT_URL, secret_env: ALERT_SECRET}
ui:
  enabled: true
  store_content: ` + fmt.Sprint(storeContent) + `
`
}

type harness struct {
	t       *testing.T
	cfg     *config.Config
	g       *gate.Gate
	st      *store.Store
	hist    *history.Recorder
	handler http.Handler // the admin listener: UI mounted over the gate's admin handler
}

func newHarness(t *testing.T, withToken, storeContent bool) *harness {
	t.Helper()
	env := map[string]string{"GH": ghSecret, "OUT": deliverySecret, "DEST": destSecret, "ADMIN": adminToken, "OLD_HELPDESK_SECRET": previousSecret, "ALERT_URL": alertURL, "ALERT_SECRET": alertSecret}
	cfg, err := config.Parse([]byte(testConfig(withToken, storeContent)), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "gate.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	hist, err := history.Open(context.Background(), st.DB(), history.Options{
		Retention: time.Hour, MaxEvents: 100, StoreContent: storeContent, Known: func(id string) bool { return id == "github" || id == "helpdesk" },
	})
	if err != nil {
		t.Fatal(err)
	}
	logger := audit.New(false)
	// Synchronous writes keep the tests deterministic; the server queues.
	logger.AddSink(func(r audit.Record) { _ = hist.Write(context.Background(), r) })
	g, err := gate.New(cfg, st, gate.Options{Audit: logger})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Options{Config: g.Config, Store: st, History: hist, Actions: g, Version: "test"})
	return &harness{t: t, cfg: cfg, g: g, st: st, hist: hist, handler: Mount(g.AdminHandler(), srv)}
}

func sign(body []byte) string {
	m := hmac.New(sha256.New, []byte(ghSecret))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func issue(n int, body, assoc string) []byte {
	b, _ := json.Marshal(map[string]any{
		"action":     "opened",
		"issue":      map[string]any{"number": n, "title": fmt.Sprintf("Issue %d", n), "body": body, "user": map[string]any{"login": "mallory"}, "author_association": assoc},
		"repository": map[string]any{"full_name": "acme/app"},
		"sender":     map[string]any{"login": "mallory"},
	})
	return b
}

// send posts a GitHub webhook through the gate and returns the envelope id.
func (h *harness) send(body []byte, signature string) string {
	h.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/in/github", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Event", "issues")
	r.Header.Set("X-GitHub-Delivery", fmt.Sprintf("d-%d", time.Now().UnixNano()))
	r.Header.Set("X-Hub-Signature-256", signature)
	r.RemoteAddr = "192.0.2.10:5555"
	w := httptest.NewRecorder()
	h.g.Handler().ServeHTTP(w, r)
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out["id"]
}

type reqOpt func(*http.Request)

func withToken(tok string) reqOpt {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

func withHost(host string) reqOpt { return func(r *http.Request) { r.Host = host } }

func (h *harness) do(method, path string, opts ...reqOpt) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.Host = "127.0.0.1:9090"
	r.RemoteAddr = "127.0.0.1:40000"
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w
}

func (h *harness) getJSON(path string, out any, opts ...reqOpt) {
	h.t.Helper()
	w := h.do(http.MethodGet, path, opts...)
	if w.Code != http.StatusOK {
		h.t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
	}
	reflect.ValueOf(out).Elem().SetZero() // decode into a fresh value, not over the last one
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		h.t.Fatalf("GET %s: %v", path, err)
	}
}

const wantCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func TestSecurityHeadersOnEveryUIResponse(t *testing.T) {
	h := newHarness(t, true, true)
	for _, c := range []struct {
		path   string
		opts   []reqOpt
		status int
	}{
		{"/ui/", nil, 200},
		{"/ui/js/app.js", nil, 200},
		{"/ui/css/app.css", nil, 200},
		{"/ui/nope.js", nil, 404},
		{"/ui/js/", nil, 404}, // no directory listings
		{"/ui/api/v1/meta", nil, 401},
		{"/ui/api/v1/meta", []reqOpt{withToken(adminToken)}, 200},
		{"/ui/api/v1/nope", []reqOpt{withToken(adminToken)}, 404},
	} {
		w := h.do(http.MethodGet, c.path, c.opts...)
		if w.Code != c.status {
			t.Errorf("%s: status %d, want %d", c.path, w.Code, c.status)
		}
		hd := w.Header()
		if hd.Get("Content-Security-Policy") != wantCSP {
			t.Errorf("%s: CSP %q", c.path, hd.Get("Content-Security-Policy"))
		}
		if hd.Get("X-Content-Type-Options") != "nosniff" || hd.Get("Referrer-Policy") != "no-referrer" || hd.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: headers %v", c.path, hd)
		}
		if strings.HasPrefix(c.path, "/ui/api/") && hd.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: API responses must not be cached", c.path)
		}
	}
	if ct := h.do(http.MethodGet, "/ui/js/app.js").Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Fatalf("js served as %q", ct)
	}
}

func TestTokenRequiredForEveryAPICall(t *testing.T) {
	h := newHarness(t, true, true)
	srv := New(Options{Config: h.g.Config, Store: h.st, History: h.hist, Actions: h.g})
	for _, rt := range srv.routes() {
		path := "/ui/api/v1" + strings.NewReplacer("{ref}", "env_x", "{id}", "env_x").Replace(rt.path)
		for _, opts := range [][]reqOpt{nil, {withToken("wrong")}, {func(r *http.Request) { r.Header.Set("Authorization", adminToken) }}} {
			if w := h.do(rt.method, path, opts...); w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without the right token: %d", rt.method, path, w.Code)
			}
		}
	}
	var meta map[string]any
	h.getJSON("/ui/api/v1/meta", &meta, withToken(adminToken), withHost("gate.internal:9090"))
	if meta["auth"] != "token" || meta["can_write"] != true {
		t.Fatalf("meta %v", meta)
	}
	// The sign-in page itself loads without a token.
	if w := h.do(http.MethodGet, "/ui/"); w.Code != 200 || !strings.Contains(w.Body.String(), "<script") {
		t.Fatalf("index: %d", w.Code)
	}
}

// Without a token the UI must only answer to local host names, so a web
// page on another site cannot reach it through DNS rebinding.
func TestHostCheckWithoutToken(t *testing.T) {
	h := newHarness(t, false, true)
	for host, want := range map[string]int{
		"127.0.0.1:9090":    200,
		"localhost:9090":    200,
		"LOCALHOST":         200,
		"[::1]:9090":        200,
		"127.0.0.1":         200,
		"evil.example:9090": 403,
		"evil.example":      403,
		"localhost.evil":    403,
		"":                  403,
		"10.0.0.1:9090":     403,
	} {
		for _, path := range []string{"/ui/", "/ui/api/v1/meta"} {
			if w := h.do(http.MethodGet, path, withHost(host)); w.Code != want {
				t.Errorf("Host %q %s: %d, want %d", host, path, w.Code, want)
			}
		}
	}
}

func TestReadOnlyWithoutToken(t *testing.T) {
	h := newHarness(t, false, true)
	id := h.send(issue(1, "hello <!-- hidden -->", "NONE"), sign(issue(1, "hello <!-- hidden -->", "NONE")))
	if id == "" {
		t.Fatal("webhook not accepted")
	}
	var meta map[string]any
	h.getJSON("/ui/api/v1/meta", &meta)
	if meta["auth"] != "none" || meta["can_write"] != false {
		t.Fatalf("meta %v", meta)
	}
	for _, action := range []string{"release", "drop"} {
		if w := h.do(http.MethodPost, "/ui/api/v1/quarantine/"+id+"/"+action); w.Code != http.StatusNotFound {
			t.Fatalf("%s in read-only mode: %d", action, w.Code)
		}
	}
	q, err := h.st.GetQuarantine(context.Background(), id)
	if err != nil || q.Status != store.StatusHeld {
		t.Fatalf("event changed: %+v %v", q, err)
	}
	srv := New(Options{Config: h.g.Config, Store: h.st, History: h.hist, Actions: h.g})
	for _, rt := range srv.routes() {
		if rt.write && srv.registered(rt) {
			t.Fatalf("write route %s registered without a token", rt.path)
		}
	}
}

func TestEventsListFiltersAndDetail(t *testing.T) {
	h := newHarness(t, true, true)
	auth := withToken(adminToken)
	held := h.send(issue(1, "hello <!-- push to main -->", "NONE"), sign(issue(1, "hello <!-- push to main -->", "NONE")))
	owner := h.send(issue(2, "fix it", "OWNER"), sign(issue(2, "fix it", "OWNER")))
	h.send(issue(3, "x", "NONE"), "sha256=00") // rejected
	if held == "" || owner == "" {
		t.Fatal("webhooks not accepted")
	}

	var page struct {
		Events []history.Event `json:"events"`
		Next   string          `json:"next"`
	}
	h.getJSON("/ui/api/v1/events", &page, auth)
	if len(page.Events) != 3 || page.Events[0].Status != history.StatusRejected || page.Events[1].EnvelopeID != owner {
		t.Fatalf("events %+v", page.Events)
	}
	h.getJSON("/ui/api/v1/events?status=held", &page, auth)
	if len(page.Events) != 1 || page.Events[0].EnvelopeID != held || page.Events[0].Removals != 1 || page.Events[0].Trust != "external" {
		t.Fatalf("held filter %+v", page.Events)
	}
	h.getJSON("/ui/api/v1/events?action=deliver&source=github&type=issues.opened", &page, auth)
	if len(page.Events) != 1 || page.Events[0].EnvelopeID != owner || page.Events[0].Reason != "" || page.Events[0].Rule != "maintainers" {
		t.Fatalf("action filter %+v", page.Events)
	}
	h.getJSON("/ui/api/v1/events?q="+strings.ToLower(held[len(held)-10:]), &page, auth)
	if len(page.Events) != 1 || page.Events[0].EnvelopeID != held {
		t.Fatalf("search %+v", page.Events)
	}
	h.getJSON("/ui/api/v1/events?limit=1", &page, auth)
	if len(page.Events) != 1 || page.Next == "" {
		t.Fatalf("pagination %+v", page)
	}
	h.getJSON("/ui/api/v1/events?limit=5&cursor="+page.Next, &page, auth)
	if len(page.Events) != 2 {
		t.Fatalf("second page %+v", page)
	}
	h.getJSON("/ui/api/v1/events?window=1h&since="+time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), &page, auth)
	if len(page.Events) != 3 {
		t.Fatalf("time filter %+v", page)
	}
	for _, bad := range []string{"status=bogus", "cursor=abc", "since=yesterday", "limit=-4", "window=forever"} {
		if w := h.do(http.MethodGet, "/ui/api/v1/events?"+bad, auth); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}

	var d struct {
		history.Detail
		Quarantine *struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"quarantine"`
	}
	h.getJSON("/ui/api/v1/events/"+held, &d, auth)
	if d.Status != history.StatusHeld || d.Rule != "hidden-content" || len(d.Stages) != 1 || !d.ContentStored {
		t.Fatalf("detail %+v", d.Event)
	}
	if !strings.Contains(string(d.Envelope), `"hello`) || strings.Contains(string(d.Envelope), "push to main") {
		t.Fatal("detail should carry the sanitized envelope, not the hidden comment")
	}
	if d.Quarantine == nil || d.Quarantine.Status != "held" {
		t.Fatalf("quarantine state missing: %+v", d.Quarantine)
	}
	if w := h.do(http.MethodGet, "/ui/api/v1/events/env_nope", auth); w.Code != http.StatusNotFound {
		t.Fatalf("unknown event: %d", w.Code)
	}

	var facets history.Facets
	h.getJSON("/ui/api/v1/facets", &facets, auth)
	if strings.Join(facets.Sources, ",") != "github" || len(facets.Statuses) == 0 {
		t.Fatalf("facets %+v", facets)
	}
}

func TestStoreContentOffKeepsTextOutOfTheAPI(t *testing.T) {
	h := newHarness(t, true, false)
	body := issue(1, "very private words", "OWNER")
	id := h.send(body, sign(body))
	w := h.do(http.MethodGet, "/ui/api/v1/events/"+id, withToken(adminToken))
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	if strings.Contains(w.Body.String(), "private words") || !strings.Contains(w.Body.String(), `"content_stored":false`) {
		t.Fatalf("content leaked or flag missing: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"issue.body"`) {
		t.Fatal("field metadata should still be there")
	}
}

func TestStats(t *testing.T) {
	h := newHarness(t, true, true)
	auth := withToken(adminToken)
	b1, b2 := issue(1, "a <!-- b -->", "NONE"), issue(2, "fine", "OWNER")
	h.send(b1, sign(b1))
	h.send(b2, sign(b2))
	h.send(b2, sign(b2)) // duplicate
	var s struct {
		history.Stats
		OutboxDepth int            `json:"outbox_depth"`
		Quarantine  map[string]int `json:"quarantine"`
	}
	h.getJSON("/ui/api/v1/stats?window=1h", &s, auth)
	if len(s.Buckets) != 60 || s.BucketSeconds != 60 || s.Received != 2 || s.Totals[history.StatusDuplicate] != 1 {
		t.Fatalf("stats %+v", s.Stats)
	}
	if s.OutboxDepth != 1 || s.Quarantine["held"] != 1 {
		t.Fatalf("outbox %d quarantine %v", s.OutboxDepth, s.Quarantine)
	}
	for _, win := range []string{"6h", "24h", "7d"} {
		h.getJSON("/ui/api/v1/stats?window="+win, &s, auth)
	}
	if w := h.do(http.MethodGet, "/ui/api/v1/stats?window=1y", auth); w.Code != http.StatusBadRequest {
		t.Fatalf("bad window: %d", w.Code)
	}
}

// The configuration view must never carry a secret: not webhook or
// delivery secrets, not the admin token, not detector headers, not
// credentials in URLs.
func TestConfigViewHasNoSecrets(t *testing.T) {
	h := newHarness(t, true, true)
	w := h.do(http.MethodGet, "/ui/api/v1/config", withToken(adminToken))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, secret := range []string{ghSecret, deliverySecret, adminToken, detectorToken, destSecret, "DEST", "pass-in-url", "query-secret", "Authorization", previousSecret, "OLD_HELPDESK_SECRET", "secret_env", "hooks.alerts.example", "alert-url", alertSecret, "ALERT_URL", "ALERT_SECRET"} {
		if strings.Contains(body, secret) {
			t.Errorf("config view contains %q", secret)
		}
	}
	for _, want := range []string{`"id":"github"`, `"hidden-content"`, `hidden_content`, `"octocat":"owner"`, `"phrases"`, `"X-Slack-Signature"`, `"A0CIBOT001":"external"`, `"T0HOME0001":"contributor"`, `"Linear-Signature"`, `"timestamp_field":"webhookTimestamp","tolerance":"1m"`, `"a11ce000-1111-4111-8111-111111111111":"member"`, `"0a0a0a0a-1111-4111-8111-111111111111":"contributor"`, `"own_app":["a9e47000-1111-4111-8111-111111111111"]`, `"4711":"member"`, `"agent_users":["4712"]`, `"X-Gitlab-Token"`, `http://127.0.0.1:1/events`, `"to":"owners"`, `"name":"owners"`, `http://127.0.0.1:2/`, `"own_secret":true`, `"X-Sig"`, `"rotating":true`, `"signed":false,"token_only":true`, `"scheme":"token"`, `"retention":"48h"`, `"name":"pager","format":"json"`} {
		if !strings.Contains(body, want) {
			t.Errorf("config view missing %s", want)
		}
	}
}

func TestQuarantineActions(t *testing.T) {
	h := newHarness(t, true, true)
	auth := withToken(adminToken)
	b1, b2 := issue(1, "a <!-- b -->", "NONE"), issue(2, "c <!-- d -->", "NONE")
	id1, id2 := h.send(b1, sign(b1)), h.send(b2, sign(b2))

	var list struct {
		Items []struct {
			EnvelopeID string `json:"envelope_id"`
			Status     string `json:"status"`
			Author     string `json:"author"`
			Trust      string `json:"trust"`
			Removals   int    `json:"removals"`
		} `json:"items"`
		Counts map[string]int `json:"counts"`
	}
	h.getJSON("/ui/api/v1/quarantine", &list, auth)
	if len(list.Items) != 2 || list.Items[0].Author != "mallory" || list.Items[0].Removals != 1 || list.Counts["held"] != 2 {
		t.Fatalf("list %+v", list)
	}

	if w := h.do(http.MethodPost, "/ui/api/v1/quarantine/"+id1+"/release", auth); w.Code != 200 {
		t.Fatalf("release: %d %s", w.Code, w.Body.String())
	}
	if w := h.do(http.MethodPost, "/ui/api/v1/quarantine/"+id1+"/release", auth); w.Code != http.StatusConflict {
		t.Fatalf("second release: %d", w.Code)
	}
	if w := h.do(http.MethodPost, "/ui/api/v1/quarantine/"+id2+"/drop", auth); w.Code != 200 {
		t.Fatalf("drop: %d", w.Code)
	}
	if w := h.do(http.MethodPost, "/ui/api/v1/quarantine/env_nope/drop", auth); w.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d", w.Code)
	}
	if w := h.do(http.MethodGet, "/ui/api/v1/quarantine/"+id1+"/release", auth); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET on a write route: %d", w.Code)
	}
	h.getJSON("/ui/api/v1/quarantine?status=all", &list, auth)
	if len(list.Items) != 2 {
		t.Fatalf("all %+v", list)
	}
	if w := h.do(http.MethodGet, "/ui/api/v1/quarantine?status=bogus", auth); w.Code != http.StatusBadRequest {
		t.Fatalf("bad status: %d", w.Code)
	}

	var d history.Detail
	h.getJSON("/ui/api/v1/events/"+id1, &d, auth)
	if d.Status != history.StatusReleased || !strings.Contains(d.StatusReason, "released by ui") {
		t.Fatalf("history not updated: %+v", d.Event)
	}
	if q, _ := h.st.GetQuarantine(context.Background(), id2); q.Status != store.StatusDropped {
		t.Fatalf("drop not stored: %s", q.Status)
	}
}

func TestExpiredEventIsShownWithoutItsText(t *testing.T) {
	h := newHarness(t, true, true)
	auth := withToken(adminToken)
	b := issue(1, "their words <!-- b -->", "NONE")
	id := h.send(b, sign(b))
	if _, err := h.st.DB().Exec(`UPDATE quarantine SET updated_at = ?`, time.Now().Add(-49*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if n, err := h.g.ExpireQuarantine(context.Background()); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	w := h.do(http.MethodGet, "/ui/api/v1/events/"+id, auth)
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, `"status":"expired"`) || !strings.Contains(body, `"stage":"expired"`) ||
		strings.Contains(body, "their words") || !strings.Contains(body, `"content_stored":false`) {
		t.Fatalf("%d %s", w.Code, body)
	}
	if w := h.do(http.MethodGet, "/ui/api/v1/quarantine?status=expired", auth); w.Code != 200 || !strings.Contains(w.Body.String(), id) || !strings.Contains(w.Body.String(), `"rule":"hidden-content"`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if w := h.do(http.MethodGet, "/ui/api/v1/events?status=expired", auth); w.Code != 200 || !strings.Contains(w.Body.String(), id) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if w := h.do(http.MethodPost, "/ui/api/v1/quarantine/"+id+"/release", auth); w.Code != http.StatusConflict {
		t.Fatalf("release after expiry: %d", w.Code)
	}
	// The admin API can still describe it.
	if w := h.do(http.MethodGet, "/admin/quarantine/"+id, auth); w.Code != 200 || !strings.Contains(w.Body.String(), `"envelope":null`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestStreamDeliversNewRecords(t *testing.T) {
	h := newHarness(t, true, true)
	srv := httptest.NewServer(h.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/ui/api/v1/stream", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	lines := bufio.NewReader(resp.Body)
	if l, _ := lines.ReadString('\n'); !strings.HasPrefix(l, "retry:") {
		t.Fatalf("first line %q", l)
	}
	body := issue(9, "streamed", "OWNER")
	id := h.send(body, sign(body))
	for {
		l, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended: %v", err)
		}
		if strings.HasPrefix(l, "data: ") && strings.Contains(l, id) {
			var e history.Event
			if err := json.Unmarshal([]byte(strings.TrimPrefix(l, "data: ")), &e); err != nil || e.Status != history.StatusPending {
				t.Fatalf("bad event %q: %v", l, err)
			}
			break
		}
	}
}

func TestStreamLimit(t *testing.T) {
	h := newHarness(t, false, true)
	srv := New(Options{Config: h.g.Config, Store: h.st, History: h.hist, Actions: h.g})
	srv.streams.Store(maxStreams)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/ui/api/v1/stream", nil)
	r.Host = "localhost"
	srv.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("%d", w.Code)
	}
}

func TestRootRedirectsAndAdminStillWorks(t *testing.T) {
	h := newHarness(t, true, true)
	if w := h.do(http.MethodGet, "/"); w.Code != http.StatusFound || w.Header().Get("Location") != "/ui/" {
		t.Fatalf("root: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := h.do(http.MethodGet, "/ui"); w.Code/100 != 3 || w.Header().Get("Location") != "/ui/" {
		t.Fatalf("/ui: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := h.do(http.MethodGet, "/healthz"); w.Code != 200 {
		t.Fatalf("healthz: %d", w.Code)
	}
	if w := h.do(http.MethodGet, "/metrics"); w.Code != 200 {
		t.Fatalf("metrics: %d", w.Code)
	}
	if w := h.do(http.MethodGet, "/admin/quarantine", withToken(adminToken)); w.Code != 200 {
		t.Fatalf("admin API: %d", w.Code)
	}
}

// The front end must never turn data into markup, load anything from
// another origin, or need 'unsafe-inline'.
func TestStaticFilesAreSafe(t *testing.T) {
	forbidden := []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'", `setAttribute("style"`, "javascript:", `fetch("http`, `fetch('http`, "fetch(`http", `from "http`, `from 'http`, `import("http`, `src="http`, `href="http`, "//cdn", "new WebSocket", "sendBeacon", "localStorage.setItem('gate.token", "document.cookie"}
	total := 0
	err := fs.WalkDir(staticFS, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(staticFS, path)
		if err != nil {
			return err
		}
		total += len(b)
		// The SVG namespace is a name, not a request.
		src := strings.ReplaceAll(string(b), "http://www.w3.org/2000/svg", "")
		if strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".html") {
			for _, f := range forbidden {
				if strings.Contains(src, f) {
					t.Errorf("%s contains %q", path, f)
				}
			}
		}
		if strings.HasSuffix(path, ".html") {
			if strings.Contains(src, "style=") || strings.Contains(src, "<style") || strings.Contains(src, "onload=") || strings.Contains(src, "onclick=") {
				t.Errorf("%s has inline style or handlers", path)
			}
			for _, tag := range strings.Split(src, "<script")[1:] {
				if !strings.Contains(strings.SplitN(tag, ">", 2)[0], "src=") {
					t.Errorf("%s has an inline script", path)
				}
			}
		}
		if strings.HasSuffix(path, ".css") && (strings.Contains(src, "@import") || strings.Contains(src, "url(http")) {
			t.Errorf("%s loads from elsewhere", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if total > 200*1024 {
		t.Fatalf("static files are %d bytes; budget is 200 KB", total)
	}
	t.Logf("static files: %d bytes", total)
}

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		72 * time.Hour: "72h", 5 * time.Minute: "5m", 90 * time.Minute: "1h30m",
		10 * time.Second: "10s", 1500 * time.Millisecond: "1.5s", time.Hour + time.Second: "1h0m1s",
	} {
		if got := shortDuration(d); got != want {
			t.Errorf("%v: got %q, want %q", d, got, want)
		}
	}
}

func TestLocalHost(t *testing.T) {
	for host, want := range map[string]bool{"localhost:1": true, "127.0.0.1": true, "[::1]:9": true, "::1": true, "127.1.2.3:80": true, "x.localhost": false, "0.0.0.0": false} {
		if localHost(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}
