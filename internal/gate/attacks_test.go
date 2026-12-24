package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/deliver"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

// attackCase is one fixture in testdata/attacks/cases. See
// testdata/attacks/README.md for the format.
type attackCase struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Pattern     string          `json:"pattern"`
	Source      string          `json:"source"` // "" = github, or "slack", "linear" or "gitlab"
	Event       string          `json:"event"`
	Payload     json.RawMessage `json:"payload"`
	Raw         string          `json:"raw"`
	PadBodyTo   int             `json:"pad_body_to"`
	Signature   string          `json:"signature"` // "" = valid, "tampered" = signed then altered, "token" = GitLab's secret token only
	Replay      bool            `json:"replay"`
	Expect      struct {
		Status           int                          `json:"status"`
		Action           string                       `json:"action"`
		Rule             string                       `json:"rule"`
		Reason           string                       `json:"reason"`
		ReplayStatus     string                       `json:"replay_status"`
		Modifications    map[string][]string          `json:"modifications"`
		Fields           map[string]map[string]string `json:"fields"`
		Absent           []string                     `json:"absent"`
		StructuralAbsent []string                     `json:"structural_absent"`
	} `json:"expect"`
}

const corpusDir = "../../testdata/attacks"

func loadCorpus(t *testing.T) []attackCase {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(corpusDir, "cases", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no attack fixtures: %v", err)
	}
	sort.Strings(files)
	var out []attackCase
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var c attackCase
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.Name+".json" != filepath.Base(f) || c.Description == "" || c.Pattern == "" || c.Expect.Status == 0 {
			t.Fatalf("%s: name must match the file, and description, pattern and expect.status are required", f)
		}
		out = append(out, c)
	}
	return out
}

func (c attackCase) body(t *testing.T) []byte {
	if c.Raw != "" {
		return []byte(c.Raw)
	}
	if c.PadBodyTo == 0 {
		return c.Payload
	}
	var m map[string]any
	if err := json.Unmarshal(c.Payload, &m); err != nil {
		t.Fatal(err)
	}
	m["issue"].(map[string]any)["body"] = strings.Repeat("A", c.PadBodyTo)
	b, _ := json.Marshal(m)
	return b
}

const corpusWebhookSecret = "corpus-webhook-secret"
const corpusDeliverySecret = "corpus-delivery-secret"

// TestAttackCorpus is the phase 8 exit check: every fixture, sent over HTTP
// to the shipped starter policy, produces its expected decision and
// envelope. Delivered envelopes are checked as the agent receives them.
func TestAttackCorpus(t *testing.T) {
	var mu sync.Mutex
	received := map[string]*envelope.Envelope{}
	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if err := envelope.Verify(b, r.Header.Get(envelope.SignatureHeader), time.Now(), time.Minute, []byte(corpusDeliverySecret)); err != nil {
			t.Errorf("agent: %v", err)
			w.WriteHeader(401)
			return
		}
		e, err := envelope.Decode(b)
		if err != nil {
			t.Errorf("agent: envelope does not match the schema: %v", err)
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		received[e.EnvelopeID] = e
		mu.Unlock()
	}))
	defer agentSrv.Close()

	raw, err := os.ReadFile(filepath.Join(corpusDir, "gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "gate.db")
	yaml := strings.NewReplacer("http://localhost:3000/events", agentSrv.URL, "path: gate.db", "path: "+dbPath).Replace(string(raw))
	env := map[string]string{"GITHUB_WEBHOOK_SECRET": corpusWebhookSecret, "SLACK_SIGNING_SECRET": corpusWebhookSecret, "LINEAR_WEBHOOK_SECRET": corpusWebhookSecret, "GITLAB_SIGNING_TOKEN": glSigning, "GATE_DELIVERY_SECRET": corpusDeliverySecret}
	cfg, err := config.Parse([]byte(yaml), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var auditBuf bytes.Buffer
	g, err := New(cfg, st, Options{Audit: audit.New(false, &lockedWriter{w: &auditBuf})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g.Handler())
	defer srv.Close()
	d := &deliver.Deliverer{Store: st, Settings: func() deliver.Settings { return deliver.Settings{Keys: cfg.Deliver.Keys, MaxAttempts: 1} }, Audit: audit.New(false)}

	for _, c := range loadCorpus(t) {
		t.Run(c.Name, func(t *testing.T) {
			body := c.body(t)
			attempt := 0
			post := func(delivery string) (int, map[string]string) {
				sent := body
				sig := ghSignWith(corpusWebhookSecret, body)
				if c.Signature == "tampered" {
					sent = bytes.Replace(body, []byte(`"author_association": "OWNER"`), []byte(`"author_association": "NONE"`), 1)
					sent = bytes.Replace(sent, []byte(`"author_association":"OWNER"`), []byte(`"author_association":"MEMBER"`), 1)
					if bytes.Equal(sent, body) {
						sent = append(append([]byte{}, body...), ' ')
					}
				}
				headers := map[string]string{"X-GitHub-Event": c.Event, "X-GitHub-Delivery": delivery, "X-Hub-Signature-256": sig}
				source := "github"
				if c.Source == "slack" {
					source = "slack"
					headers = slackHeaders(corpusWebhookSecret, body, time.Now().Add(time.Duration(attempt)*time.Second))
				}
				if c.Source == "gitlab" {
					source = "gitlab"
					headers = gitlabHeaders(glKey, "corpus-"+c.Name, body, time.Now().Add(time.Duration(attempt)*time.Second))
					if c.Signature == "token" {
						delete(headers, "webhook-signature")
					}
				}
				if c.Source == "linear" {
					source = "linear"
					sent, headers = linearRequest(corpusWebhookSecret, body, delivery, time.Now().Add(time.Duration(attempt)*time.Second))
					if c.Signature == "tampered" {
						sent = append(sent, ' ')
					}
				}
				attempt++
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/in/"+source, bytes.NewReader(sent))
				req.Header.Set("Content-Type", "application/json")
				for k, v := range headers {
					req.Header.Set(k, v)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				var out map[string]string
				_ = json.NewDecoder(resp.Body).Decode(&out)
				return resp.StatusCode, out
			}

			auditBefore := strings.Count(auditBuf.String(), "\n")
			status, out := post("corpus-" + c.Name)
			if status != c.Expect.Status {
				t.Fatalf("status %d, want %d (%v)", status, c.Expect.Status, out)
			}
			if strings.Count(auditBuf.String(), "\n") == auditBefore {
				t.Fatal("no audit record")
			}
			if status != http.StatusAccepted && status != http.StatusOK {
				if c.Expect.Reason != "" && !strings.Contains(out["error"], strings.Fields(c.Expect.Reason)[0]) {
					t.Errorf("error %q, want it to mention %q", out["error"], c.Expect.Reason)
				}
				return
			}
			if c.Replay {
				if _, again := post("corpus-replay-" + c.Name); again["status"] != c.Expect.ReplayStatus {
					t.Fatalf("replay: %v, want %s", again, c.Expect.ReplayStatus)
				}
			}

			id := out["id"]
			var e *envelope.Envelope
			switch c.Expect.Action {
			case "deliver":
				if _, err := d.RunOnce(context.Background()); err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				e = received[id]
				mu.Unlock()
				if e == nil {
					t.Fatalf("envelope %s did not reach the agent", id)
				}
			case "quarantine":
				q, err := st.GetQuarantine(context.Background(), id)
				if err != nil {
					t.Fatalf("not in quarantine: %v", err)
				}
				e, err = envelope.Decode(q.Envelope)
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatalf("unsupported expected action %q", c.Expect.Action)
			}
			checkEnvelope(t, c, e)
		})
	}

	// The corpus must exercise every expected outcome the roadmap names.
	got := map[string]bool{}
	for _, c := range loadCorpus(t) {
		got[c.Expect.Action] = true
		got[http.StatusText(c.Expect.Status)] = true
	}
	for _, want := range []string{"deliver", "quarantine", "Unauthorized", "Request Entity Too Large", "Bad Request"} {
		if !got[want] {
			t.Errorf("no fixture expects %s", want)
		}
	}
}

func checkEnvelope(t *testing.T, c attackCase, e *envelope.Envelope) {
	t.Helper()
	if string(e.Policy.Action) != c.Expect.Action || e.Policy.Rule != c.Expect.Rule {
		t.Errorf("decision %s by %q, want %s by %q", e.Policy.Action, e.Policy.Rule, c.Expect.Action, c.Expect.Rule)
	}
	if !e.Source.Verified {
		t.Error("source not verified")
	}
	all, _ := json.Marshal(e)
	for _, s := range c.Expect.Absent {
		if bytes.Contains(all, []byte(s)) {
			t.Errorf("envelope contains %q", s)
		}
	}
	structural, _ := json.Marshal(e.Event.Structural)
	for _, s := range c.Expect.StructuralAbsent {
		if bytes.Contains(structural, []byte(s)) {
			t.Errorf("authored text %q leaked into structural values", s)
		}
	}
	fields := map[string]envelope.Field{}
	for _, f := range e.Untrusted {
		fields[f.Name] = f
	}
	for name, kinds := range c.Expect.Modifications {
		f, ok := fields[name]
		if !ok {
			t.Errorf("no untrusted field %s", name)
			continue
		}
		have := map[string]bool{}
		for _, m := range f.Modifications {
			have[m.Kind] = m.Count > 0
		}
		for _, k := range kinds {
			if !have[k] {
				t.Errorf("%s: modification %s not reported (have %v)", name, k, f.Modifications)
			}
		}
	}
	for name, want := range c.Expect.Fields {
		f, ok := fields[name]
		if !ok {
			t.Errorf("no untrusted field %s", name)
			continue
		}
		if v, ok := want["trust"]; ok && string(f.Author.Trust) != v {
			t.Errorf("%s: trust %s, want %s", name, f.Author.Trust, v)
		}
		if v, ok := want["text"]; ok && f.Text != v {
			t.Errorf("%s: text %q, want %q", name, f.Text, v)
		}
		if v, ok := want["contains"]; ok && !strings.Contains(f.Text, v) {
			t.Errorf("%s: text %q does not contain %q", name, f.Text, v)
		}
	}
}
