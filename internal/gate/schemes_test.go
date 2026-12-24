package gate

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/auth"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

const schemeConfig = `
deliver: {url: "http://127.0.0.1:1", secret_env: OUT}
sources:
  - {id: std, kind: generic, secret_env: WH, event_type: {path: type}, signature: {scheme: standard-webhooks}}
  - {id: stripe, kind: generic, secret_env: GH, delivery_id: {path: id}, signature: {scheme: stripe}}
  - {id: tok, kind: generic, secret_env: GH, signature: {scheme: token, header: X-Token}}
policy:
  default: quarantine
  rules:
    - {name: token, when: 'source.auth == "token" && !source.verified', action: drop}
    - {name: signed, when: 'source.verified && source.auth == ""', action: deliver}
`

func newSchemeHarness(t *testing.T) (*harness, func(source, body, id string, at time.Time) (int, string)) {
	h := newHarness(t, "")
	env := map[string]string{"GH": ghSecret, "OUT": deliverySecret, "WH": "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}
	cfg, err := config.Parse([]byte(schemeConfig), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, h.st, Options{Audit: h.g.audit, Now: func() time.Time { return h.now }})
	if err != nil {
		t.Fatal(err)
	}
	h.g = g
	return h, func(source, body, id string, at time.Time) (int, string) {
		hd := http.Header{}
		auth.ForSource(cfg.SourceByID(source)).(auth.Signer).SignRequest(hd, []byte(body), id, at)
		out := g.Process(t.Context(), Input{SourceID: source, Header: hd, Body: []byte(body)})
		return out.Status, out.Stage
	}
}

func TestStandardWebhooksSignedIDIsTheDeliveryID(t *testing.T) {
	h, send := newSchemeHarness(t)
	const body = `{"type":"response.completed"}`
	if st, stage := send("std", body, "msg_1", h.now); st != 202 || stage != "decided" {
		t.Fatal(st, stage)
	}
	if r := h.lastRecord(); r.DeliveryID != "msg_1" || r.Rule != "signed" || !*r.Verified {
		t.Fatalf("%+v", r)
	}
	// The sender's retry: same id, new timestamp and signature.
	if _, stage := send("std", body, "msg_1", h.now.Add(time.Minute)); stage != "duplicate" {
		t.Fatal("retry not recognised:", stage)
	}
	// Another event with the same body in the same second is not a replay:
	// its signed id says so.
	if _, stage := send("std", body, "msg_2", h.now); stage != "decided" {
		t.Fatal(stage)
	}
}

func TestStripeRetryIsADuplicate(t *testing.T) {
	h, send := newSchemeHarness(t)
	const body = `{"id":"evt_1","type":"charge.succeeded"}`
	if _, stage := send("stripe", body, "", h.now); stage != "decided" {
		t.Fatal(stage)
	}
	if _, stage := send("stripe", body, "", h.now.Add(time.Minute)); stage != "duplicate" {
		t.Fatal(stage)
	}
	if st, _ := send("stripe", body, "", h.now.Add(-time.Hour)); st != 401 {
		t.Fatal(st)
	}
}

func TestTokenIsNeverVerified(t *testing.T) {
	h, send := newSchemeHarness(t)
	if st, _ := send("tok", `{"a":"1"}`, "", h.now); st != 202 {
		t.Fatal(st)
	}
	if r := h.lastRecord(); *r.Verified || r.Auth != "token" || r.Rule != "token" {
		t.Fatalf("%+v", r)
	}
	// gate test must decide as the live gate would.
	out := h.g.Process(t.Context(), Input{SourceID: "tok", Header: http.Header{}, Body: []byte(`{"a":"2"}`), SkipVerify: true, DryRun: true})
	if s := out.Envelope.Source; s.Verified || s.Auth != "token" || out.Envelope.Policy.Rule != "token" {
		t.Fatalf("%+v", out.Envelope)
	}
	st := h.g.Process(t.Context(), Input{SourceID: "tok", Header: http.Header{"X-Token": {"wrong-guess"}}, Body: []byte(`{}`)}).Status
	if st != 401 || strings.Contains(h.audit.String(), ghSecret) || strings.Contains(h.audit.String(), "wrong-guess") {
		t.Fatal("tokens must be refused and never logged")
	}
}
