package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
)

func b64(t testing.TB, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func schemeSource(scheme, header, prefix string, secrets ...[]byte) *config.Source {
	return &config.Source{Kind: config.KindGeneric, Secrets: secrets,
		Signature: config.Signature{Scheme: scheme, Header: header, Prefix: prefix, Tolerance: config.Duration(5 * time.Minute)}}
}

func headers(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

// Vector from TestWebhookSign in the Standard Webhooks reference library
// (github.com/standard-webhooks/standard-webhooks, libraries/go) and the
// same one in Svix's.
const (
	swKey  = "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	swID   = "msg_p5jXN8AQM9LWM0D4loKWxJek"
	swTS   = "1614265330"
	swBody = `{"test": 2432232314}`
	swSig  = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
)

func TestStandardWebhooksPublishedVector(t *testing.T) {
	v := ForSource(schemeSource(config.SchemeStandardWebhooks, "", "", b64(t, swKey)))
	at := time.Unix(1614265330, 0)
	for _, p := range []string{"webhook-", "svix-"} {
		r, err := v.Verify(headers(p+"id", swID, p+"timestamp", swTS, p+"signature", swSig), []byte(swBody), at)
		if err != nil || !r.Verified || r.DeliveryID != swID || r.Timestamp != swTS || r.Method != "" {
			t.Fatalf("%s: %+v %v", p, r, err)
		}
	}
}

func TestStandardWebhooksRejects(t *testing.T) {
	key := b64(t, swKey)
	v := ForSource(schemeSource(config.SchemeStandardWebhooks, "", "", key))
	at := time.Unix(1614265330, 0)
	signed := func(id, ts string) string {
		return "v1," + base64.StdEncoding.EncodeToString(sign(sha256.New, key, []byte(id+"."+ts+"."+swBody)))
	}
	many := strings.Repeat("v1,"+strings.Repeat("A", 43)+"= ", maxSignatures) + swSig
	cases := []struct {
		name string
		h    http.Header
		want error
	}{
		{"no signature", headers("webhook-id", swID, "webhook-timestamp", swTS), ErrMissingSignature},
		{"no id", headers("webhook-timestamp", swTS, "webhook-signature", swSig), ErrBadID},
		{"no timestamp", headers("webhook-id", swID, "webhook-signature", swSig), ErrMissingTimestamp},
		{"other id", headers("webhook-id", "msg_other", "webhook-timestamp", swTS, "webhook-signature", swSig), ErrBadSignature},
		{"id with the separator, correctly signed", headers("webhook-id", "msg.1", "webhook-timestamp", swTS, "webhook-signature", signed("msg.1", swTS)), ErrBadID},
		{"id too long", headers("webhook-id", strings.Repeat("a", 129), "webhook-timestamp", swTS, "webhook-signature", swSig), ErrBadID},
		{"signed timestamp with a plus", headers("webhook-id", swID, "webhook-timestamp", "+"+swTS, "webhook-signature", signed(swID, "+"+swTS)), ErrMissingTimestamp},
		{"milliseconds", headers("webhook-id", swID, "webhook-timestamp", swTS+"000", "webhook-signature", signed(swID, swTS+"000")), ErrMissingTimestamp},
		{"huge timestamp", headers("webhook-id", swID, "webhook-timestamp", strings.Repeat("9", 400), "webhook-signature", swSig), ErrMissingTimestamp},
		{"far future", headers("webhook-id", swID, "webhook-timestamp", "99999999999", "webhook-signature", signed(swID, "99999999999")), ErrStaleTimestamp},
		{"other version", headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-signature", strings.Replace(swSig, "v1", "v2", 1)), ErrBadSignature},
		{"asymmetric only", headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-signature", "v1a"+swSig[2:]+" v2a"+swSig[2:]), ErrBadSignature},
		{"too many", headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-signature", many), ErrTooManySignatures},
		{"too long", headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-signature", strings.Repeat("x ", maxHeaderBytes)+swSig), ErrTooManySignatures},
		{"two ids", headers("webhook-id", swID, "webhook-id", "x", "webhook-timestamp", swTS, "webhook-signature", swSig), ErrDuplicateHeader},
		{"two timestamps", headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-timestamp", swTS, "webhook-signature", swSig), ErrDuplicateHeader},
		{"two signatures", headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-signature", swSig, "webhook-signature", swSig), ErrDuplicateHeader},
		{"mixed header sets", headers("webhook-id", swID, "svix-id", swID, "svix-timestamp", swTS, "svix-signature", swSig), ErrMissingSignature},
	}
	for _, c := range cases {
		if r, err := v.Verify(c.h, []byte(swBody), at); !errors.Is(err, c.want) || r != (Result{}) {
			t.Errorf("%s: got %+v %v, want %v", c.name, r, err, c.want)
		}
	}
	ok := headers("webhook-id", swID, "webhook-timestamp", swTS, "webhook-signature", ",,, v1,not,base64  v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= v2a,xyz "+swSig)
	if _, err := v.Verify(ok, []byte(swBody), at); err != nil {
		t.Errorf("a valid entry among others: %v", err)
	}
	for _, d := range []time.Duration{6 * time.Minute, -6 * time.Minute} {
		if _, err := v.Verify(ok, []byte(swBody), at.Add(d)); err != ErrStaleTimestamp {
			t.Errorf("clock %s off: %v", d, err)
		}
	}
}

// stripeHeader signs as Stripe's docs describe: hex HMAC-SHA256 over
// "<t>.<body>" keyed with the whole secret, whsec_ prefix included.
func stripeHeader(secret, ts, body string) string {
	return "t=" + ts + ",v1=" + hex.EncodeToString(sign(sha256.New, []byte(secret), []byte(ts+"."+body)))
}

func TestStripe(t *testing.T) {
	const secret, body = "whsec_test_secret", `{"id":"evt_test_webhook","object":"event"}`
	ts := strconv.FormatInt(now.Unix(), 10)
	good := stripeHeader(secret, ts, body)
	mac := strings.TrimPrefix(good, "t="+ts+",v1=")
	zero := strings.Repeat("0", 64)
	v := ForSource(schemeSource(config.SchemeStripe, "", "", []byte(secret)))
	cases := []struct {
		name string
		h    []string
		want error
	}{
		{"valid", []string{good}, nil},
		{"rolled secret, two v1", []string{"t=" + ts + ",v1=" + zero + ",v1=" + mac}, nil},
		{"debug entries, spaces, any order", []string{"v0=" + zero + ", v1=" + mac + ", secret=whsec_***PzVt, destination=we_1, payload=a25aefc6, t=" + ts}, nil},
		{"unreadable v1 ignored", []string{good + ",v1=bad_signature"}, nil},
		{"v0 only", []string{"t=" + ts + ",v0=" + mac}, ErrBadSignature},
		{"wrong", []string{"t=" + ts + ",v1=" + zero}, ErrBadSignature},
		{"no v1", []string{"t=" + ts}, ErrBadSignature},
		{"truncated", []string{"t=" + ts + ",v1=" + mac[:62]}, ErrBadSignature},
		{"missing", nil, ErrMissingSignature},
		{"not key=value", []string{"v1,t=1"}, ErrMalformedHeader},
		{"two timestamps", []string{"t=1," + good}, ErrMalformedHeader},
		{"empty timestamp", []string{"t=,v1=" + mac}, ErrMissingTimestamp},
		{"no timestamp", []string{"v1=" + mac}, ErrMissingTimestamp},
		{"negative", []string{stripeHeader(secret, "-1", body)}, ErrMissingTimestamp},
		{"stale", []string{stripeHeader(secret, "1700000000", body)}, ErrStaleTimestamp},
		{"huge", []string{stripeHeader(secret, "9223372036854775807", body)}, ErrMissingTimestamp},
		{"header twice", []string{good, good}, ErrDuplicateHeader},
		{"too many", []string{"t=" + ts + strings.Repeat(",v1="+zero, maxSignatures) + ",v1=" + mac}, ErrTooManySignatures},
		{"too long", []string{strings.Repeat("a=b,", maxHeaderBytes) + good}, ErrTooManySignatures},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, x := range c.h {
			h.Add("Stripe-Signature", x)
		}
		r, err := v.Verify(h, []byte(body), now)
		if !errors.Is(err, c.want) || r.Verified != (c.want == nil) {
			t.Errorf("%s: got %+v %v, want %v", c.name, r, err, c.want)
		}
	}
	if _, err := v.Verify(headers("Stripe-Signature", good), []byte(body+" "), now); err != ErrBadSignature {
		t.Errorf("changed body: %v", err)
	}
}

func TestToken(t *testing.T) {
	v := ForSource(schemeSource(config.SchemeToken, "X-Token", "", []byte("new-token"), []byte("old")))
	for _, tok := range []string{"new-token", "old"} {
		r, err := v.Verify(headers("X-Token", tok), []byte("any body"), now)
		if err != nil || r.Verified || r.Method != MethodToken {
			t.Fatalf("%s: %+v %v; a token is accepted but never counts as a verified signature", tok, r, err)
		}
	}
	for _, tok := range []string{"new-toke", "new-tokenx", "New-Token", "x"} {
		if _, err := v.Verify(headers("X-Token", tok), nil, now); err != ErrBadToken {
			t.Errorf("%q: %v", tok, err)
		}
	}
	if _, err := v.Verify(http.Header{}, nil, now); err != ErrMissingToken {
		t.Error(err)
	}
	if _, err := v.Verify(headers("X-Token", "x", "X-Token", "old"), nil, now); err != ErrDuplicateHeader {
		t.Error(err)
	}
	b := ForSource(schemeSource(config.SchemeToken, "Authorization", "Bearer ", []byte("tok")))
	if _, err := b.Verify(headers("Authorization", "Bearer tok"), nil, now); err != nil {
		t.Error(err)
	}
	if _, err := b.Verify(headers("Authorization", "tok"), nil, now); err != ErrBadToken {
		t.Errorf("the prefix is required: %v", err)
	}
}

func TestHMACBoundsCandidates(t *testing.T) {
	v := &HMAC{Header: "S", Encoding: "hex", Algorithm: "sha256", Secrets: [][]byte{[]byte("k")}}
	good := hex.EncodeToString(sign(sha256.New, []byte("k"), []byte("b")))
	if _, err := v.Verify(headers("S", strings.Repeat("ab,", maxSignatures-1)+good), []byte("b"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(headers("S", strings.Repeat("ab,", maxSignatures)+good), []byte("b"), now); err != ErrTooManySignatures {
		t.Fatal(err)
	}
}

func TestSignRequestRoundTripAndRotation(t *testing.T) {
	cur, old := []byte("current-secret"), []byte("previous-secret")
	src := map[string]func(s ...[]byte) *config.Source{
		"github":   func(s ...[]byte) *config.Source { return &config.Source{Kind: config.KindGitHub, Secrets: s} },
		"standard": func(s ...[]byte) *config.Source { return schemeSource(config.SchemeStandardWebhooks, "", "", s...) },
		"stripe":   func(s ...[]byte) *config.Source { return schemeSource(config.SchemeStripe, "", "", s...) },
		"token":    func(s ...[]byte) *config.Source { return schemeSource(config.SchemeToken, "X-T", "Bearer ", s...) },
		"hmac": func(s ...[]byte) *config.Source {
			c := schemeSource("", "X-S", "v1=", s...)
			c.Signature.TimestampHeader, c.Signature.SignedPayload = "X-Ts", "{timestamp}.{body}"
			return c
		},
	}
	for name, mk := range src {
		both := ForSource(mk(cur, old))
		for _, secret := range [][]byte{cur, old} {
			h := http.Header{}
			ForSource(mk(secret)).(Signer).SignRequest(h, []byte("body"), "msg_1", now)
			if _, err := both.Verify(h, []byte("body"), now); err != nil {
				t.Errorf("%s with %s: %v", name, secret, err)
			}
		}
		h := http.Header{}
		ForSource(mk([]byte("retired"))).(Signer).SignRequest(h, []byte("body"), "msg_1", now)
		if _, err := both.Verify(h, []byte("body"), now); err == nil {
			t.Errorf("%s: a retired secret still verifies", name)
		}
	}
}

func FuzzSignatureHeaders(f *testing.F) {
	const secret, body = "k", `{"a":1}`
	ts := strconv.FormatInt(now.Unix(), 10)
	mac := sign(sha256.New, []byte(secret), []byte(ts+"."+body))
	f.Add(stripeHeader(secret, ts, body))
	f.Add("t=" + ts + ",v1=00,v0=ff,secret=x")
	f.Add("t=1,t=2,v1=")
	f.Add("v1," + base64.StdEncoding.EncodeToString(mac) + " v2a,AAAA")
	f.Add(",,= v1,, v1,not,base64")
	f.Add(strings.Repeat("v1=", 5000))
	stripe := ForSource(schemeSource(config.SchemeStripe, "", "", []byte(secret)))
	f.Fuzz(func(t *testing.T, raw string) {
		check := func(sigs [][]byte) {
			if len(sigs) > maxSignatures {
				t.Fatalf("%d candidates", len(sigs))
			}
			for _, s := range sigs {
				if len(s) != sha256.Size {
					t.Fatalf("candidate of %d bytes", len(s))
				}
			}
		}
		gotTS, sigs, err := parseStripeHeader(raw)
		if err != nil && (gotTS != "" || sigs != nil) {
			t.Fatal("values returned with an error")
		}
		check(sigs)
		if err == nil {
			if n, perr := strconv.ParseInt(gotTS, 10, 64); perr != nil || strconv.FormatInt(n, 10) != gotTS {
				t.Fatalf("timestamp %q is not canonical", gotTS)
			}
		}
		std, err := parseStandardSignatures(raw)
		if err != nil && std != nil {
			t.Fatal("values returned with an error")
		}
		check(std)
		// Nothing verifies unless it carries the right MAC.
		if _, err := stripe.Verify(http.Header{"Stripe-Signature": {raw}}, []byte(body), now); err == nil {
			ts, _, _ := parseStripeHeader(raw)
			want := hex.EncodeToString(sign(sha256.New, []byte(secret), []byte(ts+"."+body)))
			if !strings.Contains(strings.ToLower(raw), want) {
				t.Fatalf("verified without the right signature: %q", raw)
			}
		}
	})
}

// The test values Atlassian publishes for X-Hub-Signature, checked with the
// settings docs/config.md gives for Jira.
func TestJiraPublishedVector(t *testing.T) {
	v := ForSource(&config.Source{Kind: config.KindGeneric, Secrets: [][]byte{[]byte("It's a Secret to Everybody")},
		Signature: config.Signature{Header: "X-Hub-Signature", Prefix: "sha256="}})
	h := headers("X-Hub-Signature", "sha256=a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9")
	if _, err := v.Verify(h, []byte("Hello World!"), now); err != nil {
		t.Fatal(err)
	}
}
