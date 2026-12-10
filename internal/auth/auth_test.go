package auth

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
)

func sign(fn func() hash.Hash, key, payload []byte) []byte {
	m := hmac.New(fn, key)
	m.Write(payload)
	return m.Sum(nil)
}

var now = time.Unix(1_800_000_000, 0)

func TestGitHubVerifier(t *testing.T) {
	src := &config.Source{Kind: config.KindGitHub, Secrets: [][]byte{[]byte("It's a Secret to Everybody")}}
	v := ForSource(src)
	body := []byte("Hello, World!")
	// Test vector from GitHub's webhook documentation.
	h := http.Header{}
	h.Set("X-Hub-Signature-256", "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")
	r, err := v.Verify(h, body, now)
	if err != nil || !r.Verified {
		t.Fatalf("GitHub documentation test vector rejected: %v", err)
	}
	h.Set("X-Hub-Signature-256", "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e18")
	if _, err := v.Verify(h, body, now); err != ErrBadSignature {
		t.Fatalf("got %v", err)
	}
	if _, err := v.Verify(http.Header{}, body, now); err != ErrMissingSignature {
		t.Fatalf("got %v", err)
	}
	h.Set("X-Hub-Signature-256", "sha256=zz")
	if _, err := v.Verify(h, body, now); err != ErrBadSignature {
		t.Fatalf("non-hex should be a mismatch, got %v", err)
	}
}

func TestGenericWithTimestamp(t *testing.T) {
	key := []byte("k")
	src := &config.Source{Kind: config.KindGeneric, Secrets: [][]byte{key}, Signature: config.Signature{
		Header: "X-Sig", Prefix: "v1=", Encoding: "base64", Algorithm: "sha256",
		TimestampHeader: "X-Ts", SignedPayload: "v0:{timestamp}:{body}", Tolerance: config.Duration(5 * time.Minute),
	}}
	v := ForSource(src)
	body := []byte(`{"x":1}`)
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := base64.StdEncoding.EncodeToString(sign(sha256.New, key, []byte("v0:"+ts+":"+string(body))))
	h := http.Header{}
	h.Set("X-Sig", "v1="+sig)
	h.Set("X-Ts", ts)

	r, err := v.Verify(h, body, now.Add(time.Minute))
	if err != nil || !r.Verified || r.Timestamp != ts {
		t.Fatalf("valid request rejected: %v %+v", err, r)
	}
	if _, err := v.Verify(h, body, now.Add(6*time.Minute)); err != ErrStaleTimestamp {
		t.Fatalf("stale: got %v", err)
	}
	if _, err := v.Verify(h, []byte(`{"x":2}`), now); err != ErrBadSignature {
		t.Fatalf("tampered: got %v", err)
	}
	h2 := h.Clone()
	h2.Set("X-Ts", strconv.FormatInt(now.Unix()+1, 10))
	if _, err := v.Verify(h2, body, now); err != ErrBadSignature {
		t.Fatalf("changed timestamp must break the signature: got %v", err)
	}
	h2.Del("X-Ts")
	if _, err := v.Verify(h2, body, now); err != ErrMissingTimestamp {
		t.Fatalf("missing ts: got %v", err)
	}
	h2.Set("X-Ts", "yesterday")
	if _, err := v.Verify(h2, body, now); err != ErrMissingTimestamp {
		t.Fatalf("bad ts: got %v", err)
	}
}

func TestTimestampFormats(t *testing.T) {
	for _, s := range []string{"1800000000", "1800000000000", "2027-01-15T08:00:00Z"} {
		if _, err := parseTimestamp(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	ms, _ := parseTimestamp("1800000000123")
	if ms.Unix() != 1_800_000_000 {
		t.Fatal("milliseconds misread")
	}
}

func TestAlgorithmsAndEncodings(t *testing.T) {
	key, body := []byte("key"), []byte("body")
	cases := []struct {
		alg string
		fn  func() hash.Hash
		enc string
		out func([]byte) string
	}{
		{"sha1", sha1.New, "hex", hex.EncodeToString},
		{"sha512", sha512.New, "hex", func(b []byte) string { return hex.EncodeToString(b) }},
		{"sha256", sha256.New, "base64", base64.RawURLEncoding.EncodeToString},
		{"sha256", sha256.New, "hex", func(b []byte) string { return "BAD," + hex.EncodeToString(b) }},
	}
	for _, c := range cases {
		v := &HMAC{Header: "S", Encoding: c.enc, Algorithm: c.alg, Secrets: [][]byte{key}}
		h := http.Header{}
		h.Set("S", c.out(sign(c.fn, key, body)))
		if _, err := v.Verify(h, body, now); err != nil {
			t.Errorf("%s/%s: %v", c.alg, c.enc, err)
		}
	}
}

func TestMultipleSecrets(t *testing.T) {
	v := &HMAC{Header: "S", Encoding: "hex", Algorithm: "sha256", Secrets: [][]byte{[]byte("new"), []byte("old")}}
	h := http.Header{}
	h.Set("S", hex.EncodeToString(sign(sha256.New, []byte("old"), []byte("b"))))
	if _, err := v.Verify(h, []byte("b"), now); err != nil {
		t.Fatal("second secret should verify")
	}
}

func TestUnsigned(t *testing.T) {
	v := ForSource(&config.Source{Kind: config.KindGeneric})
	r, err := v.Verify(http.Header{}, nil, now)
	if err != nil || r.Verified {
		t.Fatal("unsigned sources pass but are marked unverified")
	}
}

func TestSignRoundTrip(t *testing.T) {
	for _, enc := range []string{"hex", "base64"} {
		v := &HMAC{Header: "S", Prefix: "v1=", Encoding: enc, Algorithm: "sha512", TimestampHeader: "T",
			SignedPayload: "{timestamp}:{body}", Tolerance: time.Minute, Secrets: [][]byte{[]byte("k")}}
		ts := strconv.FormatInt(now.Unix(), 10)
		h := http.Header{}
		h.Set("S", v.Sign([]byte("b"), ts))
		h.Set("T", ts)
		if _, err := v.Verify(h, []byte("b"), now); err != nil {
			t.Fatalf("%s: %v", enc, err)
		}
	}
}
