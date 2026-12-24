// Package auth verifies that a webhook came from the configured sender.
package auth

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // some providers still sign with HMAC-SHA1; it is an operator choice.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
)

// Errors returned by Verify. All of them mean "do not process this request".
var (
	ErrMissingSignature = errors.New("signature header missing")
	ErrBadSignature     = errors.New("signature does not match")
	ErrMissingTimestamp = errors.New("timestamp header missing or invalid")
	ErrStaleTimestamp   = errors.New("timestamp outside tolerance")
)

// Result is what a successful verification established.
type Result struct {
	// Verified means a signature over the body matched. It is false for
	// sources configured with insecure_allow_unsigned or scheme: token.
	Verified bool
	// Method is MethodToken when a shared token was accepted instead of a
	// signature, and empty otherwise.
	Method string
	// Timestamp is the sender's signed timestamp, when the scheme has one.
	Timestamp string
	// DeliveryID is the sender's signed message id, when the scheme has one.
	DeliveryID string
	// Content is the signed content that identifies the event, when that is
	// not the whole body because the sending time is part of it.
	Content string
}

// Verifier checks one request against a source's signing scheme.
type Verifier interface {
	Verify(h http.Header, body []byte, now time.Time) (Result, error)
}

// ForSource builds the verifier a source's config describes.
func ForSource(src *config.Source) Verifier {
	if len(src.Secrets) == 0 {
		return unsigned{}
	}
	if src.Kind == config.KindGitHub {
		return &HMAC{
			Header:        "X-Hub-Signature-256",
			Prefix:        "sha256=",
			Encoding:      "hex",
			Algorithm:     "sha256",
			SignedPayload: "{body}",
			Secrets:       src.Secrets,
		}
	}
	if src.Kind == config.KindSlack {
		// https://docs.slack.dev/authentication/verifying-requests-from-slack
		return &HMAC{
			Header:          "X-Slack-Signature",
			Prefix:          "v0=",
			Encoding:        "hex",
			Algorithm:       "sha256",
			TimestampHeader: "X-Slack-Request-Timestamp",
			SignedPayload:   "v0:{timestamp}:{body}",
			Tolerance:       5 * time.Minute,
			Secrets:         src.Secrets,
		}
	}
	if src.Kind == config.KindLinear {
		return &Linear{Tolerance: src.Linear.Tolerance.D(), Secrets: src.Secrets}
	}
	s := src.Signature
	switch s.Scheme {
	case config.SchemeStandardWebhooks:
		return &StandardWebhooks{Tolerance: s.Tolerance.D(), Secrets: src.Secrets}
	case config.SchemeStripe:
		return &Stripe{Tolerance: s.Tolerance.D(), Secrets: src.Secrets}
	case config.SchemeToken:
		return NewToken(s.Header, s.Prefix, src.Secrets)
	}
	return &HMAC{
		Header:          s.Header,
		Prefix:          s.Prefix,
		Encoding:        s.Encoding,
		Algorithm:       s.Algorithm,
		TimestampHeader: s.TimestampHeader,
		SignedPayload:   s.SignedPayload,
		Tolerance:       s.Tolerance.D(),
		Secrets:         src.Secrets,
	}
}

type unsigned struct{}

func (unsigned) Verify(http.Header, []byte, time.Time) (Result, error) {
	return Result{Verified: false}, nil
}

// HMAC verifies an HMAC signature carried in a header.
type HMAC struct {
	Header          string
	Prefix          string
	Encoding        string // hex or base64
	Algorithm       string // sha256, sha512 or sha1
	TimestampHeader string
	SignedPayload   string // template with {body} and optionally {timestamp}
	Tolerance       time.Duration
	Secrets         [][]byte
}

// Verify implements Verifier.
func (v *HMAC) Verify(h http.Header, body []byte, now time.Time) (Result, error) {
	raw := strings.TrimSpace(h.Get(v.Header))
	if raw == "" {
		return Result{}, ErrMissingSignature
	}

	var ts string
	if v.TimestampHeader != "" {
		ts = strings.TrimSpace(h.Get(v.TimestampHeader))
		sec, err := parseTimestamp(ts)
		if err != nil {
			return Result{}, ErrMissingTimestamp
		}
		if v.Tolerance > 0 {
			age := now.Sub(sec)
			if age > v.Tolerance || age < -v.Tolerance {
				return Result{}, ErrStaleTimestamp
			}
		}
	}

	// A header may carry several signatures (for example during the
	// sender's own key rotation), separated by commas or spaces.
	candidates := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
	if len(candidates) > maxSignatures {
		return Result{}, ErrTooManySignatures
	}
	payload := v.payload(ts, body)
	for _, secret := range v.Secrets {
		want := v.sum(secret, payload)
		for _, c := range candidates {
			c = strings.TrimPrefix(c, v.Prefix)
			got, err := v.decode(c)
			if err != nil {
				continue
			}
			if hmac.Equal(want, got) {
				return Result{Verified: true, Timestamp: ts}, nil
			}
		}
	}
	return Result{}, ErrBadSignature
}

func (v *HMAC) payload(ts string, body []byte) []byte {
	tmpl := v.SignedPayload
	if tmpl == "" || tmpl == "{body}" {
		return body
	}
	before, after, _ := strings.Cut(tmpl, "{body}")
	before = strings.ReplaceAll(before, "{timestamp}", ts)
	after = strings.ReplaceAll(after, "{timestamp}", ts)
	out := make([]byte, 0, len(before)+len(body)+len(after))
	out = append(out, before...)
	out = append(out, body...)
	return append(out, after...)
}

func (v *HMAC) sum(secret, payload []byte) []byte {
	var fn func() hash.Hash
	switch v.Algorithm {
	case "sha512":
		fn = sha512.New
	case "sha1":
		fn = sha1.New
	default:
		fn = sha256.New
	}
	m := hmac.New(fn, secret)
	m.Write(payload)
	return m.Sum(nil)
}

func (v *HMAC) decode(s string) ([]byte, error) {
	if v.Encoding == "base64" {
		if b, err := base64.StdEncoding.DecodeString(s); err == nil {
			return b, nil
		}
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	return hex.DecodeString(strings.ToLower(s))
}

// parseTimestamp accepts Unix seconds, Unix milliseconds or RFC 3339.
func parseTimestamp(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, ErrMissingTimestamp
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n > 1e12 {
			return time.UnixMilli(n), nil
		}
		return time.Unix(n, 0), nil
	}
	return time.Parse(time.RFC3339, s)
}

// Sign returns the header value a sender using this scheme would send for
// body and timestamp, using the first secret.
func (v *HMAC) Sign(body []byte, ts string) string {
	sum := v.sum(v.Secrets[0], v.payload(ts, body))
	if v.Encoding == "base64" {
		return v.Prefix + base64.StdEncoding.EncodeToString(sum)
	}
	return v.Prefix + hex.EncodeToString(sum)
}

// SignRequest implements Signer.
func (v *HMAC) SignRequest(h http.Header, body []byte, _ string, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	if v.TimestampHeader != "" {
		h.Set(v.TimestampHeader, ts)
	}
	h.Set(v.Header, v.Sign(body, ts))
}
