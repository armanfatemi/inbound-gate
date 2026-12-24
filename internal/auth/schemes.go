package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Errors returned by the preset schemes. Like the others, all of them mean
// "do not process this request".
var (
	ErrTooManySignatures = errors.New("signature header is too long or carries too many signatures")
	ErrMalformedHeader   = errors.New("signature header is malformed")
	ErrDuplicateHeader   = errors.New("an authentication header was sent more than once")
	ErrBadID             = errors.New("webhook id header missing or invalid")
	ErrMissingToken      = errors.New("token header missing")
	ErrBadToken          = errors.New("token does not match")
)

// Limits on what one signature header may make the gate do. Senders use one
// signature per active secret, so real headers stay far below both.
const (
	maxSignatures  = 16
	maxHeaderBytes = 8 << 10
)

const defaultTolerance = 5 * time.Minute

// MethodToken is Result.Method for requests accepted on a shared token.
const MethodToken = "token"

// Signer is a verifier that can also sign a request the way its sender
// would, with the current secret. id is the message id, for schemes that
// sign one. Used by gate send.
type Signer interface {
	SignRequest(h http.Header, body []byte, id string, now time.Time)
}

// Stamper is a verifier whose sender writes the sending time into the body.
// Stamp returns body with that time set to now. Used by gate send.
type Stamper interface {
	Stamp(body []byte, now time.Time) []byte
}

// StandardWebhooks verifies the symmetric (v1) signatures of
// standardwebhooks.com. Secrets are the decoded keys.
type StandardWebhooks struct {
	Tolerance time.Duration
	Secrets   [][]byte
}

// reSignedID allows no ".", the separator of the signed content: with one,
// two different (id, timestamp, body) triples could share a signature. The
// specification forbids it too.
var reSignedID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$`)

// Verify implements Verifier.
func (v *StandardWebhooks) Verify(h http.Header, body []byte, now time.Time) (Result, error) {
	// Svix sends the same scheme under its older svix- names unless the
	// sender pays to rename them. One set is used whole; they never mix.
	prefix := "svix-"
	for _, name := range []string{"id", "timestamp", "signature"} {
		if len(h.Values("webhook-"+name)) > 0 {
			prefix = "webhook-"
		}
	}
	raw, err := single(h, prefix+"signature")
	if err != nil {
		return Result{}, err
	}
	if raw == "" {
		return Result{}, ErrMissingSignature
	}
	id, err := single(h, prefix+"id")
	if err != nil {
		return Result{}, err
	}
	if !reSignedID.MatchString(id) {
		return Result{}, ErrBadID
	}
	ts, err := single(h, prefix+"timestamp")
	if err != nil {
		return Result{}, err
	}
	if err := checkUnixSeconds(ts, now, v.Tolerance); err != nil {
		return Result{}, err
	}
	sigs, err := parseStandardSignatures(raw)
	if err != nil {
		return Result{}, err
	}
	if !anyMatch(v.Secrets, sigs, []byte(id+"."+ts+"."), body) {
		return Result{}, ErrBadSignature
	}
	return Result{Verified: true, Timestamp: ts, DeliveryID: id}, nil
}

// SignRequest implements Signer.
func (v *StandardWebhooks) SignRequest(h http.Header, body []byte, id string, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", ts)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(sumSHA256(v.Secrets[0], []byte(id+"."+ts+"."), body)))
}

// parseStandardSignatures reads the v1 entries of a space-separated list.
// Other versions and unreadable entries are ignored, as the specification
// asks.
func parseStandardSignatures(raw string) ([][]byte, error) {
	if len(raw) > maxHeaderBytes {
		return nil, ErrTooManySignatures
	}
	var sigs [][]byte
	n := 0
	for _, entry := range strings.Fields(raw) {
		version, value, _ := strings.Cut(entry, ",")
		if version != "v1" {
			continue
		}
		if n++; n > maxSignatures {
			return nil, ErrTooManySignatures
		}
		if b, err := base64.StdEncoding.DecodeString(value); err == nil && len(b) == sha256.Size {
			sigs = append(sigs, b)
		}
	}
	return sigs, nil
}

// Stripe verifies the Stripe-Signature header.
type Stripe struct {
	Tolerance time.Duration
	Secrets   [][]byte
}

const stripeHeaderName = "Stripe-Signature"

// Verify implements Verifier.
func (v *Stripe) Verify(h http.Header, body []byte, now time.Time) (Result, error) {
	raw, err := single(h, stripeHeaderName)
	if err != nil {
		return Result{}, err
	}
	if raw == "" {
		return Result{}, ErrMissingSignature
	}
	ts, sigs, err := parseStripeHeader(raw)
	if err != nil {
		return Result{}, err
	}
	if err := checkUnixSeconds(ts, now, v.Tolerance); err != nil {
		return Result{}, err
	}
	if !anyMatch(v.Secrets, sigs, []byte(ts+"."), body) {
		return Result{}, ErrBadSignature
	}
	return Result{Verified: true, Timestamp: ts}, nil
}

// SignRequest implements Signer.
func (v *Stripe) SignRequest(h http.Header, body []byte, _ string, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	h.Set(stripeHeaderName, "t="+ts+",v1="+hex.EncodeToString(sumSHA256(v.Secrets[0], []byte(ts+"."), body)))
}

// parseStripeHeader reads t and every v1 from "t=...,v1=...,v1=...". Other
// keys are ignored: v0 is a fake scheme Stripe adds in sandboxes, and the
// debugging entries (secret, destination, payload) are not signed.
func parseStripeHeader(raw string) (ts string, sigs [][]byte, err error) {
	if len(raw) > maxHeaderBytes {
		return "", nil, ErrTooManySignatures
	}
	n, seen := 0, false
	for _, entry := range strings.Split(raw, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(entry), "=")
		if !ok {
			return "", nil, ErrMalformedHeader
		}
		switch key {
		case "t":
			if seen {
				return "", nil, ErrMalformedHeader
			}
			ts, seen = value, true
		case "v1":
			if n++; n > maxSignatures {
				return "", nil, ErrTooManySignatures
			}
			if b, err := hex.DecodeString(value); err == nil && len(b) == sha256.Size {
				sigs = append(sigs, b)
			}
		}
	}
	if !reUnixSeconds.MatchString(ts) {
		return "", nil, ErrMissingTimestamp
	}
	return ts, sigs, nil
}

// Token accepts requests that carry a static shared secret in a header. It
// says nothing about the body, so its results are never Verified.
type Token struct {
	Header string
	Prefix string

	secrets [][]byte
	digests [][sha256.Size]byte
}

// NewToken returns a Token verifier for the given secrets, current first.
func NewToken(header, prefix string, secrets [][]byte) *Token {
	v := &Token{Header: header, Prefix: prefix, secrets: secrets}
	for _, s := range secrets {
		v.digests = append(v.digests, sha256.Sum256(s))
	}
	return v
}

// Verify implements Verifier. It compares fixed-size digests, so the time
// taken depends on neither the secret's content nor its length.
func (v *Token) Verify(h http.Header, _ []byte, _ time.Time) (Result, error) {
	raw, err := single(h, v.Header)
	if err != nil {
		return Result{}, err
	}
	if raw == "" {
		return Result{}, ErrMissingToken
	}
	token, ok := strings.CutPrefix(raw, v.Prefix)
	if !ok {
		return Result{}, ErrBadToken
	}
	got := sha256.Sum256([]byte(token))
	match := 0
	for i := range v.digests {
		match |= subtle.ConstantTimeCompare(got[:], v.digests[i][:])
	}
	if match != 1 {
		return Result{}, ErrBadToken
	}
	return Result{Method: MethodToken}, nil
}

// SignRequest implements Signer.
func (v *Token) SignRequest(h http.Header, _ []byte, _ string, _ time.Time) {
	h.Set(v.Header, v.Prefix+string(v.secrets[0]))
}

// single returns a header's value, or "" when it is absent. A repeated
// header is an error: the gate and whatever sits in front of it could
// disagree about which copy counts.
func single(h http.Header, name string) (string, error) {
	vs := h.Values(name)
	if len(vs) > 1 {
		return "", ErrDuplicateHeader
	}
	if len(vs) == 0 {
		return "", nil
	}
	return strings.TrimSpace(vs[0]), nil
}

// reUnixSeconds accepts one spelling per instant: digits only, no sign, no
// leading zero, short enough never to overflow.
var reUnixSeconds = regexp.MustCompile(`^[1-9][0-9]{0,10}$`)

func checkUnixSeconds(ts string, now time.Time, tolerance time.Duration) error {
	if !reUnixSeconds.MatchString(ts) {
		return ErrMissingTimestamp
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrMissingTimestamp
	}
	if tolerance <= 0 {
		tolerance = defaultTolerance
	}
	if age := now.Sub(time.Unix(sec, 0)); age > tolerance || age < -tolerance {
		return ErrStaleTimestamp
	}
	return nil
}

func sumSHA256(secret, prefix, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(prefix)
	m.Write(body)
	return m.Sum(nil)
}

// anyMatch hashes the body once per secret, however many signatures the
// header carries.
func anyMatch(secrets, sigs [][]byte, prefix, body []byte) bool {
	if len(sigs) == 0 {
		return false
	}
	ok := false
	for _, s := range secrets {
		want := sumSHA256(s, prefix, body)
		for _, got := range sigs {
			if hmac.Equal(want, got) {
				ok = true
			}
		}
	}
	return ok
}
