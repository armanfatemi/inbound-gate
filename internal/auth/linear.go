package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const (
	linearSignature = "Linear-Signature"
	linearTimestamp = "webhookTimestamp"

	// linearSkew is how far ahead the sender's clock may be. It stays small
	// when the tolerance for late requests is raised.
	linearSkew = time.Minute
)

// Linear verifies webhooks from Linear: an HMAC over the raw body, and a
// time inside that body. See
// https://linear.app/developers/webhooks#securing-webhooks.
//
// The Linear-Timestamp and Linear-Delivery headers are not signed, so
// neither is used to decide whether a request is genuine or fresh.
type Linear struct {
	Tolerance time.Duration
	Secrets   [][]byte
}

// Verify implements Verifier. The body is not parsed until its signature
// has matched.
func (v *Linear) Verify(h http.Header, body []byte, now time.Time) (Result, error) {
	raw, err := single(h, linearSignature)
	if err != nil {
		return Result{}, err
	}
	if raw == "" {
		return Result{}, ErrMissingSignature
	}
	sig, err := hex.DecodeString(raw)
	if err != nil || len(sig) != sha256.Size || !anyMatch(v.Secrets, [][]byte{sig}, nil, body) {
		return Result{}, ErrBadSignature
	}
	ts, start, end := bodyTimestamp(body)
	if !reUnixMillis.MatchString(ts) {
		return Result{}, ErrMissingTimestamp
	}
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return Result{}, ErrMissingTimestamp
	}
	if age := now.Sub(time.UnixMilli(ms)); age > v.Tolerance || age < -linearSkew {
		return Result{}, ErrStaleTimestamp
	}
	// The rest of the body identifies the event, so a retry that only has a
	// new sending time is still recognised.
	return Result{Verified: true, Content: string(splice(body, start, end, ""))}, nil
}

// SignRequest implements Signer.
func (v *Linear) SignRequest(h http.Header, body []byte, _ string, _ time.Time) {
	h.Set(linearSignature, hex.EncodeToString(sumSHA256(v.Secrets[0], nil, body)))
}

// Stamp implements Stamper.
func (v *Linear) Stamp(body []byte, now time.Time) []byte {
	ts, start, end := bodyTimestamp(body)
	if ts == "" {
		return body
	}
	return splice(body, start, end, strconv.FormatInt(now.UnixMilli(), 10))
}

// reUnixMillis accepts whole milliseconds as Linear writes them, for any
// date between 2001 and 2286.
var reUnixMillis = regexp.MustCompile(`^[1-9][0-9]{12}$`)

// bodyTimestamp finds the top-level webhookTimestamp and where its value
// is. It returns "" if the body is not a JSON object, or has no such key or
// more than one.
func bodyTimestamp(body []byte) (value string, start, end int) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return "", 0, 0
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", 0, 0
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return "", 0, 0
		}
		if key == linearTimestamp {
			if value != "" {
				return "", 0, 0
			}
			end = int(dec.InputOffset())
			value, start = string(v), end-len(v)
		}
	}
	return value, start, end
}

func splice(b []byte, start, end int, with string) []byte {
	out := make([]byte, 0, len(b)-(end-start)+len(with))
	out = append(out, b[:start]...)
	out = append(out, with...)
	return append(out, b[end:]...)
}
