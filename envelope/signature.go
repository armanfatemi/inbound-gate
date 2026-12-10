package envelope

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Headers the gate sets on every delivery.
const (
	SignatureHeader  = "X-Gate-Signature"
	EnvelopeIDHeader = "X-Gate-Envelope-Id"
)

// DefaultTolerance is how far a signature timestamp may be from the
// verifier's clock before the delivery is rejected as a possible replay.
const DefaultTolerance = 5 * time.Minute

// Verification errors.
var (
	ErrMalformedHeader     = errors.New("envelope: malformed signature header")
	ErrTimestampOutOfRange = errors.New("envelope: signature timestamp outside tolerance")
	ErrSignatureMismatch   = errors.New("envelope: signature does not match")
	ErrNoKeys              = errors.New("envelope: no verification keys given")
)

// Sign returns the X-Gate-Signature header value for body:
//
//	t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">[,v1=...]
//
// One v1 entry is written per key, so a consumer can verify during key
// rotation with either the old or the new key.
func Sign(body []byte, at time.Time, keys ...[]byte) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	var b strings.Builder
	b.WriteString("t=")
	b.WriteString(ts)
	for _, k := range keys {
		b.WriteString(",v1=")
		b.WriteString(mac(k, ts, body))
	}
	return b.String()
}

// Verify checks an X-Gate-Signature header against body. It accepts the
// delivery if any v1 entry matches any of keys and the timestamp is within
// tolerance of now. A tolerance of 0 disables the age check.
func Verify(body []byte, header string, now time.Time, tolerance time.Duration, keys ...[]byte) error {
	if len(keys) == 0 {
		return ErrNoKeys
	}
	ts, sigs, err := parseHeader(header)
	if err != nil {
		return err
	}
	if tolerance > 0 {
		sec, _ := strconv.ParseInt(ts, 10, 64)
		age := now.Sub(time.Unix(sec, 0))
		if age > tolerance || age < -tolerance {
			return ErrTimestampOutOfRange
		}
	}
	for _, k := range keys {
		want := mac(k, ts, body)
		for _, s := range sigs {
			if hmac.Equal([]byte(want), []byte(s)) {
				return nil
			}
		}
	}
	return ErrSignatureMismatch
}

func parseHeader(h string) (ts string, sigs []string, err error) {
	for _, part := range strings.Split(h, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			ts = v
		case "v1":
			sigs = append(sigs, strings.ToLower(v))
		}
	}
	if ts == "" || len(sigs) == 0 {
		return "", nil, ErrMalformedHeader
	}
	if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		return "", nil, ErrMalformedHeader
	}
	return ts, sigs, nil
}

func mac(key []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}
