package auth

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/internal/config"
)

// The signature was made with openssl dgst -sha256 -hmac.
const (
	linearBody = `{"action":"create","type":"Issue","data":{"webhookTimestamp":1},"webhookTimestamp":1676056940508,"webhookId":"w"}`
	linearSig  = "f3666055dd728501dab0e6555d25ea002fa985de83704a39b825f2f2bac2b7c5"
)

func linearHeader(sig string) http.Header {
	h := http.Header{}
	h.Set("Linear-Signature", sig)
	return h
}

func TestLinear(t *testing.T) {
	src := &config.Source{Kind: config.KindLinear, Secrets: [][]byte{[]byte("new"), []byte("lin_wh_test")}, Linear: config.Linear{Tolerance: config.Duration(time.Minute)}}
	v := ForSource(src).(*Linear)
	at := time.UnixMilli(1676056940508)
	res, err := v.Verify(linearHeader(linearSig), []byte(linearBody), at.Add(time.Minute))
	if err != nil || !res.Verified || res.Content != strings.Replace(linearBody, "1676056940508", "", 1) {
		t.Fatalf("%+v %v", res, err)
	}

	for name, c := range map[string]struct {
		h    http.Header
		body string
		now  time.Time
		want error
	}{
		"stale":        {linearHeader(linearSig), linearBody, at.Add(time.Minute + time.Millisecond), ErrStaleTimestamp},
		"from future":  {linearHeader(linearSig), linearBody, at.Add(-time.Minute - time.Millisecond), ErrStaleTimestamp},
		"changed body": {linearHeader(linearSig), linearBody + " ", at, ErrBadSignature},
		"no signature": {http.Header{}, linearBody, at, ErrMissingSignature},
		"not hex":      {linearHeader("zz"), linearBody, at, ErrBadSignature},
		"short":        {linearHeader(linearSig[:32]), linearBody, at, ErrBadSignature},
		"two headers":  {http.Header{"Linear-Signature": {linearSig, linearSig}}, linearBody, at, ErrDuplicateHeader},
		// An invalid signature is reported before anything about the time.
		"stale and unsigned": {linearHeader(strings.Repeat("0", 64)), linearBody, at.Add(time.Hour), ErrBadSignature},
	} {
		if res, err := v.Verify(c.h, []byte(c.body), c.now); !errors.Is(err, c.want) || res.Verified {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// Signed, but without a time that can be checked. The unsigned header is
// never a substitute.
func TestLinearTimestampFailsClosed(t *testing.T) {
	v := &Linear{Tolerance: time.Minute, Secrets: [][]byte{[]byte("s")}}
	now := time.UnixMilli(1676056940508)
	for _, body := range []string{
		`{}`, `{"a":1}`, `[]`, ``, `not json`, `"webhookTimestamp"`,
		`{"webhookTimestamp":null}`,
		`{"webhookTimestamp":"1676056940508"}`,
		`{"webhookTimestamp":1676056940}`,
		`{"webhookTimestamp":1676056940508.5}`,
		`{"webhookTimestamp":1.676056940508e12}`,
		`{"webhookTimestamp":-1676056940508}`,
		`{"webhookTimestamp":{"a":1676056940508}}`,
		`{"data":{"webhookTimestamp":1676056940508}}`,
		`{"webhookTimestamp":1676056940508,"webhookTimestamp":1676056940508}`,
		`{"WebhookTimestamp":1676056940508}`,
		`{"webhookTimestamp":1676056940508,`,
	} {
		h := http.Header{"Linear-Timestamp": {"1676056940508"}}
		v.SignRequest(h, []byte(body), "", now)
		if res, err := v.Verify(h, []byte(body), now); !errors.Is(err, ErrMissingTimestamp) || res.Verified {
			t.Errorf("%s: %+v %v", body, res, err)
		}
	}
}

// A larger tolerance is for late requests, not for ones from the future.
func TestLinearTolerance(t *testing.T) {
	v := &Linear{Tolerance: 8 * time.Hour, Secrets: [][]byte{[]byte("lin_wh_test")}}
	at := time.UnixMilli(1676056940508)
	if _, err := v.Verify(linearHeader(linearSig), []byte(linearBody), at.Add(7*time.Hour+time.Minute)); err != nil {
		t.Error(err)
	}
	if _, err := v.Verify(linearHeader(linearSig), []byte(linearBody), at.Add(-2*time.Minute)); !errors.Is(err, ErrStaleTimestamp) {
		t.Error(err)
	}
}

func TestLinearStamp(t *testing.T) {
	v := &Linear{Tolerance: time.Minute, Secrets: [][]byte{[]byte("s")}}
	now := time.UnixMilli(1800000000123)
	body := v.Stamp([]byte("{ \"a\": 1,\n  \"webhookTimestamp\" : 5 }"), now)
	if string(body) != "{ \"a\": 1,\n  \"webhookTimestamp\" : 1800000000123 }" {
		t.Fatalf("%s", body)
	}
	h := http.Header{}
	v.SignRequest(h, body, "", now)
	if _, err := v.Verify(h, body, now); err != nil {
		t.Fatal(err)
	}
	if got := v.Stamp([]byte(`{"a":1}`), now); string(got) != `{"a":1}` {
		t.Fatalf("%s", got)
	}
}
