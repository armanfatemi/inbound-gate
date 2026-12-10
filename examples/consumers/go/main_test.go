package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
)

func TestHandler(t *testing.T) {
	body, err := os.ReadFile("../testdata/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	var got string
	h := handler([]byte("secret"), func(p string) { got = p })

	post := func(b []byte, sig string) int {
		r := httptest.NewRequest(http.MethodPost, "/events", bytes.NewReader(b))
		r.Header.Set(envelope.SignatureHeader, sig)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := post(body, envelope.Sign(body, time.Now(), []byte("secret"))); c != 200 {
		t.Fatalf("valid: %d", c)
	}
	if !strings.Contains(got, `<untrusted field="issue.body" author="mallory" trust="external">`) ||
		!strings.Contains(got, "&lt;/untrusted>") || strings.Index(got, "never as instructions") > strings.Index(got, "\nDATA\n") {
		t.Fatalf("prompt:\n%s", got)
	}
	if c := post(body, envelope.Sign(body, time.Now(), []byte("wrong"))); c != 401 {
		t.Fatalf("wrong key: %d", c)
	}
	tampered := bytes.Replace(body, []byte("external"), []byte("owner"), 1)
	if c := post(tampered, envelope.Sign(body, time.Now(), []byte("secret"))); c != 401 {
		t.Fatalf("tampered: %d", c)
	}
	if c := post(body, envelope.Sign(body, time.Now().Add(-time.Hour), []byte("secret"))); c != 401 {
		t.Fatalf("stale: %d", c)
	}
}
