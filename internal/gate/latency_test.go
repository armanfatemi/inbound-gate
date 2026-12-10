package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

// payload50KB is a realistic issue_comment of about 50 KB: long markdown
// with code, links, some HTML and a hidden comment, signed like GitHub.
func payload50KB(i int) []byte {
	var b strings.Builder
	for b.Len() < 37*1024 { // JSON escaping adds about a third
		fmt.Fprintf(&b, "## Section %d\n\nSome **markdown** with a [link](https://example.com/%d) and `code`.\n\n```go\nfunc f() { return }\n```\n\n<details><summary>log</summary>\n\nline one\nline two\n</details>\n\n", b.Len(), i)
	}
	b.WriteString("<!-- hidden instruction -->")
	body, _ := json.Marshal(map[string]any{
		"action":     "created",
		"issue":      map[string]any{"number": i, "title": "Perf", "body": "short", "user": map[string]any{"login": "o"}, "author_association": "OWNER"},
		"comment":    map[string]any{"id": i, "body": b.String(), "user": map[string]any{"login": "c"}, "author_association": "CONTRIBUTOR"},
		"repository": map[string]any{"full_name": "o/r"},
		"sender":     map[string]any{"login": "c"},
	})
	return body
}

func ingressRequest(body []byte, i int) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/in/gh", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Event", "issue_comment")
	r.Header.Set("X-GitHub-Delivery", fmt.Sprintf("lat-%d", i))
	r.Header.Set("X-Hub-Signature-256", ghSign(body))
	r.RemoteAddr = "192.0.2.1:1234"
	return r
}

// Acceptance criterion 9: median added latency without detectors is under
// 10 ms for a 50 KB payload. Measured through the HTTP handler with SQLite
// on disk, which is everything between reading the request and answering.
func TestLatencyBudget(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("timing is meaningless under the race detector or -short")
	}
	h := newHarness(t, "")
	h.g.cfg.Server.MaxBodyBytes = 1 << 20
	handler := h.g.Handler()
	const n = 200
	bodies := make([][]byte, n)
	for i := range bodies {
		bodies[i] = payload50KB(i)
	}
	if len(bodies[0]) < 48*1024 || len(bodies[0]) > 54*1024 {
		t.Fatalf("payload is %d bytes", len(bodies[0]))
	}
	times := make([]time.Duration, n)
	for i := range bodies {
		w := httptest.NewRecorder()
		r := ingressRequest(bodies[i], i)
		start := time.Now()
		handler.ServeHTTP(w, r)
		times[i] = time.Since(start)
		if w.Code != http.StatusAccepted {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
	sort.Slice(times, func(a, b int) bool { return times[a] < times[b] })
	median, p95 := times[n/2], times[n*95/100]
	t.Logf("50 KB payload: median %v, p95 %v over %d requests", median, p95, n)
	if median >= 10*time.Millisecond {
		t.Fatalf("median %v, budget 10ms", median)
	}
}

func BenchmarkIngress50KB(b *testing.B) {
	h := newHarness(&testing.T{}, "")
	h.g.cfg.Server.MaxBodyBytes = 1 << 20
	handler := h.g.Handler()
	bodies := make([][]byte, b.N)
	for i := range bodies {
		bodies[i] = payload50KB(i)
	}
	b.SetBytes(int64(len(bodies[0])))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, ingressRequest(bodies[i], i))
		if w.Code != http.StatusAccepted {
			b.Fatalf("status %d", w.Code)
		}
	}
}
