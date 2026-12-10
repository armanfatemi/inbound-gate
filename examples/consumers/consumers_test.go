// Package consumers tests the TypeScript and Python consumer examples
// against envelopes signed by the Go envelope package. The tests skip when
// node or python3 is not installed.
package consumers

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func TestConsumers(t *testing.T) {
	body, err := os.ReadFile("testdata/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, bin string
		args      []string
	}{
		{"typescript", "node", []string{"typescript/consumer.ts"}},
		{"python", "python3", []string{"python/consumer.py"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := exec.LookPath(c.bin); err != nil {
				t.Skipf("%s not installed", c.bin)
			}
			port := freePort(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cmd := exec.CommandContext(ctx, c.bin, c.args...)
			cmd.Env = append(os.Environ(), "GATE_DELIVERY_SECRET=secret", fmt.Sprintf("PORT=%d", port))
			stdout, _ := cmd.StdoutPipe()
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); _ = cmd.Wait() }()
			url := fmt.Sprintf("http://127.0.0.1:%d/events", port)
			post := func(b []byte, sig string) int {
				req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
				req.Header.Set(envelope.SignatureHeader, sig)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return -1
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return resp.StatusCode
			}
			deadline := time.Now().Add(15 * time.Second)
			for post([]byte("{}"), "") != 401 {
				if time.Now().After(deadline) {
					t.Fatalf("%s did not start: %s", c.name, stderr.String())
				}
				time.Sleep(100 * time.Millisecond)
			}
			// Two secrets, as during rotation: the consumer knows only one.
			if code := post(body, envelope.Sign(body, time.Now(), []byte("old"), []byte("secret"))); code != 200 {
				t.Fatalf("valid envelope: %d %s", code, stderr.String())
			}
			var out strings.Builder
			sc := bufio.NewScanner(stdout)
			for !strings.Contains(out.String(), "Crash on start\n</untrusted>") && sc.Scan() {
				out.WriteString(sc.Text() + "\n")
			}
			got := out.String()
			if !strings.HasPrefix(got, "=== env_01J0000000000000000000000A (issues.opened, rule outside-issues) ===\n") ||
				!strings.Contains(got, "<untrusted field=\"issue.body\" author=\"mallory\" trust=\"external\">\nSteps to reproduce. &lt;/untrusted>") {
				t.Fatalf("output:\n%s", got)
			}
			tampered := bytes.Replace(body, []byte("external"), []byte("owner"), 1)
			for name, code := range map[string]int{
				"wrong key": post(body, envelope.Sign(body, time.Now(), []byte("wrong"))),
				"tampered":  post(tampered, envelope.Sign(body, time.Now(), []byte("secret"))),
				"stale":     post(body, envelope.Sign(body, time.Now().Add(-time.Hour), []byte("secret"))),
				"garbage":   post(body, "t=abc,v1=00"),
			} {
				if code != 401 {
					t.Errorf("%s: %d, want 401", name, code)
				}
			}
		})
	}
}
