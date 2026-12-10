// Package detector runs optional detector plug-ins over sanitized text.
//
// A detector returns a score between 0 and 1 and optional labels. Results
// are signals for policy and telemetry, never a security boundary: an
// attacker who can read a detector's rules can usually get past it.
//
// Plug-ins speak JSON over HTTP or over a local process's stdin and stdout.
// The request is an Input; the response is an Output.
package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
)

// Input is sent to each detector.
type Input struct {
	Source    string       `json:"source"`
	EventType string       `json:"event_type"`
	Fields    []InputField `json:"fields"`
}

// InputField is one sanitized untrusted field.
type InputField struct {
	Name   string `json:"name"`
	Text   string `json:"text"`
	Author string `json:"author"`
	Trust  string `json:"trust"`
}

// Output is what a detector returns.
type Output struct {
	Score  float64  `json:"score"`
	Labels []string `json:"labels,omitempty"`
}

// Detector is one plug-in.
type Detector interface {
	Detect(ctx context.Context, in []byte) (Output, error)
}

// maxResponse bounds what the gate reads from a detector.
const maxResponse = 64 << 10

type entry struct {
	name       string
	d          Detector
	timeout    time.Duration
	quarantine bool
}

// Set is the configured detectors.
type Set struct {
	entries []entry
	// Observe, if set, is called with each detector's latency and result
	// ("ok" or "error").
	Observe func(name, result string, d time.Duration)
}

// Build constructs the configured detectors. Header values may reference
// environment variables as ${NAME}.
func Build(cfgs []config.Detector) *Set {
	s := &Set{}
	for _, c := range cfgs {
		e := entry{name: c.Name, timeout: c.Timeout.D(), quarantine: c.OnError == "quarantine"}
		switch {
		case c.HTTP != nil:
			h := http.Header{"Content-Type": {"application/json"}}
			for k, v := range c.HTTP.Headers {
				h.Set(k, os.ExpandEnv(v))
			}
			e.d = &HTTP{URL: c.HTTP.URL, Header: h, Client: &http.Client{}}
		case c.Exec != nil:
			e.d = &Exec{Command: c.Exec.Command}
		}
		s.entries = append(s.entries, e)
	}
	return s
}

// Names returns the configured detector names in order.
func (s *Set) Names() []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s.entries))
	for i, e := range s.entries {
		out[i] = e.name
	}
	return out
}

// Len returns how many detectors are configured.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.entries)
}

// Result is the outcome of running every detector.
type Result struct {
	Results []envelope.DetectorResult // in configuration order
	// FailedClosed names detectors that failed and are configured with
	// on_error: quarantine.
	FailedClosed []string
}

// Run calls every detector concurrently, each with its own timeout.
func (s *Set) Run(ctx context.Context, in Input) Result {
	if s.Len() == 0 {
		return Result{}
	}
	payload, err := json.Marshal(in)
	if err != nil {
		payload = []byte(`{}`)
	}
	res := make([]envelope.DetectorResult, len(s.entries))
	var wg sync.WaitGroup
	for i, e := range s.entries {
		wg.Add(1)
		go func(i int, e entry) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, e.timeout)
			defer cancel()
			start := time.Now()
			out, err := e.d.Detect(cctx, payload)
			if err == nil {
				err = out.validate()
			}
			r := envelope.DetectorResult{Detector: e.name}
			result := "ok"
			if err != nil {
				if errors.Is(cctx.Err(), context.DeadlineExceeded) {
					err = fmt.Errorf("timed out after %s", e.timeout)
				}
				r.Error = err.Error()
				result = "error"
			} else {
				r.Score, r.Labels = out.Score, out.Labels
			}
			if s.Observe != nil {
				s.Observe(e.name, result, time.Since(start))
			}
			res[i] = r
		}(i, e)
	}
	wg.Wait()
	var r Result
	r.Results = res
	for i, e := range s.entries {
		if res[i].Error != "" && e.quarantine {
			r.FailedClosed = append(r.FailedClosed, e.name)
		}
	}
	return r
}

func (o Output) validate() error {
	if math.IsNaN(o.Score) || o.Score < 0 || o.Score > 1 {
		return fmt.Errorf("score %v is outside 0..1", o.Score)
	}
	for _, l := range o.Labels {
		if len(l) > 64 || strings.ContainsAny(l, "\n\r") {
			return fmt.Errorf("label %q is not a short identifier", truncate(l))
		}
	}
	if len(o.Labels) > 32 {
		return errors.New("more than 32 labels")
	}
	return nil
}

func decodeOutput(b []byte) (Output, error) {
	var o Output
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&o); err != nil {
		return o, fmt.Errorf("response is not detector JSON: %v", err)
	}
	return o, nil
}

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// HTTP posts the input to a URL.
type HTTP struct {
	URL    string
	Header http.Header
	Client *http.Client
}

// Detect implements Detector.
func (h *HTTP) Detect(ctx context.Context, in []byte) (Output, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(in))
	if err != nil {
		return Output{}, err
	}
	req.Header = h.Header.Clone()
	resp, err := h.Client.Do(req)
	if err != nil {
		return Output{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return Output{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Output{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(strings.TrimSpace(string(body))))
	}
	return decodeOutput(body)
}

// Exec runs a local command per event.
type Exec struct {
	Command []string
}

// Detect implements Detector.
func (x *Exec) Detect(ctx context.Context, in []byte) (Output, error) {
	cmd := exec.CommandContext(ctx, x.Command[0], x.Command[1:]...) //nolint:gosec // operator-configured command
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = maxResponse, 4096
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return Output{}, fmt.Errorf("%v: %s", err, truncate(msg))
		}
		return Output{}, err
	}
	return decodeOutput(stdout.Bytes())
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}
