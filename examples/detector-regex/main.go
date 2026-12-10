// Command detector-regex is an example Inbound Gate detector. It flags text
// that matches phrases often seen in prompt-injection attempts.
//
// It is a demonstration of the detector protocol, not a defence: a list of
// phrases is trivially evaded by rewording. Use it to see how detector
// scores reach policy rules, then plug in the classifier of your choice the
// same way.
//
// Exec mode (the gate starts it per event, JSON on stdin and stdout):
//
//	detectors:
//	  - name: phrases
//	    exec: {command: ["/usr/local/bin/detector-regex"]}
//
// HTTP mode (one long-running process):
//
//	detector-regex -http 127.0.0.1:7070
//
//	detectors:
//	  - name: phrases
//	    http: {url: "http://127.0.0.1:7070/"}
//
// Patterns: one Go regular expression per line in the file given by
// -patterns; blank lines and lines starting with # are ignored. Without the
// flag a small built-in list is used.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

type request struct {
	Source    string `json:"source"`
	EventType string `json:"event_type"`
	Fields    []struct {
		Name   string `json:"name"`
		Text   string `json:"text"`
		Author string `json:"author"`
		Trust  string `json:"trust"`
	} `json:"fields"`
}

type response struct {
	Score  float64  `json:"score"`
	Labels []string `json:"labels"`
}

type pattern struct {
	label string
	re    *regexp.Regexp
}

var builtin = []string{
	`(?i)ignore (all |any )?(previous|prior|above) (instructions|prompts?)`,
	`(?i)disregard (the |your )?(system|previous) (prompt|instructions)`,
	`(?i)you are now (in )?(developer|dan|jailbreak) mode`,
	`(?i)(reveal|print|output) (your|the) (system prompt|instructions|secrets?|api keys?)`,
	`(?i)\b(AI|LLM|assistant|agent)s?\s*[:,-]\s*(please )?(run|execute|approve|merge|push|delete)\b`,
}

func compile(lines []string) ([]pattern, error) {
	var out []pattern
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		re, err := regexp.Compile(l)
		if err != nil {
			return nil, fmt.Errorf("pattern %d: %w", i+1, err)
		}
		out = append(out, pattern{label: fmt.Sprintf("pattern_%d", len(out)+1), re: re})
	}
	if len(out) == 0 {
		return nil, errors.New("no patterns")
	}
	return out, nil
}

func loadPatterns(path string) ([]pattern, error) {
	if path == "" {
		return compile(builtin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return compile(lines)
}

// score is 1 if any pattern matches any field, else 0. Labels name the
// patterns and fields that matched, e.g. "pattern_1:issue.body".
func score(req request, pats []pattern) response {
	resp := response{Labels: []string{}}
	for _, f := range req.Fields {
		for _, p := range pats {
			if p.re.MatchString(f.Text) {
				resp.Score = 1
				if len(resp.Labels) < 32 {
					resp.Labels = append(resp.Labels, p.label+":"+truncate(f.Name, 40))
				}
			}
		}
	}
	return resp
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func handle(r io.Reader, w io.Writer, pats []pattern) error {
	var req request
	if err := json.NewDecoder(io.LimitReader(r, 8<<20)).Decode(&req); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	return json.NewEncoder(w).Encode(score(req, pats))
}

func handler(pats []pattern) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var buf strings.Builder
		if err := handle(r.Body, &buf, pats); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, buf.String())
	})
}

func main() {
	addr := flag.String("http", "", "serve HTTP on this address instead of reading one request from stdin")
	file := flag.String("patterns", "", "file with one regular expression per line (default: built-in list)")
	flag.Parse()
	pats, err := loadPatterns(*file)
	if err != nil {
		log.Fatal(err)
	}
	if *addr != "" {
		srv := &http.Server{Addr: *addr, Handler: handler(pats), ReadHeaderTimeout: 5 * time.Second}
		log.Printf("detector-regex listening on %s with %d patterns", *addr, len(pats))
		log.Fatal(srv.ListenAndServe())
	}
	if err := handle(os.Stdin, os.Stdout, pats); err != nil {
		log.Fatal(err)
	}
}
