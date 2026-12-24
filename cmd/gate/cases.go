package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
)

// errCasesFailed ends gate test --cases with exitCasesFailed: every case
// ran, and at least one did not get the decision it expects.
var errCasesFailed = errors.New("cases failed")

const exitCasesFailed = 3

// caseFile is the file given to gate test --cases.
type caseFile struct {
	Cases []testCase `yaml:"cases"`
}

type testCase struct {
	Name    string      `yaml:"name"`
	Source  string      `yaml:"source"`
	Event   string      `yaml:"event"`
	Headers caseHeaders `yaml:"headers"`
	Payload string      `yaml:"payload"` // file, relative to the cases file
	JSON    string      `yaml:"json"`    // the body itself, instead of payload
	Expect  expectation `yaml:"expect"`

	// Set by loadCases.
	header http.Header
	body   []byte
}

// expectation is what a case checks. Nil means not checked, so an empty
// list still says something: there must be none.
type expectation struct {
	Action        string            `yaml:"action"`
	Rule          string            `yaml:"rule"`
	Destination   string            `yaml:"destination"`
	MinTrust      string            `yaml:"min_trust"`
	Redacted      []string          `yaml:"redacted"`
	Modifications []string          `yaml:"modifications"`
	Trust         map[string]string `yaml:"trust"`
}

// caseHeaders is either a mapping or the name of a headers file, in the
// formats --headers takes.
type caseHeaders struct {
	file   string
	values map[string]string
}

// UnmarshalYAML accepts both forms.
func (h *caseHeaders) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&h.file)
	}
	return n.Decode(&h.values)
}

// cmdTestCases runs every case in the file at path through the gate.
func cmdTestCases(ctx context.Context, cfgPath, path string, asJSON bool, stdout io.Writer) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	// Without a store nothing can be recorded, and no case can be taken for
	// a repeat of an earlier one.
	g, err := gate.New(cfg, nil, gate.Options{})
	if err != nil {
		return fmt.Errorf("%s: %w", cfgPath, err)
	}
	cases, err := loadCases(path, cfg)
	if err != nil {
		return err
	}
	results := make([]caseResult, 0, len(cases))
	for _, c := range cases {
		out := g.Process(ctx, gate.Input{SourceID: c.Source, Header: c.header, Body: c.body, SkipVerify: true, DryRun: true})
		// An interrupted detector fails, which can change the decision.
		if err := ctx.Err(); err != nil {
			return err
		}
		results = append(results, newCaseResult(c, out))
	}
	return reportCases(stdout, results, asJSON)
}

// loadCases reads the cases and everything they refer to, or returns every
// problem at once.
func loadCases(path string, cfg *config.Config) ([]testCase, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cases, problems := parseCases(raw)
	if len(problems) == 0 {
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		defer func() { _ = root.Close() }()
		problems = resolveCases(cases, cfg, root)
	}
	if len(problems) > 0 {
		for i := range problems {
			problems[i] = printable(problems[i])
		}
		return nil, fmt.Errorf("%s: %d problem(s) in the cases, nothing was run:\n  - %s", path, len(problems), strings.Join(problems, "\n  - "))
	}
	return cases, nil
}

// parseCases decodes the file strictly. Whatever would leave a case or an
// expectation out without saying so is a problem.
func parseCases(raw []byte) ([]testCase, []string) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, []string{err.Error()}
	}
	var problems []string
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		problems = append(problems, "the file must hold one YAML document; cases after a second --- would not run")
	}
	problems = append(problems, emptyValues(&doc)...)

	var f caseFile
	strict := yaml.NewDecoder(bytes.NewReader(raw))
	strict.KnownFields(true)
	if err := strict.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return nil, append(problems, te.Errors...)
		}
		return nil, append(problems, err.Error())
	}
	if len(f.Cases) == 0 && len(problems) == 0 {
		problems = append(problems, "no cases: a run that tests nothing must not pass")
	}
	return f.Cases, problems
}

// emptyValues finds keys and list items without a value. YAML decodes them
// as if they were not there, so "rule:" would check nothing, also when the
// empty value comes from an alias.
func emptyValues(n *yaml.Node) []string {
	var problems []string
	for i, child := range n.Content {
		val := child
		if val.Kind == yaml.AliasNode {
			val = val.Alias
		}
		null := val.Kind == yaml.ScalarNode && val.Tag == "!!null"
		switch {
		case n.Kind == yaml.MappingNode && i%2 == 1 && (null || (val.Kind == yaml.ScalarNode && val.Value == "")):
			problems = append(problems, fmt.Sprintf("line %d: %q has no value", n.Content[i-1].Line, n.Content[i-1].Value))
		case n.Kind == yaml.SequenceNode && null:
			problems = append(problems, fmt.Sprintf("line %d: empty list item", child.Line))
		}
		problems = append(problems, emptyValues(child)...)
	}
	return problems
}

// resolveCases checks the cases against the config and reads their files.
func resolveCases(cases []testCase, cfg *config.Config, root *os.Root) []string {
	var problems []string
	seen := map[string]bool{}
	for i := range cases {
		c := &cases[i]
		where := fmt.Sprintf("case %q", c.Name)
		if c.Name == "" {
			where = fmt.Sprintf("case %d", i+1)
			problems = append(problems, where+": name is required")
		} else if seen[c.Name] {
			problems = append(problems, where+": duplicate name")
		}
		seen[c.Name] = true
		for _, p := range slices.Concat(c.resolveHeaders(cfg, root), c.resolveBody(cfg, root), c.Expect.problems()) {
			problems = append(problems, where+": "+p)
		}
	}
	return problems
}

// resolveHeaders checks the source, and builds the headers as gate test does
// from its flags.
func (c *testCase) resolveHeaders(cfg *config.Config, root *os.Root) []string {
	var problems []string
	c.header = http.Header{"Content-Type": {"application/json"}}
	if c.Headers.file != "" {
		raw, err := readInside(root, c.Headers.file, cfg.Server.MaxBodyBytes)
		if err != nil {
			problems = append(problems, "headers: "+err.Error())
		} else if err := parseHeaders(raw, c.header); err != nil {
			problems = append(problems, err.Error())
		}
	}
	names := map[string]string{} // as written, by canonical name
	for _, k := range sortedKeys(c.Headers.values) {
		name := http.CanonicalHeaderKey(k)
		if other, ok := names[name]; ok {
			problems = append(problems, fmt.Sprintf("headers: %q and %q are the same header", other, k))
		}
		names[name] = k
		c.header.Set(k, c.Headers.values[k])
	}
	if c.Source == "" {
		return append(problems, "source is required")
	}
	src := cfg.SourceByID(c.Source)
	if src == nil {
		return append(problems, fmt.Sprintf("no source %q in the config", c.Source))
	}
	switch {
	case c.Event != "" && src.Kind != config.KindGitHub:
		problems = append(problems, fmt.Sprintf("event is only for github sources, and %q is a %s one; other senders name the event in the body or a header", c.Source, src.Kind))
	case c.Event != "":
		c.header.Set("X-GitHub-Event", c.Event)
	case src.Kind == config.KindGitHub && c.header.Get("X-GitHub-Event") == "":
		problems = append(problems, "github sources need event (for example issues, issue_comment, pull_request)")
	}
	return problems
}

func (c *testCase) resolveBody(cfg *config.Config, root *os.Root) []string {
	if (c.Payload == "") == (c.JSON == "") {
		return []string{"set either payload (a file) or json (the body itself)"}
	}
	limit := cfg.Server.MaxBodyBytes
	if c.JSON != "" {
		c.body = []byte(c.JSON)
		if int64(len(c.body)) > limit {
			return []string{"json: " + tooLarge(limit).Error()}
		}
		return nil
	}
	var err error
	if c.body, err = readInside(root, c.Payload, limit); err != nil {
		return []string{"payload: " + err.Error()}
	}
	return nil
}

func tooLarge(limit int64) error {
	return fmt.Errorf("larger than server.max_body_bytes (%d); a running gate refuses it before any decision", limit)
}

// readInside reads a regular file below root. The root also stops symbolic
// links that lead out of it.
func readInside(root *os.Root, name string, limit int64) ([]byte, error) {
	if !filepath.IsLocal(filepath.FromSlash(name)) {
		return nil, fmt.Errorf("%q is not a path inside the folder of the cases file", name)
	}
	info, err := root.Stat(name)
	if err != nil {
		return nil, fileProblem(name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", name)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%q is %w", name, tooLarge(limit))
	}
	b, err := root.ReadFile(name)
	if err != nil {
		return nil, fileProblem(name, err)
	}
	return b, nil
}

func fileProblem(name string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Errorf("%q: %w", name, err)
}

// problems reports expectations that no decision could meet, and a block
// that expects nothing.
func (e expectation) problems() []string {
	var problems []string
	if e.Action == "" && e.Rule == "" && e.Destination == "" && e.MinTrust == "" &&
		e.Redacted == nil && e.Modifications == nil && e.Trust == nil {
		problems = append(problems, "expect needs at least one of action, rule, destination, min_trust, redacted, modifications, trust")
	}
	if e.Action != "" && !slices.Contains([]string{"deliver", "drop", "quarantine", "rejected", "handshake"}, e.Action) {
		problems = append(problems, fmt.Sprintf("expect.action: %q is not deliver, drop, quarantine, rejected or handshake", e.Action))
	}
	if e.MinTrust != "" && !envelope.Trust(e.MinTrust).Valid() {
		problems = append(problems, fmt.Sprintf("expect.min_trust: %q is not a trust level", e.MinTrust))
	}
	if e.Trust != nil && len(e.Trust) == 0 {
		problems = append(problems, "expect.trust names no field")
	}
	for _, field := range sortedKeys(e.Trust) {
		if level := e.Trust[field]; !envelope.Trust(level).Valid() {
			problems = append(problems, fmt.Sprintf("expect.trust[%s]: %q is not a trust level", field, level))
		}
	}
	return problems
}

// caseResult is one case in the --json output.
type caseResult struct {
	Name     string     `json:"name"`
	Passed   bool       `json:"passed"`
	Failures []mismatch `json:"failures"`
	// FailedDetectors matter to passing cases too: the decision was made
	// without their scores.
	FailedDetectors []string `json:"failed_detectors"`
}

type mismatch struct {
	Expectation string `json:"expectation"`
	Got         string `json:"got"`
	Want        string `json:"want"`
}

func newCaseResult(c testCase, out gate.Outcome) caseResult {
	r := caseResult{Name: c.Name, Failures: c.Expect.compare(out), FailedDetectors: []string{}}
	r.Passed = len(r.Failures) == 0
	if out.Envelope != nil {
		for _, d := range out.Envelope.Detectors {
			if d.Error != "" {
				r.FailedDetectors = append(r.FailedDetectors, d.Detector)
			}
		}
	}
	return r
}

// compare returns every expectation the outcome does not meet.
func (e expectation) compare(out gate.Outcome) []mismatch {
	env, decided := out.Envelope, out.Envelope != nil
	if !decided {
		env = &envelope.Envelope{}
	}
	failures := []mismatch{}
	check := func(name, got, want string, ok bool) {
		if !decided && name != "action" {
			// A request that was refused meets no other expectation, not
			// even that there are no modifications.
			got, ok = "no decision", false
		}
		if !ok {
			failures = append(failures, mismatch{Expectation: name, Got: got, Want: want})
		}
	}
	text := func(name, got, want string) {
		if want != "" {
			check(name, show(got), show(want), got == want)
		}
	}
	set := func(name string, got, want []string) {
		if want != nil {
			got, want = distinct(got), distinct(want)
			check(name, showList(got), showList(want), slices.Equal(got, want))
		}
	}

	if e.Action != "" {
		action := outcomeAction(out)
		got := action
		if action == "rejected" {
			got += fmt.Sprintf(" (HTTP %d: %s)", out.Status, printable(out.Reason))
		}
		check("action", got, e.Action, action == e.Action)
	}
	var trusts []envelope.Trust
	var kinds []string
	for _, f := range env.Untrusted {
		trusts = append(trusts, f.Author.Trust)
		for _, m := range f.Modifications {
			kinds = append(kinds, m.Kind)
		}
	}
	for _, m := range env.Event.Modifications {
		kinds = append(kinds, m.Kind)
	}
	text("rule", env.Policy.Rule, e.Rule)
	text("destination", out.Destination, e.Destination)
	text("min_trust", string(envelope.Lowest(trusts)), e.MinTrust)
	set("redacted", env.Policy.Redacted, e.Redacted)
	set("modifications", kinds, e.Modifications)
	for _, field := range sortedKeys(e.Trust) {
		text("trust of "+show(field), fieldTrust(env, field), e.Trust[field])
	}
	return failures
}

// fieldTrust is the trust of the named field, or a text that is no trust
// level when there is no such field.
func fieldTrust(env *envelope.Envelope, name string) string {
	var levels []string
	for _, f := range env.Untrusted {
		if f.Name == name {
			levels = append(levels, string(f.Author.Trust))
		}
	}
	if len(levels) == 0 {
		return "no such field"
	}
	return strings.Join(distinct(levels), ", ")
}

func reportCases(w io.Writer, results []caseResult, asJSON bool) error {
	failed := 0
	for _, r := range results {
		if !r.Passed {
			failed++
		}
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Passed int          `json:"passed"`
			Failed int          `json:"failed"`
			Cases  []caseResult `json:"cases"`
		}{len(results) - failed, failed, results}); err != nil {
			return err
		}
	} else {
		printCases(w, results)
		fmt.Fprintf(w, "\n%d cases: %d passed, %d failed\n", len(results), len(results)-failed, failed)
	}
	if failed > 0 {
		return errCasesFailed
	}
	return nil
}

func printCases(w io.Writer, results []caseResult) {
	for _, r := range results {
		status := "ok  "
		if !r.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(w, "%s  %s", status, show(r.Name))
		if len(r.FailedDetectors) > 0 {
			fmt.Fprintf(w, "  (detectors failed: %s)", showList(r.FailedDetectors))
		}
		fmt.Fprintln(w)
		for _, f := range r.Failures {
			fmt.Fprintf(w, "        %s:\n          got:  %s\n          want: %s\n", f.Expectation, f.Got, f.Want)
		}
	}
}

// show makes a value safe to print. Unlike printable it keeps what it
// escapes visible, so two values that differ never look the same.
func show(s string) string {
	if s == "" {
		return "none"
	}
	if printable(s) != s {
		return strconv.Quote(s)
	}
	return s
}

func showList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	shown := make([]string, len(items))
	for i, s := range items {
		shown[i] = show(s)
	}
	return strings.Join(shown, ", ")
}

// distinct returns the items sorted, each once.
func distinct(items []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(items)))
}

func sortedKeys(m map[string]string) []string {
	return slices.Sorted(maps.Keys(m))
}
