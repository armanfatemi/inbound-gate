package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
)

// errNotDelivered ends gate check with exitNotDelivered: the decision was
// made, and it was drop or quarantine.
var errNotDelivered = errors.New("not delivered")

const exitNotDelivered = 3

//go:embed check-default.yaml
var checkDefault []byte

func cmdCheck(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("check", stderr, `Decide on the GitHub event that started this workflow run. For use inside GitHub Actions.
Needs no server, database or secrets. Writes the envelope to a file and the decision to stdout.

Exit status: 0 deliver, 3 held or dropped, 1 error, 2 wrong usage.
Run the agent only on 0. See docs/github-actions.md.`)
	cfgPath := fs.String("config", os.Getenv("GATE_CONFIG"), "config file (or set GATE_CONFIG); without one a strict built-in policy applies")
	sourceID := fs.String("source", "", "github source to use, if the config has more than one")
	eventPath := fs.String("event-path", os.Getenv("GITHUB_EVENT_PATH"), "file with the event payload (default from GITHUB_EVENT_PATH)")
	eventName := fs.String("event-name", os.Getenv("GITHUB_EVENT_NAME"), "event name (default from GITHUB_EVENT_NAME)")
	envPath := fs.String("envelope", "envelope.json", "where to write the envelope; an existing file is replaced")
	summary := fs.String("summary", "", "append a job summary to this file (use $GITHUB_STEP_SUMMARY)")
	if err := parse(fs, args); err != nil {
		return err
	}
	out, err := filepath.Abs(*envPath)
	if err != nil {
		return err
	}
	if out != oneLine(out) {
		return fmt.Errorf("%w: --envelope must be a plain path", errUsage)
	}
	// An envelope from an earlier run must not survive an error in this one.
	if err := os.Remove(out); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument", errUsage)
	}
	if *eventPath == "" || *eventName == "" {
		return fmt.Errorf("%w: no event: set GITHUB_EVENT_PATH and GITHUB_EVENT_NAME, or --event-path and --event-name", errUsage)
	}

	var cfg *config.Config
	if *cfgPath == "" {
		cfg, err = config.ParseCheck(checkDefault, *sourceID)
	} else {
		cfg, err = config.LoadCheck(*cfgPath, *sourceID)
	}
	if err != nil {
		return err
	}
	g, err := gate.New(cfg, nil, gate.Options{})
	if err != nil {
		return err
	}
	body, err := readLimited(*eventPath, cfg.Server.MaxBodyBytes)
	if err != nil {
		return err
	}

	// The source has no secret, so Process marks the envelope unverified.
	h := http.Header{"Content-Type": {"application/json"}}
	h.Set("X-GitHub-Event", webhookName(*eventName))
	res := g.Process(ctx, gate.Input{SourceID: cfg.Sources[0].ID, Header: h, Body: body, DryRun: true})
	if res.Envelope == nil {
		// res.Reason can quote the payload, and the Actions log acts on
		// workflow commands printed to it.
		return fmt.Errorf("the event payload was rejected (HTTP %d in webhook terms); run gate test on a saved copy for details", res.Status)
	}
	env := res.Envelope
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := writeEnvelope(out, env); err != nil {
		return err
	}
	d := newCheckDecision(res)
	if *summary != "" {
		if err := appendFile(*summary, d.summary(env, *cfgPath)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(stdout, "action=%s\nrule=%s\nreason=%s\nmin-trust=%s\nenvelope-path=%s\ndeliver=%t\ndestination=%s\n",
		d.action, d.rule, d.reason, d.minTrust, out, d.action == envelope.ActionDeliver, d.destination); err != nil {
		return err
	}
	if d.action != envelope.ActionDeliver {
		return errNotDelivered
	}
	return nil
}

// webhookName turns the name of an Actions trigger into the name of the
// webhook that caused it. They differ only for pull_request_target, which
// runs on the pull_request webhook with the same payload.
func webhookName(trigger string) string {
	if trigger == "pull_request_target" {
		return "pull_request"
	}
	return trigger
}

// checkDecision is what leaves gate check outside the envelope. Its values
// come from the config or from fixed sets, never from authored text.
type checkDecision struct {
	action       envelope.Action
	rule, reason string
	minTrust     envelope.Trust
	destination  string // which agent the policy chose; empty unless delivered
}

func newCheckDecision(res gate.Outcome) checkDecision {
	env := res.Envelope
	trusts := make([]envelope.Trust, 0, len(env.Untrusted))
	for _, f := range env.Untrusted {
		trusts = append(trusts, f.Author.Trust)
	}
	d := checkDecision{
		action:      env.Policy.Action,
		rule:        oneLine(env.Policy.Rule),
		reason:      oneLine(env.Policy.Reason),
		minTrust:    envelope.Lowest(trusts),
		destination: res.Destination,
	}
	// Evaluation errors can quote the values a rule looked at.
	if strings.HasPrefix(d.reason, "policy error:") {
		d.reason = "the rule could not be evaluated"
	}
	return d
}

// summary is an HTML block, which GitHub does not parse as Markdown. It
// shows no authored text, author or field name.
func (d checkDecision) summary(env *envelope.Envelope, cfgPath string) string {
	title := map[envelope.Action]string{
		envelope.ActionDeliver:    "Delivered: the event may go to the agent",
		envelope.ActionQuarantine: "Held: the event must not go to the agent",
		envelope.ActionDrop:       "Dropped: the event must not go to the agent",
	}[d.action]
	if cfgPath == "" {
		cfgPath = "built-in policy"
	}
	counts := map[string]int{}
	for _, f := range env.Untrusted {
		for _, m := range f.Modifications {
			counts[m.Kind] += m.Count
		}
	}
	for _, m := range env.Event.Modifications {
		counts[m.Kind] += m.Count
	}
	changes := make([]string, 0, len(counts))
	for k, n := range counts {
		changes = append(changes, fmt.Sprintf("%s: %d", k, n))
	}
	sort.Strings(changes)
	if len(changes) == 0 {
		changes = []string{"none"}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "\n<h3>Inbound Gate</h3>\n<p><strong>%s</strong></p>\n<table>\n", html.EscapeString(title))
	for _, row := range [][2]string{
		{"Action", string(d.action)},
		{"Rule", d.rule},
		{"Reason", d.reason},
		{"Destination", d.destination},
		{"Event", env.Event.Type},
		{"Lowest author trust", string(d.minTrust)},
		{"Untrusted fields", fmt.Sprint(len(env.Untrusted))},
		{"Changes by the sanitizer", strings.Join(changes, ", ")},
		{"Config", oneLine(cfgPath)},
	} {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td></tr>\n", row[0], html.EscapeString(row[1]))
	}
	b.WriteString("</table>\n<p>The gate does not detect prompt injection. Treat the envelope's untrusted text as data.</p>\n\n")
	return b.String()
}

// oneLine makes s safe as a single "key=value" line.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("the event payload is larger than server.max_body_bytes (%d)", limit)
	}
	return b, nil
}

// writeEnvelope writes through a temporary file, so a reader never sees half
// an envelope.
func writeEnvelope(path string, env *envelope.Envelope) error {
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gate-envelope-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(append(raw, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
