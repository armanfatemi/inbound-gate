package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/auth"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
	"github.com/armanfatemi/inbound-gate/internal/history"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

const tokenWarning = "scheme token does not cover the body: changed bodies are not detected, and anyone who sees one request can send others; use a signing scheme if the sender offers one"

func cmdValidate(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("validate", stderr, "Check a config file, including policy expressions and field paths.")
	cfgPath := configFlag(fs)
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := gate.New(cfg, nil, gate.Options{}); err != nil {
		return fmt.Errorf("%s: %w", *cfgPath, err)
	}
	fmt.Fprintf(stdout, "%s is valid.\n\n", *cfgPath)
	fmt.Fprintf(stdout, "Webhooks:  %s\n", cfg.Server.Listen)
	for _, s := range cfg.Sources {
		signed := "signed"
		switch {
		case s.TokenOnly():
			signed = "TOKEN ONLY"
		case !s.Signed():
			signed = "UNSIGNED"
		}
		if s.Rotating() {
			signed += ", rotation active (the previous secret is accepted too)"
		}
		fmt.Fprintf(stdout, "  POST /in/%-20s %-8s %s\n", s.ID, s.Kind, signed)
	}
	for _, s := range cfg.Sources {
		if s.TokenOnly() {
			fmt.Fprintf(stdout, "Warning:   %s: %s\n", s.ID, tokenWarning)
		}
	}
	fmt.Fprintf(stdout, "Deliver:   %s\n", cfg.Deliver.URL)
	for _, name := range cfg.DestinationNames() {
		signing := "own signing secret"
		if with := sharedSecret(cfg, name); len(with) > 0 {
			signing = "SHARES a signing secret with " + strings.Join(with, ", ")
		}
		fmt.Fprintf(stdout, "  to %-21s %s (%s)\n", name, config.SafeURL(cfg.Destinations[name].URL), signing)
	}
	fmt.Fprintf(stdout, "Policy:    %d rules, default %s\n", len(cfg.Policy.Rules), cfg.Policy.Default)
	for _, r := range cfg.Policy.Rules {
		when := r.When
		if when == "" {
			when = "(always)"
		}
		if r.To != "" {
			when += "  -> " + r.To
		}
		fmt.Fprintf(stdout, "  %-24s %-10s %s\n", r.Name, r.Action, when)
	}
	if cfg.UI.Enabled {
		access := "read-only, local only"
		if cfg.Server.AdminToken != "" {
			access = "sign-in with the admin token"
		}
		fmt.Fprintf(stdout, "Web UI:    http://%s/ui/ (%s), history kept %s, at most %d events\n", localAddr(cfg.Server.AdminListen), access, cfg.UI.Retention.D(), cfg.UI.MaxEvents)
	}
	if len(cfg.Detectors) > 0 {
		fmt.Fprintf(stdout, "Detectors: %d\n", len(cfg.Detectors))
		for _, d := range cfg.Detectors {
			fmt.Fprintf(stdout, "  %-24s on_error %s, timeout %s\n", d.Name, d.OnError, d.Timeout.D())
		}
	}
	return nil
}

func cmdTest(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("test", stderr, `Show what the gate would do with a payload. Nothing is stored, delivered or audited.

Examples:
  gate test --source github --event issues --payload issue.json
  gate test --source helpdesk --payload ticket.json --headers headers.json --expect quarantine`)
	cfgPath := configFlag(fs)
	sourceID := fs.String("source", "", "source id from the config (required)")
	payload := fs.String("payload", "", "file with the request body (required; - for stdin)")
	headersFile := fs.String("headers", "", "file with request headers: a JSON object or 'Name: value' lines")
	event := fs.String("event", "", "GitHub event name, sets X-GitHub-Event (github sources; slack payloads name their own event)")
	verify := fs.Bool("verify", false, "check the signature in the headers instead of skipping it")
	expect := fs.String("expect", "", "exit with status 1 unless the action is this (deliver, drop, quarantine, rejected, handshake)")
	asJSON := fs.Bool("json", false, "print only the envelope as JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *sourceID == "" || *payload == "" {
		return fmt.Errorf("%w: --source and --payload are required", errUsage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	src := cfg.SourceByID(*sourceID)
	if src == nil {
		return fmt.Errorf("%w: no source %q in %s", errUsage, *sourceID, *cfgPath)
	}
	body, err := readInput(*payload)
	if err != nil {
		return err
	}
	h := http.Header{"Content-Type": {"application/json"}}
	if *headersFile != "" {
		if err := readHeaders(*headersFile, h); err != nil {
			return err
		}
	}
	if *event != "" {
		h.Set("X-GitHub-Event", *event)
	}
	if src.Kind == config.KindGitHub && h.Get("X-GitHub-Event") == "" {
		return fmt.Errorf("%w: github sources need --event (for example issues, issue_comment, pull_request)", errUsage)
	}

	st, err := store.Open(":memory:")
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	g, err := gate.New(cfg, st, gate.Options{})
	if err != nil {
		return err
	}
	out := g.Process(ctx, gate.Input{SourceID: *sourceID, Header: h, Body: body, SkipVerify: !*verify, DryRun: true})

	action := "rejected"
	if out.Envelope != nil {
		action = string(out.Envelope.Policy.Action)
	} else if out.Reply != "" {
		action = "handshake"
	}
	if *asJSON && out.Envelope != nil {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out.Envelope)
	} else {
		printTestResult(stdout, cfg, src, out, *verify)
	}
	if *expect != "" && *expect != action {
		return fmt.Errorf("expected %s, got %s", *expect, action)
	}
	if action == "rejected" && *expect == "" {
		return fmt.Errorf("rejected with HTTP %d", out.Status)
	}
	return nil
}

func printTestResult(w io.Writer, cfg *config.Config, src *config.Source, out gate.Outcome, verify bool) {
	sig := "skipped (use --verify to check it)"
	if verify {
		sig = "verified"
		if src.TokenOnly() {
			sig = "not used: the token matched, but it does not cover the body"
		}
	}
	if out.Reply != "" {
		fmt.Fprintf(w, "handshake: HTTP %d, answered with %q; no event is created\n", out.Status, out.Reply)
		return
	}
	if out.Envelope == nil {
		fmt.Fprintf(w, "rejected:  HTTP %d: %s\n", out.Status, out.Reason)
		return
	}
	e := out.Envelope
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "source:\t%s (%s), signature %s\n", src.ID, src.Kind, sig)
	fmt.Fprintf(tw, "event:\t%s\n", e.Event.Type)
	reason := e.Policy.Reason
	if reason == "" {
		reason = "-"
	}
	fmt.Fprintf(tw, "decision:\t%s, rule %q, reason: %s\n", strings.ToUpper(string(e.Policy.Action)), e.Policy.Rule, reason)
	if out.Destination != "" {
		url := src.DeliverURL
		if d := cfg.Destinations[out.Destination]; d != nil {
			url = d.URL
		}
		fmt.Fprintf(tw, "destination:\t%s (%s)\n", out.Destination, config.SafeURL(url))
	}
	for _, d := range e.Detectors {
		if d.Error != "" {
			fmt.Fprintf(tw, "detector:\t%s failed: %s\n", d.Detector, d.Error)
		} else {
			fmt.Fprintf(tw, "detector:\t%s score %.2f %v\n", d.Detector, d.Score, d.Labels)
		}
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\nuntrusted fields (%d):\n", len(e.Untrusted))
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, f := range e.Untrusted {
		var notes []string
		for _, m := range f.Modifications {
			notes = append(notes, fmt.Sprintf("%s=%d", m.Kind, m.Count))
		}
		if f.Redacted {
			notes = append(notes, "REDACTED")
		}
		if len(notes) == 0 {
			notes = []string{"unchanged"}
		}
		author := f.Author.ID
		if author == "" {
			author = "?"
		}
		fmt.Fprintf(tw, "  %s\t%s (%s)\t%s\n", f.Name, author, f.Author.Trust, strings.Join(notes, ", "))
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\nstructural values: %d\n\nenvelope:\n", len(e.Event.Structural))
	b, _ := json.MarshalIndent(e, "", "  ")
	fmt.Fprintln(w, string(b))
}

func readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

// readHeaders accepts {"Name": "value"} JSON or "Name: value" lines.
func readHeaders(path string, h http.Header) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("{")) {
		var m map[string]string
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return fmt.Errorf("headers file: %w", err)
		}
		for k, v := range m {
			h.Set(k, v)
		}
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return fmt.Errorf("headers file: %q is not 'Name: value'", line)
		}
		h.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return sc.Err()
}

func cmdQuarantine(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("quarantine", stderr, `Work with held events. Reads the database named in the config; the server may be running.

Usage:
  gate quarantine list [--status held|released|dropped|all]
  gate quarantine show <envelope id>
  gate quarantine release <envelope id> [--to <destination>]
  gate quarantine drop <envelope id>`)
	cfgPath := configFlag(fs)
	status := fs.String("status", "held", "for list: held, released, dropped or all")
	limit := fs.Int("limit", 50, "for list: how many to show")
	to := fs.String("to", "", "for release: a name from destinations, or default for the source's default (default: where it is held for)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return fmt.Errorf("%w: missing subcommand", errUsage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Storage.Path)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	sub, rest := fs.Arg(0), fs.Args()[1:]
	if *to != "" && sub != "release" {
		return fmt.Errorf("%w: --to is only for release", errUsage)
	}
	needID := func() (string, error) {
		if len(rest) != 1 {
			return "", fmt.Errorf("%w: %s needs one envelope id", errUsage, sub)
		}
		return rest[0], nil
	}
	switch sub {
	case "list":
		s := *status
		if s == "all" {
			s = ""
		}
		items, err := st.ListQuarantine(ctx, s, *limit)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			fmt.Fprintf(stdout, "No %s events.\n", *status)
			return nil
		}
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ENVELOPE ID\tSTATUS\tSOURCE\tEVENT\tHELD SINCE\tREASON")
		for _, q := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", q.EnvelopeID, q.Status, q.SourceID, q.EventType, q.CreatedAt.Local().Format(time.DateTime), q.Reason)
		}
		return tw.Flush()
	case "show":
		id, err := needID()
		if err != nil {
			return err
		}
		q, err := st.GetQuarantine(ctx, id)
		if err != nil {
			return friendlyStoreErr(err, id)
		}
		dest := q.Destination
		if dest == "" {
			dest = config.DefaultDestination
		}
		fmt.Fprintf(stdout, "status: %s\nreason: %s\nheld since: %s\ndestination: %s\n\n", q.Status, q.Reason, q.CreatedAt.Local().Format(time.DateTime), dest)
		var pretty bytes.Buffer
		if json.Indent(&pretty, q.Envelope, "", "  ") == nil {
			fmt.Fprintln(stdout, pretty.String())
		}
		if len(q.Original) > 0 {
			fmt.Fprintf(stdout, "\noriginal body retained: %d bytes\n", len(q.Original))
		}
		return nil
	case "release", "drop":
		id, err := needID()
		if err != nil {
			return err
		}
		// With the UI on, record the action in its event history too.
		logger := audit.New(false)
		if cfg.UI.Enabled {
			hist, err := history.Open(ctx, st.DB(), history.Options{Retention: cfg.UI.Retention.D(), MaxEvents: cfg.UI.MaxEvents, StoreContent: *cfg.UI.StoreContent})
			if err != nil {
				return err
			}
			logger.AddSink(func(r audit.Record) { _ = hist.Write(ctx, r) })
		}
		g, err := gate.New(cfg, st, gate.Options{Audit: logger})
		if err != nil {
			return err
		}
		by := "cli"
		if u := os.Getenv("USER"); u != "" {
			by = "cli:" + u
		}
		if sub == "release" {
			err = g.ReleaseTo(ctx, id, by, *to)
		} else {
			err = g.Drop(ctx, id, by)
		}
		if err != nil {
			return friendlyStoreErr(err, id)
		}
		if sub == "release" {
			fmt.Fprintf(stdout, "Released %s; a running gate will deliver it within a second.\n", id)
		} else {
			fmt.Fprintf(stdout, "Dropped %s.\n", id)
		}
		return nil
	}
	return fmt.Errorf("%w: unknown subcommand %q (list, show, release, drop)", errUsage, sub)
}

func friendlyStoreErr(err error, id string) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no quarantined event %s", id)
	case errors.Is(err, store.ErrNotHeld):
		return fmt.Errorf("%s was already released or dropped", id)
	}
	return err
}

func cmdSend(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("send", stderr, `Sign a payload with a source's secret, as the real sender would, and post it to a running gate.
For local testing and demos.

Example:
  gate send --source github --event issues --payload examples/github-issue-agent/payloads/issue-hidden-comment.json`)
	cfgPath := configFlag(fs)
	sourceID := fs.String("source", "", "source id from the config (required)")
	payload := fs.String("payload", "", "file with the request body (required; - for stdin)")
	event := fs.String("event", "", "event name: X-GitHub-Event for github sources, or the event_type header for generic ones; not used for slack")
	target := fs.String("url", "", "gate base URL (default: from server.listen)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *sourceID == "" || *payload == "" {
		return fmt.Errorf("%w: --source and --payload are required", errUsage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	src := cfg.SourceByID(*sourceID)
	if src == nil {
		return fmt.Errorf("%w: no source %q in %s", errUsage, *sourceID, *cfgPath)
	}
	body, err := readInput(*payload)
	if err != nil {
		return err
	}
	base := *target
	if base == "" {
		base = "http://" + localAddr(cfg.Server.Listen)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/in/"+src.ID, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	switch src.Kind {
	case config.KindGitHub:
		if *event == "" {
			return fmt.Errorf("%w: github sources need --event", errUsage)
		}
		req.Header.Set("X-GitHub-Event", *event)
		req.Header.Set("X-GitHub-Delivery", randomID())
	case config.KindSlack:
		// The signature headers are all it needs.
	default:
		if *event != "" && src.EventType.Header != "" {
			req.Header.Set(src.EventType.Header, *event)
		}
		if src.DeliveryID.Header != "" {
			req.Header.Set(src.DeliveryID.Header, randomID())
		}
	}
	// Last, so nothing above can replace a signed header.
	if s, ok := auth.ForSource(src).(auth.Signer); ok {
		s.SignRequest(req.Header, body, "msg_"+randomID(), time.Now())
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("is the gate running? %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	fmt.Fprintf(stdout, "%s %s\n", resp.Status, strings.TrimSpace(string(out)))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("gate answered %s", resp.Status)
	}
	return nil
}

func localAddr(listen string) string {
	if strings.HasPrefix(listen, ":") {
		return "localhost" + listen
	}
	return strings.Replace(listen, "0.0.0.0", "localhost", 1)
}

func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Compile-time check that the envelope package stays importable here.
var _ = envelope.SignatureHeader
