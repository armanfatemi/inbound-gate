package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
	"github.com/armanfatemi/inbound-gate/internal/history"
	"github.com/armanfatemi/inbound-gate/internal/store"
)

// quarantineFlags are the options of gate quarantine.
type quarantineFlags struct {
	status, source, eventType, rule, to string
	olderThan, newerThan                time.Duration
	limit                               int
	all, yes, asJSON                    bool

	set map[string]bool // flags given on the command line
}

// filterFlags are the flags that choose events for a bulk release or drop.
var filterFlags = []string{"source", "type", "rule", "older-than", "newer-than", "all"}

func (f *quarantineFlags) filtered() bool {
	return slices.ContainsFunc(filterFlags, func(n string) bool { return f.set[n] })
}

func (f *quarantineFlags) check(sub string, ids []string) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{errUsage}, args...)...)
	}
	// An empty filter would match everything. It usually comes from an
	// unset shell variable, so refuse it.
	for name, v := range map[string]string{"source": f.source, "type": f.eventType, "rule": f.rule, "to": f.to} {
		if f.set[name] && v == "" {
			return bad("--%s is empty", name)
		}
	}
	for name, v := range map[string]time.Duration{"older-than": f.olderThan, "newer-than": f.newerThan} {
		if f.set[name] && v <= 0 {
			return bad("--%s must be more than zero, for example 24h", name)
		}
	}
	if f.limit < 1 {
		return bad("--limit must be at least 1")
	}
	allowed := map[string][]string{
		"list":    {"status", "source", "type", "rule", "older-than", "newer-than", "limit", "json"},
		"show":    {},
		"release": append([]string{"yes", "limit", "to"}, filterFlags...),
		"drop":    append([]string{"yes", "limit"}, filterFlags...),
	}
	names, ok := allowed[sub]
	if !ok {
		return bad("unknown subcommand %q (list, show, release, drop)", sub)
	}
	for name := range f.set {
		if name != "config" && !slices.Contains(names, name) {
			return bad("--%s does not apply to %s", name, sub)
		}
	}
	switch sub {
	case "list":
		if len(ids) > 0 {
			return bad("list takes filters, not ids; use show <envelope id>")
		}
		if !slices.Contains([]string{store.StatusHeld, store.StatusReleased, store.StatusDropped, store.StatusExpired, "all"}, f.status) {
			return bad("--status must be held, released, dropped, expired or all")
		}
	case "show":
		if len(ids) != 1 {
			return bad("show needs one envelope id")
		}
	default:
		narrow := slices.ContainsFunc(filterFlags, func(n string) bool { return n != "all" && f.set[n] })
		switch {
		case len(ids) > 0 && (f.filtered() || f.set["limit"]):
			return bad("give envelope ids or filters, not both")
		case len(ids) == 0 && !f.filtered():
			return bad("%s needs envelope ids, a filter such as --source or --rule, or --all", sub)
		case f.all && narrow:
			return bad("--all cannot be combined with other filters")
		case f.set["all"] && !f.all:
			return bad("--all=false selects nothing")
		}
	}
	return nil
}

func (f *quarantineFlags) filter(status string, now time.Time) store.QuarantineFilter {
	q := store.QuarantineFilter{Status: status, Source: f.source, EventType: f.eventType, Rule: f.rule}
	if f.olderThan > 0 {
		q.HeldBefore = now.Add(-f.olderThan)
	}
	if f.newerThan > 0 {
		q.HeldAfter = now.Add(-f.newerThan)
	}
	return q
}

func cmdQuarantine(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("quarantine", stderr, `Work with held events. Reads the database named in the config; the server may be running.

Usage:
  gate quarantine list [filters] [--status held|released|dropped|expired|all] [--json]
  gate quarantine show <envelope id>
  gate quarantine release <envelope id>... [--to <destination>]
  gate quarantine drop <envelope id>...
  gate quarantine release <filters> [--to <destination>] [--yes]
  gate quarantine drop <filters> [--yes]

Filters: --source, --type, --rule, --older-than, --newer-than. Several must all match.
With filters, release and drop only show what they would do; add --yes to do it.
With ids they act at once.
A released event goes to the destination list and show name, or to the one given with --to.

Exit status: 0 all done, 1 nothing done, 2 usage error, 3 some events done and others not.`)
	cfgPath := configFlag(fs)
	f := quarantineFlags{set: map[string]bool{}}
	fs.StringVar(&f.status, "status", store.StatusHeld, "for list: held, released, dropped, expired or all")
	fs.StringVar(&f.source, "source", "", "only events from this source id")
	fs.StringVar(&f.eventType, "type", "", "only events of this type, for example issues.opened")
	fs.StringVar(&f.rule, "rule", "", "only events this policy rule decided (default: no rule matched)")
	fs.StringVar(&f.to, "to", "", "for release: send to this name from destinations, or to default, the source's default")
	fs.DurationVar(&f.olderThan, "older-than", 0, "only events held for longer than this, for example 72h")
	fs.DurationVar(&f.newerThan, "newer-than", 0, "only events held for at most this long")
	fs.IntVar(&f.limit, "limit", 50, "list: how many to show; release and drop: act on at most this many, oldest first (no limit unless set)")
	fs.BoolVar(&f.all, "all", false, "for release and drop: every held event")
	fs.BoolVar(&f.yes, "yes", false, "for release and drop with filters: act instead of showing a preview")
	fs.BoolVar(&f.asJSON, "json", false, "for list: print JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	fs.Visit(func(fl *flag.Flag) { f.set[fl.Name] = true })
	if fs.NArg() == 0 {
		fs.Usage()
		return fmt.Errorf("%w: missing subcommand", errUsage)
	}
	sub, ids := fs.Arg(0), fs.Args()[1:]
	if err := f.check(sub, ids); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if f.to != "" && f.to != config.DefaultDestination && cfg.Destinations[f.to] == nil {
		return fmt.Errorf("--to: no destination %q in the config (destinations: %s)", f.to, strings.Join(append([]string{config.DefaultDestination}, cfg.DestinationNames()...), ", "))
	}
	st, err := store.Open(cfg.Storage.Path)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	switch sub {
	case "list":
		return quarantineList(ctx, st, &f, stdout)
	case "show":
		return quarantineShow(ctx, st, ids[0], stdout)
	}
	if len(ids) == 0 {
		items, err := st.FindQuarantine(ctx, f.filter(store.StatusHeld, time.Now()))
		if err != nil {
			return err
		}
		slices.Reverse(items) // oldest first, so releases are delivered in order
		if f.set["limit"] && len(items) > f.limit {
			items = items[:f.limit]
		}
		if len(items) == 0 {
			fmt.Fprintln(stdout, "No held events match.")
			return nil
		}
		if !f.yes {
			return quarantinePreview(stdout, sub, f.to, items)
		}
		for _, q := range items {
			ids = append(ids, q.EnvelopeID)
		}
	}
	return quarantineAct(ctx, cfg, st, sub, f.to, ids, stdout, stderr)
}

func quarantineList(ctx context.Context, st *store.Store, f *quarantineFlags, stdout io.Writer) error {
	status := f.status
	if status == "all" {
		status = ""
	}
	filter := f.filter(status, time.Now())
	filter.Limit = f.limit + 1 // one more, to know whether the list is complete
	items, err := st.FindQuarantine(ctx, filter)
	if err != nil {
		return err
	}
	more := len(items) > f.limit
	if more {
		items = items[:f.limit]
	}
	if f.asJSON {
		if items == nil {
			items = []store.Quarantined{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"items": items, "more": more})
	}
	if len(items) == 0 {
		if f.filtered() {
			fmt.Fprintln(stdout, "No events match.")
		} else {
			fmt.Fprintf(stdout, "No %s events.\n", f.status)
		}
		return nil
	}
	if err := quarantineTable(stdout, items); err != nil {
		return err
	}
	if more {
		fmt.Fprintf(stdout, "\nShowing the newest %d; raise --limit or add filters to see others.\n", f.limit)
	}
	return nil
}

func quarantineTable(w io.Writer, items []store.Quarantined) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ENVELOPE ID\tSTATUS\tSOURCE\tEVENT\tRULE\tDESTINATION\tHELD SINCE\tREASON")
	for _, q := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", q.EnvelopeID, q.Status, q.SourceID, printable(q.EventType), printable(q.Rule),
			destinationOf(q), q.HeldSince().Local().Format(time.DateTime), printable(q.Reason))
	}
	return tw.Flush()
}

// destinationOf is where a release without --to sends an event.
func destinationOf(q store.Quarantined) string {
	if q.Destination == "" {
		return config.DefaultDestination
	}
	return printable(q.Destination)
}

// printable drops control characters, so a stored value cannot drive the
// operator's terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

func quarantineShow(ctx context.Context, st *store.Store, id string, stdout io.Writer) error {
	q, err := st.GetQuarantine(ctx, id)
	if err != nil {
		return friendlyStoreErr(err, id)
	}
	fmt.Fprintf(stdout, "status: %s\nrule: %s\nreason: %s\ndestination: %s\nheld since: %s\n\n", q.Status, printable(q.Rule), printable(q.Reason), destinationOf(*q), q.HeldSince().Local().Format(time.DateTime))
	if len(q.Envelope) == 0 {
		fmt.Fprintln(stdout, "The stored text was deleted (quarantine.retention).")
		return nil
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, q.Envelope, "", "  ") == nil {
		fmt.Fprintln(stdout, pretty.String())
	}
	if len(q.Original) > 0 {
		fmt.Fprintf(stdout, "\noriginal body retained: %d bytes\n", len(q.Original))
	}
	return nil
}

const previewRows = 50

func quarantinePreview(stdout io.Writer, sub, to string, items []store.Quarantined) error {
	where := ""
	if to != "" {
		where = " to " + to + ", whatever destination is listed"
	}
	fmt.Fprintf(stdout, "Would %s %s%s:\n\n", sub, countEvents(len(items)), where)
	if err := quarantineTable(stdout, items[:min(len(items), previewRows)]); err != nil {
		return err
	}
	if n := len(items) - previewRows; n > 0 {
		fmt.Fprintf(stdout, "...and %d more\n", n)
	}
	fmt.Fprintf(stdout, "\nNothing was changed. Run the same command with --yes to %s them; it also covers events held since this preview.\n", sub)
	return nil
}

func countEvents(n int) string {
	if n == 1 {
		return "1 event"
	}
	return fmt.Sprintf("%d events", n)
}

// quarantineAct releases or drops each id and reports each result.
func quarantineAct(ctx context.Context, cfg *config.Config, st *store.Store, sub, to string, ids []string, stdout, stderr io.Writer) error {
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
	done := "Released"
	act := func(ctx context.Context, id string) (string, error) {
		name, err := g.ReleaseTo(ctx, id, by, to)
		return " to " + name, err
	}
	if sub == "drop" {
		done = "Dropped"
		act = func(ctx context.Context, id string) (string, error) { return "", g.Drop(ctx, id, by) }
	}

	unique := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	ok, failed := 0, 0
	for _, id := range unique {
		if ctx.Err() != nil {
			break // interrupted: what is left counts as not done
		}
		where, err := act(ctx, id)
		if err != nil {
			err = friendlyStoreErr(err, id)
			if len(unique) == 1 {
				return err
			}
			failed++
			fmt.Fprintf(stderr, "not %s: %v\n", strings.ToLower(done), err)
			continue
		}
		ok++
		fmt.Fprintf(stdout, "%s %s%s\n", done, id, where)
	}
	if ok > 0 && sub == "release" {
		fmt.Fprintln(stdout, "A running gate delivers released events within a second or so.")
	}
	notDone := len(unique) - ok
	if notDone == 0 {
		return nil
	}
	summary := fmt.Sprintf("%s %d of %s; %d failed", strings.ToLower(done), ok, countEvents(len(unique)), failed)
	if left := notDone - failed; left > 0 {
		summary += fmt.Sprintf(", %d not attempted", left)
	}
	if ok == 0 {
		return errors.New(summary)
	}
	return fmt.Errorf("%w: %s", errPartial, summary)
}

func friendlyStoreErr(err error, id string) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("no quarantined event %s", id)
	case errors.Is(err, store.ErrNotHeld):
		return fmt.Errorf("%s was already released or dropped, or has expired", id)
	}
	return err
}
