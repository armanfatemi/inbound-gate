// Command gate is the Inbound Gate server and its operator tools.
package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/armanfatemi/inbound-gate/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// errUsage marks a command-line mistake (exit code 2).
var errUsage = errors.New("usage")

// errPartial means some of the requested changes were made and others were
// not (exit code 3).
var errPartial = errors.New("partly done")

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, args []string, stdout, stderr io.Writer) error
}

func commands() []command {
	return []command{
		{"serve", "run the gate", cmdServe},
		{"validate", "check a config file and print what it sets up", cmdValidate},
		{"test", "show what the gate would do with a payload, without sending anything", cmdTest},
		{"check", "decide on the event of a GitHub Actions run, without a server", cmdCheck},
		{"quarantine", "list, show, release or drop held events", cmdQuarantine},
		{"send", "sign a payload as a source would and post it to a running gate", cmdSend},
		{"init", "print a starter config", cmdInit},
		{"version", "print the version", cmdVersion},
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	case "--version", "-v":
		args[0] = "version"
	}
	for _, c := range commands() {
		if c.name != args[0] {
			continue
		}
		err := c.run(ctx, args[1:], stdout, stderr)
		switch {
		case err == nil:
			return 0
		case errors.Is(err, flag.ErrHelp):
			return 0
		case errors.Is(err, errNotDelivered):
			return exitNotDelivered
		case errors.Is(err, errCasesFailed):
			return exitCasesFailed
		case errors.Is(err, errUsage):
			fmt.Fprintf(stderr, "gate %s: %v\n", c.name, err)
			return 2
		case errors.Is(err, errPartial):
			fmt.Fprintf(stderr, "gate %s: %v\n", c.name, err)
			return 3
		default:
			fmt.Fprintf(stderr, "gate %s: %v\n", c.name, err)
			return 1
		}
	}
	fmt.Fprintf(stderr, "gate: unknown command %q\n\n", args[0])
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprint(w, "gate receives webhooks for an AI agent and forwards a cleaned, labelled, signed envelope.\n\nUsage:\n  gate <command> [flags]\n\nCommands:\n")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-11s %s\n", c.name, c.summary)
	}
	fmt.Fprint(w, "\nRun 'gate <command> -h' for a command's flags.\n")
}

func cmdVersion(_ context.Context, _ []string, stdout, _ io.Writer) error {
	fmt.Fprintln(stdout, "gate", version.Version)
	return nil
}

//go:embed starter.yaml
var starter string

func cmdInit(_ context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("init", stderr, "Print a starter config. Typical use: gate init > gate.yaml")
	if err := parse(fs, args); err != nil {
		return err
	}
	fmt.Fprint(stdout, starter)
	return nil
}

// newFlags creates a FlagSet whose errors are returned, not printed twice.
func newFlags(name string, out io.Writer, about string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprintf(out, "%s\n\nFlags:\n", about)
		fs.PrintDefaults()
	}
	return fs
}

// parse lets flags and positional arguments come in any order, so
// "gate quarantine release ID --config x" works as well as the reverse.
func parse(fs *flag.FlagSet, args []string) error {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return err
			}
			return fmt.Errorf("%w: %v", errUsage, err)
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
	return fs.Parse(append([]string{"--"}, positional...))
}

func configFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("GATE_CONFIG")
	if def == "" {
		def = "gate.yaml"
	}
	return fs.String("config", def, "config file (or set GATE_CONFIG)")
}
