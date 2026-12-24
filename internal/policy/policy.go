// Package policy evaluates the operator's ordered rules against an event.
//
// Rules are CEL expressions. The first rule whose "when" is true decides.
// If no rule matches, the default action applies (quarantine unless the
// operator chose otherwise). A rule that fails to evaluate quarantines the
// event: errors never let content through.
package policy

import (
	"fmt"
	"regexp"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/jsonpath"
	"github.com/armanfatemi/inbound-gate/internal/sanitize"
)

// Input is what rules can see.
type Input struct {
	Source     envelope.Source
	EventType  string
	Structural map[string]any
	// StructuralMods are hidden characters removed from structural values;
	// they count toward sanitize totals and hidden_content.
	StructuralMods []envelope.StructuralModification
	Fields         []envelope.Field // sanitized
	Detectors      []envelope.DetectorResult
	BodyBytes      int
}

// Decision is the outcome for one event.
type Decision struct {
	Rule   string
	Action envelope.Action
	Reason string
	To     string           // named destination, or "" for the default; deliver only
	Redact []*regexp.Regexp // field-name patterns to redact; deliver only
}

// DefaultRule names the decision when no rule matched.
const DefaultRule = "default"

// hiddenKinds are sanitizer findings that mean someone tried to put text a
// human reviewer would not see.
var hiddenKinds = []string{
	sanitize.KindInvisible, sanitize.KindBidi, sanitize.KindTag, sanitize.KindVariation,
	sanitize.KindHTMLComment, sanitize.KindHiddenHTML, sanitize.KindActiveHTML,
	sanitize.KindMarkdownHidden, sanitize.KindLinkTitles, sanitize.KindEmptyLinks,
	sanitize.KindRoleTokens, sanitize.KindBracketsEscaped, sanitize.KindControl,
}

// HiddenKind reports whether a modification kind counts as hidden content.
func HiddenKind(kind string) bool {
	for _, k := range hiddenKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// ErrorReason starts the reason of a decision made because a rule failed to
// evaluate. What follows can quote the value the rule failed on, including
// authored text.
const ErrorReason = "policy error: "

type rule struct {
	name   string
	prg    cel.Program // nil means always matches
	action envelope.Action
	reason string
	to     string
	redact []*regexp.Regexp
}

// Engine is a compiled policy.
type Engine struct {
	rules     []rule
	def       envelope.Action
	detectors []string
}

// Variables lists the names rules can use, for documentation and errors.
var Variables = []string{"source", "event", "sender", "fields", "min_trust", "has_untrusted", "sanitize", "hidden_content", "detectors", "size"}

func newEnv() (*cel.Env, error) {
	dynMap := cel.MapType(cel.StringType, cel.DynType)
	return cel.NewEnv(
		cel.Variable("source", dynMap),
		cel.Variable("event", dynMap),
		cel.Variable("sender", cel.StringType),
		cel.Variable("fields", cel.ListType(dynMap)),
		cel.Variable("min_trust", cel.StringType),
		cel.Variable("has_untrusted", cel.BoolType),
		cel.Variable("sanitize", cel.MapType(cel.StringType, cel.IntType)),
		cel.Variable("hidden_content", cel.BoolType),
		cel.Variable("detectors", cel.MapType(cel.StringType, dynMap)),
		cel.Variable("size", cel.IntType),
		cel.OptionalTypes(),
		ext.Strings(),
		cel.Function("trust_at_least",
			cel.Overload("trust_at_least_string_string", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
				cel.BinaryBinding(func(a, b ref.Val) ref.Val {
					t, lvl := envelope.Trust(fmt.Sprint(a.Value())), envelope.Trust(fmt.Sprint(b.Value()))
					if !lvl.Valid() {
						return types.NewErr("trust_at_least: %q is not a trust level", lvl)
					}
					return types.Bool(t.Valid() && t.AtLeast(lvl))
				}))),
	)
}

// Compile checks and compiles the policy. detectorNames are the configured
// detectors, so rules can rely on detectors.<name> existing.
func Compile(p config.Policy, detectorNames []string) (*Engine, error) {
	env, err := newEnv()
	if err != nil {
		return nil, err
	}
	e := &Engine{def: envelope.Action(p.Default), detectors: detectorNames}
	var problems []string
	for i, r := range p.Rules {
		cr := rule{name: r.Name, action: envelope.Action(r.Action), reason: r.Reason, to: r.To}
		where := fmt.Sprintf("policy.rules[%d] (%s)", i, r.Name)
		if strings.TrimSpace(r.When) != "" {
			ast, iss := env.Compile(r.When)
			if iss.Err() != nil {
				problems = append(problems, fmt.Sprintf("%s: when: %v", where, iss.Err()))
				continue
			}
			if !ast.OutputType().IsExactType(cel.BoolType) && !ast.OutputType().IsExactType(cel.DynType) {
				problems = append(problems, fmt.Sprintf("%s: when must be true or false, but it gives %s", where, ast.OutputType()))
				continue
			}
			prg, err := env.Program(ast, cel.CostLimit(1_000_000), cel.EvalOptions(cel.OptOptimize))
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", where, err))
				continue
			}
			cr.prg = prg
		}
		for _, pat := range r.Redact {
			re, err := namePattern(pat)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: redact %q: %v", where, pat, err))
				continue
			}
			cr.redact = append(cr.redact, re)
		}
		e.rules = append(e.rules, cr)
	}
	if len(problems) > 0 {
		return nil, &config.Error{Problems: problems}
	}
	return e, nil
}

// namePattern turns a field-name pattern into a regexp. "[*]" matches any
// array index and "*" matches any run of characters.
func namePattern(p string) (*regexp.Regexp, error) {
	if strings.TrimSpace(p) == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	q := regexp.QuoteMeta(p)
	q = strings.ReplaceAll(q, `\[\*\]`, `\[[0-9]+\]`)
	q = strings.ReplaceAll(q, `\*`, `.*`)
	return regexp.Compile("^" + q + "$")
}

// Matches reports whether field name matches any of the patterns.
func Matches(patterns []*regexp.Regexp, name string) bool {
	for _, re := range patterns {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// Decide evaluates the rules in order.
func (e *Engine) Decide(in Input) Decision {
	act := e.activation(in)
	for _, r := range e.rules {
		if r.prg != nil {
			out, _, err := r.prg.Eval(act)
			if err != nil {
				return Decision{Rule: r.name, Action: envelope.ActionQuarantine, Reason: ErrorReason + evalProblem(err)}
			}
			b, ok := out.Value().(bool)
			if !ok {
				return Decision{Rule: r.name, Action: envelope.ActionQuarantine, Reason: ErrorReason + "when gave a value that is not true or false"}
			}
			if !b {
				continue
			}
		}
		return Decision{Rule: r.name, Action: r.action, Reason: r.reason, To: r.to, Redact: r.redact}
	}
	return Decision{Rule: DefaultRule, Action: e.def, Reason: "no rule matched"}
}

// evalProblem describes a failed evaluation in fixed words. CEL's own message
// can quote the value it failed on, which may be text a stranger wrote, and
// a decision's reason reaches the audit log and the agent.
func evalProblem(err error) string {
	msg := err.Error()
	for _, known := range []string{
		"no such key", "no such overload", "no such attribute", "divide by zero", "modulus by zero",
		"index out of bounds", "type conversion error", "cost limit exceeded", "integer overflow",
	} {
		if strings.HasPrefix(msg, known) || strings.HasSuffix(msg, known) {
			return known
		}
	}
	return "when could not be evaluated"
}

func (e *Engine) activation(in Input) map[string]any {
	totals := map[string]int64{}
	for _, k := range sanitize.Kinds() {
		totals[k] = 0
	}
	fields := make([]map[string]any, 0, len(in.Fields))
	trusts := make([]envelope.Trust, 0, len(in.Fields))
	for _, f := range in.Fields {
		mods := make(map[string]int64, len(totals))
		for k := range totals {
			mods[k] = 0
		}
		for _, m := range f.Modifications {
			mods[m.Kind] = int64(m.Count)
			totals[m.Kind] += int64(m.Count)
		}
		fields = append(fields, map[string]any{
			"name":          f.Name,
			"pattern":       jsonpath.Generalize(f.Name),
			"author":        f.Author.ID,
			"trust":         string(f.Author.Trust),
			"text":          f.Text,
			"truncated":     f.Truncated,
			"modifications": mods,
		})
		trusts = append(trusts, f.Author.Trust)
	}
	for _, m := range in.StructuralMods {
		totals[m.Kind] += int64(m.Count)
	}
	// No authored text means nobody vouched for anything: unknown, so that
	// an outsider's star or fork never passes a trust rule.
	minTrust := envelope.Lowest(trusts)
	hidden := false
	for _, k := range hiddenKinds {
		if totals[k] > 0 {
			hidden = true
		}
	}

	dets := map[string]any{}
	for _, name := range e.detectors {
		dets[name] = map[string]any{"score": 0.0, "labels": []string{}, "error": "", "failed": false}
	}
	for _, d := range in.Detectors {
		labels := d.Labels
		if labels == nil {
			labels = []string{}
		}
		dets[d.Detector] = map[string]any{"score": d.Score, "labels": labels, "error": d.Error, "failed": d.Error != ""}
	}

	structural := in.Structural
	if structural == nil {
		structural = map[string]any{}
	}
	sender, _ := structural["sender.login"].(string)

	return map[string]any{
		"source": map[string]any{
			"id": in.Source.ID, "kind": in.Source.Kind, "verified": in.Source.Verified, "auth": in.Source.Auth, "delivery_id": in.Source.DeliveryID,
		},
		"event":          map[string]any{"type": in.EventType, "structural": structural},
		"sender":         sender,
		"fields":         fields,
		"min_trust":      string(minTrust),
		"has_untrusted":  len(in.Fields) > 0,
		"sanitize":       totals,
		"hidden_content": hidden,
		"detectors":      dets,
		"size":           int64(in.BodyBytes),
	}
}
