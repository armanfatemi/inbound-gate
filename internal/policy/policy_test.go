package policy

import (
	"regexp"
	"strings"
	"testing"

	"github.com/armanfatemi/inbound-gate/envelope"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/sanitize"
)

func compile(t *testing.T, def string, rules ...config.Rule) *Engine {
	t.Helper()
	e, err := Compile(config.Policy{Default: def, Rules: rules}, []string{"regex", "llm"})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func issue(trust envelope.Trust, mods ...envelope.Modification) Input {
	return Input{
		Source:     envelope.Source{ID: "gh", Kind: "github", Verified: true, DeliveryID: "d1"},
		EventType:  "issues.opened",
		Structural: map[string]any{"sender.login": "someone", "issue.labels": []any{"bug"}, "repository.full_name": "o/r"},
		Fields: []envelope.Field{
			{Name: "issue.title", Author: envelope.Author{ID: "someone", Trust: trust}, Text: "Title", Modifications: mods},
			{Name: "issue.body", Author: envelope.Author{ID: "someone", Trust: trust}, Text: "Body"},
		},
		BodyBytes: 1234,
	}
}

func TestEveryAction(t *testing.T) {
	e := compile(t, "quarantine",
		config.Rule{Name: "drop-bots", When: `sender.endsWith("[bot]")`, Action: "drop"},
		config.Rule{Name: "members", When: `trust_at_least(min_trust, "member")`, Action: "deliver"},
		config.Rule{Name: "external-redacted", When: `event.type == "issues.opened" && min_trust == "external"`, Action: "deliver", Redact: []string{"issue.body"}, Reason: "external issue"},
		config.Rule{Name: "hidden", When: `hidden_content`, Action: "quarantine", Reason: "hidden content"},
	)
	cases := []struct {
		in     Input
		rule   string
		action envelope.Action
	}{
		{issue(envelope.TrustOwner), "members", "deliver"},
		{issue(envelope.TrustExternal), "external-redacted", "deliver"},
		{issue(envelope.TrustContributor), "default", "quarantine"},
		{issue(envelope.TrustUnknown, envelope.Modification{Kind: sanitize.KindHTMLComment, Count: 1}), "hidden", "quarantine"},
	}
	bot := issue(envelope.TrustOwner)
	bot.Structural["sender.login"] = "dependabot[bot]"
	cases = append(cases, struct {
		in     Input
		rule   string
		action envelope.Action
	}{bot, "drop-bots", "drop"})

	for _, c := range cases {
		d := e.Decide(c.in)
		if d.Rule != c.rule || d.Action != c.action {
			t.Errorf("%s/%v: got %s/%s want %s/%s", c.in.Fields[0].Author.Trust, c.in.Fields[0].Modifications, d.Rule, d.Action, c.rule, c.action)
		}
	}
	d := e.Decide(issue(envelope.TrustExternal))
	if d.Reason != "external issue" || !Matches(d.Redact, "issue.body") || Matches(d.Redact, "issue.title") {
		t.Fatalf("redact/reason wrong: %+v", d)
	}
}

func TestVariables(t *testing.T) {
	in := issue(envelope.TrustExternal, envelope.Modification{Kind: sanitize.KindInvisible, Count: 3})
	in.Detectors = []envelope.DetectorResult{{Detector: "regex", Score: 0.9, Labels: []string{"override"}}}
	exprs := []string{
		`source.id == "gh" && source.kind == "github" && source.verified && source.delivery_id == "d1"`,
		`event.structural["repository.full_name"] == "o/r"`,
		`"bug" in event.structural["issue.labels"]`,
		`fields.size() == 2 && fields[0].name == "issue.title" && fields[0].author == "someone" && fields[0].trust == "external"`,
		`fields.exists(f, f.modifications[?"invisible_chars_removed"].orValue(0) == 3)`,
		`fields.all(f, !f.truncated)`,
		`fields[0].modifications.invisible_chars_removed == 3 && fields[1].modifications.invisible_chars_removed == 0`,
		`fields.exists(f, f.author.lowerAscii() == "someone")`,
		`fields.exists(f, f.text.contains("Body"))`,
		`has_untrusted && min_trust == "external"`,
		`sanitize.invisible_chars_removed == 3 && sanitize.html_comments_removed == 0`,
		`hidden_content`,
		`detectors.regex.score > 0.5 && "override" in detectors.regex.labels && !detectors.regex.failed`,
		`detectors.llm.score == 0.0 && !detectors.llm.failed`,
		`size == 1234`,
		`sender == "someone"`,
		`!trust_at_least(min_trust, "contributor") && trust_at_least("owner", "owner")`,
		`fields.exists(f, f.pattern == "issue.title")`,
	}
	for _, x := range exprs {
		e := compile(t, "drop", config.Rule{Name: "r", When: x, Action: "deliver"})
		if d := e.Decide(in); d.Rule != "r" {
			t.Errorf("expression not true: %s (got %+v)", x, d)
		}
	}
}

func TestNoFields(t *testing.T) {
	in := Input{EventType: "ping"}
	e := compile(t, "drop", config.Rule{Name: "r", When: `!has_untrusted && min_trust == "unknown" && !trust_at_least(min_trust, "external") && !hidden_content && sender == ""`, Action: "deliver"})
	if d := e.Decide(in); d.Rule != "r" {
		t.Fatalf("%+v", d)
	}
}

func TestDefaultAndNoWhen(t *testing.T) {
	if d := compile(t, "quarantine").Decide(issue("owner")); d.Rule != DefaultRule || d.Action != "quarantine" {
		t.Fatalf("%+v", d)
	}
	if d := compile(t, "quarantine", config.Rule{Name: "all", Action: "drop"}).Decide(issue("owner")); d.Rule != "all" {
		t.Fatal("a rule without when always matches")
	}
}

func TestRuntimeErrorQuarantines(t *testing.T) {
	e := compile(t, "deliver",
		config.Rule{Name: "missing-key", When: `event.structural["nope"] == "x"`, Action: "deliver"},
	)
	d := e.Decide(issue("owner"))
	if d.Action != "quarantine" || d.Rule != "missing-key" || !strings.Contains(d.Reason, "policy error") {
		t.Fatalf("errors must fail closed: %+v", d)
	}
	e = compile(t, "deliver", config.Rule{Name: "bad-level", When: `trust_at_least(min_trust, "admin")`, Action: "deliver"})
	if d := e.Decide(issue("owner")); d.Action != "quarantine" {
		t.Fatalf("unknown trust level must fail closed: %+v", d)
	}
	e = compile(t, "deliver", config.Rule{Name: "dyn-not-bool", When: `event.structural["repository.full_name"]`, Action: "deliver"})
	if d := e.Decide(issue("owner")); d.Action != "quarantine" || !strings.Contains(d.Reason, "not true or false") {
		t.Fatalf("non-bool result must fail closed: %+v", d)
	}
}

// The reason reaches the audit log and the agent, so it must not repeat what
// a stranger wrote.
func TestErrorReasonQuotesNothing(t *testing.T) {
	in := issue("external")
	in.Fields[0].Text = "STRANGER WORDS"
	for _, when := range []string{
		`int(fields[0].text) > 0`, `timestamp(fields[0].text) > timestamp("2020-01-01T00:00:00Z")`,
		`event.structural[fields[0].text] == "x"`, `dyn(fields[0].text)`, `fields[0].text.matches(fields[0].text + "(")`,
	} {
		d := compile(t, "deliver", config.Rule{Name: "r", When: when, Action: "deliver"}).Decide(in)
		if d.Action != "quarantine" || !strings.HasPrefix(d.Reason, ErrorReason) || strings.Contains(d.Reason, "STRANGER") {
			t.Errorf("%s: %+v", when, d)
		}
		t.Log(d.Reason)
	}
}

func TestCompileErrors(t *testing.T) {
	_, err := Compile(config.Policy{Default: "drop", Rules: []config.Rule{
		{Name: "syntax", When: `event.type ==`, Action: "drop"},
		{Name: "unknown-var", When: `evnt.type == "x"`, Action: "drop"},
		{Name: "not-bool", When: `size + 1`, Action: "drop"},
		{Name: "bad-redact", When: ``, Action: "deliver", Redact: []string{" "}},
	}}, nil)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"syntax", "unknown-var", "undeclared reference", "not-bool", "must be true or false", "bad-redact"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestNamePatterns(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"issue.body", "issue.body", true},
		{"issue.body", "issue.bodyx", false},
		{"comments[*].text", "comments[12].text", true},
		{"comments[*].text", "comments[x].text", false},
		{"*.body", "issue.body", true},
		{"*.body", "comment.body", true},
		{"*", "anything[1].x", true},
		{"a.b", "aXb", false},
	}
	for _, c := range cases {
		re, err := namePattern(c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := Matches([]*regexp.Regexp{re}, c.name); got != c.want {
			t.Errorf("%s ~ %s: %v", c.pattern, c.name, got)
		}
	}
}

func TestDeterministic(t *testing.T) {
	e := compile(t, "quarantine", config.Rule{Name: "r", When: `fields.exists(f, f.trust == "external") && sanitize.html_comments_removed == 0`, Action: "deliver"})
	first := e.Decide(issue("external"))
	for i := 0; i < 100; i++ {
		if d := e.Decide(issue("external")); d.Rule != first.Rule || d.Action != first.Action {
			t.Fatal("decision changed between runs")
		}
	}
}

func TestHiddenKind(t *testing.T) {
	if !HiddenKind("html_comments_removed") || !HiddenKind("invisible_chars_removed") {
		t.Fatal("hidden kinds not recognised")
	}
	if HiddenKind("unicode_normalized") || HiddenKind("truncated") || HiddenKind("links_defanged") || HiddenKind("unrendered_text_found") || HiddenKind("link_text_mismatch_found") {
		t.Fatal("visible changes are not hidden content")
	}
}
