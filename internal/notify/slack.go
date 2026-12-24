package notify

import (
	"fmt"
	"strings"
	"time"
)

// slackText is the message for a Slack incoming webhook, in Slack's mrkdwn.
func slackText(b batch) string {
	var s strings.Builder
	noun := "events"
	if b.count == 1 {
		noun = "event"
	}
	var parts []string
	for _, k := range []struct{ kind, words string }{
		{KindPolicy, "held by policy"}, {KindDetector, "held because a detector failed"}, {KindDeliveryFailed, "not accepted by the agent"},
	} {
		if n := b.counts[k.kind]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k.words))
		}
	}
	fmt.Fprintf(&s, "*Inbound Gate: %d %s put in quarantine* (%s)", b.count, noun, strings.Join(parts, ", "))
	shown := b.events[:min(len(b.events), maxListedSlack)]
	for _, e := range shown {
		to := ""
		if e.Destination != "" {
			to = " to " + slackValue(e.Destination)
		}
		fmt.Fprintf(&s, "\n• %s from %s%s, rule %s, min trust %s, %s\n   %s\n   %s",
			slackValue(e.EventType), slackValue(e.Source), to, slackValue(e.Rule), slackValue(e.MinTrust), e.Time.UTC().Format(time.RFC3339),
			slackValue(e.Reason), slackValue(e.EnvelopeID))
	}
	if more := b.count - len(shown); more > 0 {
		fmt.Fprintf(&s, "\n…and %d more", more)
	}
	s.WriteString("\nReview with `gate quarantine list`.")
	return s.String()
}

// slackEscaper neutralises what gives text meaning in a Slack message:
//
//   - &, < and > are Slack's control characters, so <!channel>, <@U123> and
//     <https://evil.example|a label> all need them;
//   - a backtick would end the code span the value is put in;
//   - @ mentions people by name in some Slack-compatible services;
//   - "://" and "www." are what clients turn into links on their own.
var slackEscaper = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'", "@", "(at)", "://", "[:]//", "www.", "www[.]", "WWW.", "WWW[.]",
)

// slackValue writes a value as inline code, where Slack applies no
// formatting.
func slackValue(v string) string {
	if strings.TrimSpace(v) == "" {
		return "`-`"
	}
	return "`" + slackEscaper.Replace(v) + "`"
}
