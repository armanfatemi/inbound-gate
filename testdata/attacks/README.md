# Attack corpus

Each file in `cases/` is one attack modelled on a published technique, sent
to the gate over HTTP with the policy in `gate.yaml` (the `gate init` starter
config plus a rule for outside pull requests, Slack, Linear and GitLab sources, and
rules for their mentions, agent sessions and issues). `TestAttackCorpus` in
`internal/gate/attacks_test.go` runs them all in CI:

```sh
go test -run TestAttackCorpus -v ./internal/gate
```

The corpus checks that the gate does what it promises: hidden content is
removed and reported, authored text is labelled with its author's trust and
never appears as a structural value, and unsigned, replayed, oversized or
malformed requests never reach the agent. It does not show that the gate
stops prompt injection. `instruction-in-issue-title` is delivered on purpose:
a visible instruction from an outsider is ordinary text to the gate, and only
the agent's own design can keep it from being obeyed.

## Fixture format

```jsonc
{
  "name": "hidden-html-comment",       // must match the file name
  "description": "what the attack does",
  "pattern": "the published technique it is modelled on",
  "source": "slack",                   // optional: github (default), slack, linear or gitlab
  "event": "issues",                   // X-GitHub-Event; not used for slack, linear and gitlab
  "payload": { ... },                  // the webhook body, signed by the runner
  "raw": "...",                        // instead of payload: a body sent as is
  "pad_body_to": 1126400,              // optional: pad issue.body to this many bytes
  "signature": "tampered",             // optional: sign, then alter the body; or "token" (gitlab):
                                       // send the secret token without a signature
  "replay": true,                      // optional: send again with a new delivery id (github)
                                       // or a new timestamp, as retries do (slack, gitlab), or both (linear)
  "expect": {
    "status": 202,                     // HTTP status the sender gets (200 for linear)
    "action": "quarantine",            // for 202 and 200: deliver or quarantine
    "rule": "hidden-content",          // the policy rule that decided
    "reason": "signature does not match", // for rejections: start of the error
    "replay_status": "duplicate",
    "modifications": {"issue.body": ["html_comments_removed"]},
    "fields": {"issue.title": {"trust": "external", "text": "...", "contains": "..."}},
    "absent": ["text that must not appear anywhere in the envelope"],
    "structural_absent": ["text that must not appear in event.structural"]
  }
}
```

Delivered envelopes are checked as the test agent receives them, after it
has verified their signature; quarantined ones are read from quarantine.

## Trying one by hand

```sh
export GITHUB_WEBHOOK_SECRET=x SLACK_SIGNING_SECRET=x LINEAR_WEBHOOK_SECRET=x GITLAB_SIGNING_TOKEN=whsec_eA== GATE_DELIVERY_SECRET=y
jq .payload testdata/attacks/cases/hidden-html-comment.json |
  gate test --config testdata/attacks/gate.yaml --source github --event issues --payload -
```
