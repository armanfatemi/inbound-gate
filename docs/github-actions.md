# GitHub Actions

Many agents run inside a GitHub Actions workflow that starts on an issue, a
comment or a pull request. No webhook server sits in front of them. This
action runs the gate's checks on the event that started the run, in one step,
with no server, database or secret.

> **The gate does not detect or prevent prompt injection.** It decides whether
> an event may reach your agent, from who wrote the text and whether anything
> was hidden in it. A plainly written instruction from an author you trust is
> delivered. Limit what the agent can do as if the gate were not there.

Two attacks published in 2026 hit this kind of workflow.
[Clinejection](https://adnanthekhan.com/posts/clinejection) put instructions in
an issue title that a triage workflow pasted into its prompt.
["Comment and Control"](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/)
used pull request titles, issue bodies and comments, some of them hidden in
HTML comments, to make agents leak the job's secrets.

## Quick start

```yaml
on:
  issues:
    types: [opened]

permissions:
  contents: read

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - id: gate
        uses: armanfatemi/inbound-gate@FULL_COMMIT_SHA   # the commit you reviewed

      - name: Run the agent
        if: steps.gate.outputs.deliver == 'true'
        env:
          ENVELOPE: ${{ steps.gate.outputs.envelope-path }}
        run: ./run-agent "$ENVELOPE"
```

**Every agent step needs the `if:`.** A held event does not fail the job by
default. Set `fail-on-hold: true` if you would rather have the step fail, which
also stops the steps after it.

[`examples/github-actions`](../examples/github-actions) has a complete
workflow, a config and a script that turns the envelope into marked data.

## The built-in policy

Without a config, the first matching line decides:

1. The text contained hidden content: held.
2. The event has no text with a known author (`workflow_dispatch`, `schedule`,
   stars, unknown events): held.
3. Every author is a collaborator, member or owner: delivered.
4. Anything else: held.

A maintainer's comment on an outsider's issue is held too, because the event
carries the outsider's title and body. The example config shows a rule that
delivers the comment with the outsider's text redacted.

GitHub reports the trust level as `author_association`. It can be lower than
you expect, for example for members who keep their organization membership
private. Name such accounts, and bots you trust, under
`github.trusted_users`.

## Your own config

```yaml
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - id: gate
        uses: armanfatemi/inbound-gate@FULL_COMMIT_SHA
        with:
          config: .github/gate/gate.yaml
```

The file has the format in [config.md](config.md). This mode uses `sanitize`,
`detectors`, `policy`, `server.max_body_bytes` and one `github` source
(`trusted_users`, `extra_structural`, `unmapped`, `sanitize`). It ignores the
rest and reads none of its secrets, so a server's config works as it is. All of
it is optional, but a config with no `policy` holds everything. The gate never
picks up a config by itself; you have to name it.

If the config has `destinations`, `deliver` is `true` whichever one the policy
chose. A run has one agent, so also check that it is the one the event is for:

```yaml
      - if: steps.gate.outputs.deliver == 'true' && steps.gate.outputs.destination == 'maintainer'
```

Detectors run on the runner. An `http` detector sends the sanitized text to the
address you configure.

## Inputs and outputs

| Input | Default | |
|---|---|---|
| `config` | none | Config file, relative to the workspace. |
| `source` | none | Id of the `github` source, if the config has more than one. |
| `version` | `auto` | See [Which gate runs](#which-gate-runs). |
| `fail-on-hold` | `false` | Fail the step when the event is held or dropped. |
| `event-name`, `event-path` | none | Use another event, for testing. |

| Output | |
|---|---|
| `deliver` | `true` only when the policy delivers. `false` when held, dropped or on an error. |
| `action` | `deliver`, `quarantine`, `drop` or `error`. |
| `rule`, `reason` | The policy rule that decided, and its reason. |
| `min-trust` | Lowest trust among the authors. |
| `destination` | The destination the policy chose for a delivered event: the rule's `to`, or `default`. Empty when not delivered. |
| `envelope-path` | The envelope file, outside the workspace. Also set for held and dropped events, whose `policy.action` says so. Empty on an error. |

Outputs, log and job summary never contain text from the event. On any error
(unreadable payload, bad config, failed download) the step fails and `deliver`
is `false`, so an agent step with the `if:` above does not run even with
`continue-on-error` or `always()`.

## What the envelope says

The envelope is the one in [envelope.md](envelope.md), with these differences:

- `source.verified` is `false`. The gate checked no signature: the event came
  from the runner, which got it from GitHub. That is as trustworthy as the job
  itself, but it is not something the gate verified.
- `source.delivery_id` is absent, and nothing detects a run started twice.
- The file is not signed. Use it in the same job. Another step in that job can
  change it, so run no untrusted code there.

Event types match the webhooks: the event name plus the payload's `action`,
such as `issues.opened`. `pull_request_target` reads as `pull_request.opened`,
since that is the webhook behind it. `workflow_dispatch` and `schedule` have no
action. Their type is just the name and, as `workflow_dispatch` inputs are
dropped unless the source sets `unmapped: untrusted`, they usually carry no
text. To deliver them, add a rule:

```yaml
    - name: manual-and-scheduled
      when: event.type in ["workflow_dispatch", "schedule"]
      action: deliver
```

## Using it safely

**Make the agent read the envelope.** The raw event is still on the runner, in
`GITHUB_EVENT_PATH` and `github.event`. An agent that reads those, or fetches
the issue again with a token, sees the original text, which may have been
edited since. Many ready-made agent actions do exactly that. With them the gate
is only a yes-or-no check before the agent starts.

**Never paste event text into a script or a prompt.** In a `run:` line,
`${{ github.event.issue.title }}` runs the title as shell code. In a prompt it
makes the title part of your instructions. Pass values through `env:` and text
through the envelope file. Do not print the text to the log either: the runner
acts on lines such as `::error::`.

**Keep the config out of an attacker's reach.** The config decides who gets
through, so it must come from a branch only you can write to.

| Trigger | What `actions/checkout` gives you by default | |
|---|---|---|
| `issues`, `issue_comment` | The default branch | Safe to read the config from. |
| `pull_request_target` | The default branch | Safe, **as long as you never check out the pull request's head** before the gate, or run anything from it later in the job. |
| `pull_request` | The pull request merged into its base | **Not safe.** The author can change the config, and the workflow itself. |

- `pull_request` runs from forks get no secrets and a read-only token. That is
  what protects you there, not the gate. People who can push branches to your
  repository get both.
- `pull_request_target` runs with your secrets on a stranger's pull request.
  Checking out `github.event.pull_request.head.sha` there hands the job to the
  stranger. Read GitHub's
  [guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)
  before you use it. If the agent must read the code, fetch the diff as data
  after the gate, and remember the gate has not seen it.

**Give the job the least it needs.**

- Set `permissions:` yourself. Start with `contents: read` and add single write
  permissions only for what the agent does.
- Put the model's API key in the agent step's `env:`, not the job's.
- Do not share caches with release workflows. That is how Clinejection got from
  a triage bot to publishing credentials.
- Pin every action to a full commit SHA, this one included. Tags of other
  people's actions can move.

## Held events

There is no quarantine to release from in this mode. The job summary says why
an event was held. To go ahead, a maintainer can read the issue and write a
comment of their own that a rule delivers, as in the example config.

## Which gate runs

| `version` | |
|---|---|
| `auto` | If you reference the action by the release tag of its source (`@v0.2.0`), that release. Otherwise it builds the source you pinned. |
| `source` | Always build from source. |
| `v0.2.0` | Always that release. |

- **From source** needs Go on the runner. GitHub's hosted runners have it; on
  others add `actions/setup-go` first. Go fetches the toolchain and modules it
  needs, checked against `go.sum` and Go's checksum database. A first build
  takes longer than a download.
- **A release** is downloaded for the runner's system (Linux, macOS or Windows
  on Intel or ARM) and compared with the release's `checksums.txt`. The
  checksums come from the same release, so this catches a damaged download, not
  a compromised release. `gh attestation verify` checks where a release was
  built.
- **v0.1.0 and v0.1.1 have no `gate check`.** Asking for it fails with a message saying so.
  Until a later release is out, pin a commit and let the action build it.

## Without the action

`gate check` works wherever the runner's variables are set, or with flags:

```sh
gate check --event-name issues --envelope envelope.json \
  --event-path examples/github-issue-agent/payloads/issue-hidden-comment.json
```

It prints one `key=value` line per output.

| Exit status | |
|---|---|
| `0` | Deliver. The only status on which the agent may run. |
| `3` | Held or dropped. |
| `1` | Error: no decision, no envelope. |
| `2` | Wrong usage: no decision, no envelope. |
