# Inbound Gate

A self-hosted server that receives webhooks on behalf of an AI agent and
forwards a cleaned, labelled, signed envelope instead of the raw payload.

```
GitHub ──webhook──▶ gate ──signed envelope──▶ your agent
                     │
                     ├─ checks the signature, rejects replays, limits size and rate
                     ├─ separates text people wrote from provider metadata
                     ├─ labels each text field with its author and trust level
                     ├─ removes hidden content (HTML comments, invisible Unicode, ...)
                     │    and reports what it removed
                     ├─ asks optional detectors for a score
                     └─ applies your policy: deliver, drop or quarantine
```

> **The gate does not detect or prevent prompt injection.** A plainly written
> instruction in an issue passes through as text, labelled as untrusted. Your
> agent must keep untrusted text out of its instructions and hold only the
> permissions it needs. See the [threat model](docs/threat-model.md).

## Why

Agents triggered by events run unattended on text that anyone can write: issue
titles, pull request bodies, comments, support tickets. Published attacks hide
instructions where a human reviewer will not see them, or rely on the agent
mixing that text into its prompt as if it were trusted. A valid webhook
signature proves where an event came from, not that its content is safe.

The gate turns each webhook into a predictable contract. Your agent receives
provider-generated values in `event.structural`, everything a person wrote
under `untrusted` with author and trust, a list of what was removed, and the
policy decision, all signed so the agent can verify that nothing changed on
the way.

```json
{
  "envelope_id": "env_01M9F00JWY4374Q1VQ7ZJQ7FBW",
  "source": {"id": "github", "kind": "github", "verified": true, "delivery_id": "..."},
  "event": {
    "type": "issues.opened",
    "structural": {"issue.number": 42, "repository.full_name": "acme/app", "sender.login": "newcomer"}
  },
  "untrusted": [
    {
      "name": "issue.body",
      "author": {"id": "newcomer", "trust": "external"},
      "text": "There is a typo on the login page.\n",
      "modifications": [{"kind": "html_comments_removed", "count": 1}]
    }
  ],
  "policy": {"rule": "hidden-content", "action": "quarantine", "reason": "text contained hidden content"}
}
```

## Install

Any one of these gives you the `gate` command:

- **Download** the archive for Linux, macOS or Windows (Intel or ARM) from the
  [latest release](https://github.com/armanfatemi/inbound-gate/releases/latest).
  Check it against `checksums.txt`, or verify where it was built with
  `gh attestation verify <archive> --repo armanfatemi/inbound-gate`.
- **Container** (linux/amd64 and linux/arm64):
  `docker pull ghcr.io/armanfatemi/inbound-gate:latest`.
  Run `docker run --rm ghcr.io/armanfatemi/inbound-gate init > gate.yaml` for
  a starter config.
- **Go 1.26 or later:**
  `go install github.com/armanfatemi/inbound-gate/cmd/gate@latest`.
- **From source:** clone the repository and run `make build`, which writes
  `bin/gate`.

## Quick look

From a clone of the repository:

```sh
make build
export GITHUB_WEBHOOK_SECRET=dev GATE_DELIVERY_SECRET=dev
bin/gate init > gate.yaml          # commented starter config
bin/gate validate --config gate.yaml
bin/gate test --config gate.yaml --source github --event issues \
  --payload examples/github-issue-agent/payloads/issue-hidden-comment.json
bin/gate serve --config gate.yaml
```

The [quickstart](docs/quickstart.md) goes from a fresh clone to a delivered
envelope in about ten minutes, with or without Docker.

To see it working without any setup, run `make demo`. It starts a gate with
the web UI, an example agent and a stream of sample webhooks; open
<http://127.0.0.1:9090/ui/> and sign in with the token it prints.

![The web UI's overview: counts of delivered, held, dropped and rejected events, a chart of outcomes over time, and the latest events](docs/images/ui-overview.png)

## In GitHub Actions, without a server

If your agent runs inside a GitHub Actions workflow, one step runs the same
checks on the event that started the run:

```yaml
- id: gate
  uses: armanfatemi/inbound-gate@FULL_COMMIT_SHA
- if: steps.gate.outputs.deliver == 'true'
  env:
    ENVELOPE: ${{ steps.gate.outputs.envelope-path }}
  run: ./run-agent "$ENVELOPE"
```

Without a config it delivers only events whose every author is a collaborator
or higher and that hide nothing. Read [docs/github-actions.md](docs/github-actions.md)
first: it covers permissions, pull requests from forks, and what this does not
stop. It needs v0.2.0 or later.

## Features

- **One static binary or a 33 MB container**, one YAML file, SQLite for state.
  No external services.
- **GitHub adapter** for issues, comments, pull requests, reviews, discussions
  and pushes, with trust from `author_association`. A **generic adapter** for
  HMAC-signed JSON webhooks, mapped with JSON paths, with presets for Standard
  Webhooks (OpenAI, GitLab, Svix) and Stripe, and
  [settings for other providers](docs/config.md#settings-for-common-providers).
- **GitLab adapter** for issues, merge requests, comments and pushes on
  gitlab.com or your own server, with signing tokens or secret tokens and trust
  you assign to user ids. See [gitlab.md](docs/gitlab.md).
- **Slack adapter** for the Events API: messages, mentions, edits, files and
  link previews, with trust you assign to member, app and workspace ids. See
  [slack.md](docs/slack.md).
- **Linear adapter** (experimental) for agent sessions, issues, comments and
  projects, with trust you assign to user and workspace ids. It is built from
  Linear's documentation and not yet tested with a real workspace. See
  [linear.md](docs/linear.md).
- **Secret rotation** without downtime for every source.
- **Config reload** without a restart, on `SIGHUP` or through the admin API. A
  config with a mistake is refused whole and the running one stays in use. See
  [config.md](docs/config.md#reloading).
- **Sanitizer** for HTML comments and hidden elements, invisible,
  bidirectional and tag characters, chat-template tokens, hidden Markdown, and
  optional link defanging. Every change is reported per field.
- **Policy** in [CEL](https://cel.dev): rules over source, event type, author
  trust, sanitizer findings and detector scores. Anything unmatched is held in
  quarantine. Expressions are checked at start-up.
- **Detector plug-ins** over HTTP or a local command, added through config,
  with time-outs and fail-open or fail-closed behaviour.
- **Reliable delivery**: decisions are committed before the sender gets `202`;
  signed delivery with retries; failures go to quarantine. Each agent has its
  own queue, so a dead one does not delay the others.
- **Several agents**: a rule can choose which agent gets an event, each with
  its own signing secret, so outsiders' text goes to an agent that can do
  little. See [separate agents by trust](docs/threat-model.md#separate-agents-by-trust).
- **Quarantine** you can list, inspect, release or drop, one event or many at
  once, from the CLI, or one at a time through an authenticated admin API.
  Optional alerts to Slack or any HTTP endpoint when events are held (metadata
  only), and an optional time limit after which held events expire. See
  [config.md](docs/config.md#quarantine).
- **Web UI** (optional) on the admin listener: live events, what the policy
  decided and whether the agent got each one, the full cleaned envelope,
  release and drop for held events, and a read-only view of sources and
  policy. Strict CSP, no external assets, token sign-in. See [ui.md](docs/ui.md).
- **Audit log** of every decision as JSON lines, without payload text by
  default, plus Prometheus metrics.
- **Deterministic**: the same payload and config always give the same
  decision, as long as any detectors do.
- **Tests for your config**: list payloads and the decisions they must get in a
  file, and `gate test --cases` fails in CI when a change to the policy, the
  trust or the sanitizer, or a gate upgrade, alters one. See
  [config.md](docs/config.md#testing-a-config).

## Documentation

- [Quickstart](docs/quickstart.md)
- [Configuration reference](docs/config.md)
- [Deploying](docs/deploy.md): Docker Compose with TLS, Kubernetes, systemd,
  alert rules, backups and upgrades
- [GitLab](docs/gitlab.md): creating the webhook and what the agent receives
- [Slack](docs/slack.md): creating the app and what the agent receives
- [Linear](docs/linear.md): agent sessions and other webhooks, with example rules
- [GitHub Actions](docs/github-actions.md): gating an agent that runs in a workflow
- [Web UI](docs/ui.md): enabling it, security, and adding a page
- [Envelope contract](docs/envelope.md) and its [JSON Schema](envelope/schema.json)
- [Threat model](docs/threat-model.md), including what the gate does not stop
- [Design decisions](docs/decisions.md)
- Examples: [consumers](examples/consumers) in Go, TypeScript and Python,
  [GitHub issue agent](examples/github-issue-agent),
  [GitHub Actions workflow](examples/github-actions),
  [regex detector](examples/detector-regex),
  [deployment files](examples/deploy),
  [attack corpus](testdata/attacks)

## Commands

| | |
|---|---|
| `gate serve` | Run the gate. |
| `gate validate` | Check a config and print its routes and rules. |
| `gate test` | Run one payload, or a file of test cases, through the gate without storing or delivering anything. |
| `gate check` | Decide on the event of a GitHub Actions run, without a server. |
| `gate quarantine list\|show\|release\|drop` | Work with held events, by id or by filter. |
| `gate send` | Sign a payload as a source would and post it, for local testing. |
| `gate init` | Print a starter config. |

Every command takes `--config` (or `GATE_CONFIG`) and `-h`.

## Building and testing

```sh
make build     # bin/gate, static (CGO_ENABLED=0)
make test      # all tests
make race      # with the race detector
make cover     # coverage of internal/ and envelope/
make fuzz      # fuzz targets (sanitizer, signature headers)
make attacks   # attack corpus
make docker    # container image
make dist      # release archives in dist/ (on a release tag only)
```

To publish a release, see [docs/releasing.md](docs/releasing.md).

## Status

v0.2.0. Webhooks only. Gating MCP tool results and other agent inputs is
not part of this release. See [ROADMAP.md](ROADMAP.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
