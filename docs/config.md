# Configuration reference

One YAML file configures the gate. `gate init` prints a commented starter
file and `gate validate` checks one, including every policy expression and
field path. Unknown keys are errors, so a typo cannot silently disable a
setting. Secrets are never written in the file: you give the **name** of an
environment variable (`*_env`) or a file (`*_file`) that holds them.

```yaml
server:   { ... }    # listeners and request limits
storage:  { ... }    # SQLite file for dedupe, delivery queue and quarantine
deliver:  { ... }    # where envelopes go, and how they are signed
audit:    { ... }    # decision log
sanitize: { ... }    # cleaning defaults for every source
sources:  [ ... ]    # one entry per webhook sender
detectors: [ ... ]   # optional scoring plug-ins
policy:   { ... }    # rules that decide deliver, drop or quarantine
quarantine: { ... }  # alerts about held events, and when they expire
ui:       { ... }    # optional web UI on the admin listener
```

Durations use Go syntax: `500ms`, `10s`, `5m`, `72h`.

## server

| Key | Default | |
|---|---|---|
| `listen` | `:8080` | Webhook listener. Sources post to `/in/<source id>`. |
| `admin_listen` | `127.0.0.1:9090` | `/metrics`, `/healthz`, the quarantine API and the web UI. Keep it private. |
| `max_body_bytes` | `1048576` | Larger requests get 413 before they are read. |
| `trusted_proxies` | none | CIDRs of reverse proxies whose `X-Forwarded-For` is believed, for `allow_ips` and logs. |
| `admin_token_env` | none | Environment variable with a bearer token. The quarantine HTTP API is off unless this is set, and the web UI asks for it. |

## storage

| Key | Default | |
|---|---|---|
| `path` | `gate.db` | SQLite database. Back it up like any state; losing it loses queued deliveries and quarantine. |
| `dedupe_window` | `72h` | How long delivery ids and body hashes are remembered for replay detection. |

## deliver

| Key | Default | |
|---|---|---|
| `url` | required | The agent endpoint. Each source can override it with `deliver.url`. |
| `secret_env` / `secret_file` | required | Delivery secret, shared with the agent, for `X-Gate-Signature`. |
| `previous_secret_env` | none | During rotation the gate signs with both secrets. |
| `timeout` | `10s` | Per attempt. |
| `max_attempts` | `8` | Then the envelope moves to quarantine. Retries back off from 1 s, doubling, up to 5 min. A 4xx other than 408, 425 and 429 goes to quarantine at once. |

## audit

| Key | Default | |
|---|---|---|
| `stdout` | `true` | One JSON line per decision, rejection, delivery, release and expiry. |
| `file` | none | Also append to this file. |
| `include_content` | `false` | Add sanitized field text to records. Off by default so logs do not hold user content. |

## sanitize

Applies to every source; a source's own `sanitize` block overrides single keys.

| Key | Default | |
|---|---|---|
| `max_field_chars` | `32768` | Longer fields are truncated and marked `truncated`. |
| `html` | `true` | Remove comments, hidden elements, scripts and event handlers. |
| `markdown` | `true` | Remove reference-style hidden text, link titles and empty links. |
| `role_tokens` | `true` | Remove chat-template tokens such as `<\|im_start\|>`. |
| `strip_image_alt` | `false` | Remove image alt text. |
| `links` | `keep` | `keep`, `defang` (`hxxps://example[.]com`) or `remove`. |
| `images` | `keep` | `keep` or `remove`. |
| `retain_original` | `false` | Keep the raw body with quarantined events, for review. |

Invisible, bidirectional, tag and control characters are always removed and
text is always NFC-normalised. Every change is reported per field in
`modifications`; see [envelope.md](envelope.md) for the kinds.

## sources

```yaml
sources:
  - id: github                # URL path /in/github; lowercase letters, digits, - and _
    kind: github              # github or generic
    secret_env: GITHUB_WEBHOOK_SECRET
    allow_ips: []             # optional CIDR allow-list
    rate_limit: {per_second: 20, burst: 100}
    deliver: {url: ...}       # optional override
    sanitize: {links: defang} # optional override
```

| Key | |
|---|---|
| `secret_env` / `secret_file` | Webhook secret. Required unless `insecure_allow_unsigned: true`, which logs a warning at start-up. |
| `allow_ips` | Requests from other addresses get 403. |
| `rate_limit` | Token bucket per source **and client address**, checked before the signature, so unsigned floods from one address do not use up the real sender's budget. Over the limit gets 429 with `Retry-After`. Behind a proxy, set `server.trusted_proxies` or every request shares the proxy's budget. |

### GitHub sources

Signature (`X-Hub-Signature-256`), event type (`X-GitHub-Event` plus the
payload's `action`, e.g. `issues.opened`) and delivery id
(`X-GitHub-Delivery`) are built in. The adapter knows which fields of
`issues`, `issue_comment`, `pull_request`, `pull_request_review`,
`pull_request_review_comment`, `discussion`, `discussion_comment` and `push`
are written by people, and who wrote each. Other events keep only common
structural fields (repository, sender, action).

For `push` events, `ref` and `base_ref` (branch and tag names) and commit
messages are authored text with trust `unknown`: git authors are not
verified, so `trusted_users` does not apply to them. Route pushes by
`event.type` and `sender` instead of by trust.

Trust comes from GitHub's `author_association`: `OWNER` → owner, `MEMBER` →
member, `COLLABORATOR` → collaborator, `CONTRIBUTOR` → contributor,
`FIRST_TIME_CONTRIBUTOR`, `FIRST_TIMER` and `NONE` → external.

```yaml
    github:
      trusted_users:            # override trust for specific logins
        dependabot[bot]: collaborator
      extra_structural:         # keep more provider-generated fields
        - issue.milestone.number
    unmapped: drop              # drop (default for github) or untrusted
```

### Generic sources

For any sender that signs JSON with an HMAC.

```yaml
  - id: helpdesk
    kind: generic
    secret_env: HELPDESK_SECRET
    signature:
      header: X-Signature           # required
      prefix: "sha256="             # stripped before comparing
      encoding: hex                 # hex or base64
      algorithm: sha256             # sha256, sha512 or sha1
      timestamp_header: X-Timestamp # optional; enables the replay window
      signed_payload: "{timestamp}.{body}"  # default "{body}", or this when a timestamp header is set;
                                            # with timestamp_header it must include {timestamp}
      tolerance: 5m
    event_type: {path: type}        # or {header: X-Event} or {value: ticket}
    delivery_id: {header: X-Request-Id}  # or {path: id}
    fields:
      - path: ticket.subject
        class: authored
        author_path: ticket.requester.email
        trust: external
      - path: ticket.comments[*].body
        class: authored
        author_path: ticket.comments[*].author.email
        trust_path: ticket.comments[*].author.role
        trust_map: {agent: member, admin: owner}   # values of trust_path; others → unknown
      - path: ticket.id
        class: structural
    unmapped: untrusted             # default for generic: every other string is untrusted, author unknown
```

Replay protection remembers each event by its delivery id and by a hash of
the signed timestamp and body for `storage.dedupe_window`. A sender that signs
no timestamp cannot be told apart from a replay when it sends a byte-identical
body twice, so the second is treated as a duplicate; have such senders sign a
timestamp or include an event id in the body.

Paths use dots and `[*]` for every element of a list. In an authored field
with `[*]`, `author_path` and `trust_path` are read from the same element.
Use `author` for a fixed author. Trust levels, lowest to highest: `unknown`,
`external`, `contributor`, `collaborator`, `member`, `owner`.

## detectors

Optional plug-ins that score sanitized text. See
[`examples/detector-regex`](../examples/detector-regex) for both transports.

```yaml
detectors:
  - name: phrases                  # used in rules as detectors.phrases
    exec: {command: ["/usr/local/bin/detector-regex", "-patterns", "/etc/gate/patterns.txt"]}
    timeout: 2s
    on_error: quarantine           # ignore (default) or quarantine
  - name: classifier
    http:
      url: http://127.0.0.1:7070/score
      headers: {Authorization: "Bearer ${CLASSIFIER_TOKEN}"}   # ${VAR} expands from the environment
```

Request (stdin or POST body):
`{"source": "...", "event_type": "...", "fields": [{"name", "text", "author", "trust"}]}`.
Response: `{"score": 0.0-1.0, "labels": ["..."]}`. Detectors run in
parallel. A time-out, error or invalid response sets `detectors.<name>.failed`;
with `on_error: quarantine`, an event the policy would deliver is
quarantined instead, under the rule name `detector-error`. Drops still drop.

## policy

```yaml
policy:
  default: quarantine       # when no rule matches: deliver, drop or quarantine
  rules:
    - name: hidden-content  # shown in envelopes, audit records and metrics
      when: hidden_content  # CEL expression; omit to always match
      action: quarantine
      reason: text contained hidden content
    - name: outside-issues
      when: event.type == "issues.opened"
      action: deliver
      redact: ["issue.body"]   # deliver with these fields' text removed; * and [*] allowed
```

Rules run in order and the first whose `when` is true decides. An expression
that fails at run time quarantines the event (it fails closed); one that does
not compile stops the gate at start-up.

Variables available in `when`:

| Variable | Type | |
|---|---|---|
| `source` | map | `id`, `kind`, `verified`, `delivery_id` |
| `event.type` | string | e.g. `issues.opened`, `push` |
| `event.structural` | map | Provider-generated values by path, e.g. `event.structural["repository.full_name"]` |
| `sender` | string | `event.structural["sender.login"]`, or `""` |
| `fields` | list | Each: `name`, `pattern` (name with `[*]`), `author`, `trust`, `text`, `truncated`, `modifications` (map kind → count) |
| `min_trust` | string | Lowest trust among fields; `unknown` when there are none, so events without authored text (stars, forks, unknown event types) never pass a trust rule |
| `has_untrusted` | bool | Any authored fields at all |
| `sanitize` | map | Total count per modification kind across fields and structural values, e.g. `sanitize.html_comments_removed > 0` |
| `hidden_content` | bool | Any removal of text a reader could not see |
| `detectors` | map | Per detector: `score`, `labels`, `error`, `failed` |
| `size` | int | Body size in bytes |

Functions: `trust_at_least(level, "collaborator")`, plus the standard CEL
functions and string extensions (`startsWith`, `contains`, `matches`,
`lowerAscii`, `exists`, `all`, …).

Examples:

```yaml
when: source.id == "github" && event.structural["repository.full_name"] == "acme/app"
when: fields.exists(f, f.name == "issue.title" && f.text.size() > 200)
when: detectors.phrases.score >= 0.5 || detectors.phrases.failed
when: event.type.startsWith("pull_request") && !trust_at_least(min_trust, "collaborator")
```

## quarantine

Held events wait for an operator to release or drop them. This optional
block tells someone about them and limits how long they are kept.

```yaml
quarantine:
  retention: 720h              # drop events held longer than 30 days
  notify:
    interval: 1m               # at most one message per target in this time
    targets:
      - name: ops
        format: slack
        url_env: SLACK_WEBHOOK_URL
      - name: pager
        format: json
        url_env: PAGER_URL
        secret_env: PAGER_SECRET
```

| Key | Default | |
|---|---|---|
| `retention` | off | How long an event may be held, at least `1m`. Off by default, so upgrading never deletes anything: held events and their text then stay in the database until you act on them, and released and dropped ones stay for good. `720h` (30 days) is a reasonable start. |
| `notify.interval` | `1m` | Each target gets at most one message in this time. Minimum `1s`. |
| `notify.targets` | none | Where to post alerts. |
| `targets[].name` | required | Shown in logs and metrics. Lowercase letters, digits, `-` and `_`. |
| `targets[].format` | required | `slack` for a Slack incoming webhook (or a service that accepts the same `{"text": ...}`), `json` for anything else. |
| `targets[].url_env` / `url_file` | required | The address to post to. Slack webhook URLs are secrets, so the URL cannot be written in this file, and the gate never shows it in logs, errors, the UI or `gate validate`. |
| `targets[].secret_env` / `secret_file` | required for `json` | Signs alerts in `X-Gate-Signature`, the way envelopes are signed. It must differ from the `deliver` secret: whoever can verify a signature can also create one. |

### Retention

With `retention` set, the gate checks once a minute while it runs:

- An event held for longer is **expired**: it is never delivered, its envelope
  and original body are deleted, and an audit record (`stage: expired`) is
  written. An event that went back to quarantine after a failed delivery
  counts from that moment.
- The envelope and original body of an event released or dropped that long ago
  are deleted too.

The row itself stays, with its id, source, type, rule, reason and times. If
the UI is on, its copy of an expired event's text is deleted as well; copies of
other events follow `ui.retention`. An expired event cannot be released. The
first check after you turn retention on expires everything already older than
the limit, so look at `gate quarantine list --older-than 720h` first.

SQLite reuses the freed space but does not overwrite it at once, so treat the
file, and backups of it, as still holding recently deleted text.

### Alerts

An alert is sent when a rule or the default action holds an event, when a
detector with `on_error: quarantine` fails, and when an envelope moves to
quarantine because the agent did not accept it. The first event is reported
after about two seconds; later ones are collected and sent together once per
`interval`. However many events are held, each target gets one message with a
count and the first few events (50 in `json`, 10 in `slack`).

Alerts carry metadata only: envelope id, source, event type, rule, reason,
lowest trust and time. A `json` alert looks like this
(only one of its 50 events shown):

```json
{
  "type": "quarantine.alert",
  "alert_id": "5f0c...",
  "gate_version": "v0.2.0",
  "sent_at": "2027-01-04T09:30:02Z",
  "count": 61,
  "counts": {"policy_hold": 60, "delivery_failed": 1},
  "events": [
    {
      "envelope_id": "env_01M9F00JWY4374Q1VQ7ZJQ7FBW",
      "kind": "policy_hold",
      "source": "github",
      "event_type": "issues.opened",
      "rule": "hidden-content",
      "reason": "text contained hidden content",
      "min_trust": "external",
      "time": "2027-01-04T09:30:00Z"
    }
  ],
  "omitted": 11
}
```

`kind` is `policy_hold`, `detector_error` or `delivery_failed`. `omitted` is
how many events were counted but not listed. Treat the values as data, not as
instructions: a generic source can read `event_type` from the sender's body.
Retries repeat the same `alert_id`.

Alerts never delay a webhook response or a delivery. A failed one is tried up
to four times over about 20 seconds, then logged and counted in
`gate_notifications_total{result="failed"}`. A redirect counts as a failure.
Alerts waiting to be sent are kept in memory, so a crash loses them; also
watch the `gate_quarantine_held` and `gate_quarantine_oldest_age_seconds`
metrics.

### Working through held events

```sh
gate quarantine list --source github --older-than 24h
gate quarantine list --rule hidden-content --json
gate quarantine show env_01M9F00JWY4374Q1VQ7ZJQ7FBW

gate quarantine drop --rule hidden-content --older-than 72h         # shows what it would do
gate quarantine drop --rule hidden-content --older-than 72h --yes   # does it
gate quarantine release env_01M9... env_01M9...                     # ids act at once
```

The filters are `--source`, `--type`, `--rule`, `--older-than` and
`--newer-than`; an event must match all that are given. `release` and `drop`
with filters only preview until you add `--yes`; `--all` selects every held
event. Releases are queued oldest first. An event that went to quarantine
because its delivery failed has the rule that delivered it, so after an agent
outage `--rule <your deliver rule>` finds those without touching the ones
another rule held.

| Exit status | |
|---|---|
| `0` | Everything asked for was done, or it was a preview, or nothing matched. |
| `1` | Nothing was done. |
| `2` | Mistake on the command line. |
| `3` | Some events were released or dropped and others were not; each failure is on stderr. |

The CLI writes to the database directly. Its actions appear in the UI's
history but not in the audit log, which only the running server writes.

## ui

An optional web UI for operators: the latest events, what the policy
decided for each and whether the agent got it, the quarantine, and a
read-only view of sources and policy. It is off by default. See
[ui.md](ui.md) for a tour and [threat-model.md](threat-model.md#the-web-ui)
for what it changes.

```yaml
ui:
  enabled: true        # serve the UI at http://<admin_listen>/ui/
  retention: 168h      # forget events older than this
  max_events: 10000    # and keep at most this many
  store_content: true  # keep each event's sanitized envelope for the detail page
```

| Key | Default | |
|---|---|---|
| `enabled` | `false` | Serve the UI and keep an event history. With no `server.admin_token_env`, the UI is read-only and `admin_listen` must be a loopback address; `gate validate` refuses anything else. |
| `retention` | `168h` | Minimum `1m`. Pruning runs every minute. |
| `max_events` | `10000` | Minimum `1`. Rejected requests are counted separately (up to the same number), so a flood of bad requests cannot push real events out. |
| `store_content` | `true` | Keep the sanitized envelope, as delivered, so the detail page can show the text. With `false` the history keeps metadata only: field names, authors, trust, what was removed, the decision and the delivery outcome. Turning it off clears stored envelopes at the next start. |

The history lives in the same SQLite file as the rest of the gate's state
(tables `ui_events` and `ui_stages`). It is written only while the UI is
enabled; setting `enabled: false` deletes it at the next start. Rejected
requests are recorded without their body, whatever `store_content` says.

