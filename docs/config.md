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
| `stdout` | `true` | One JSON line per decision, rejection, delivery and release. |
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
| `previous_secret_env` / `previous_secret_file` | The secret being rotated out. Requests made with either secret are accepted. See [Rotating a webhook secret](#rotating-a-webhook-secret). |
| `allow_ips` | Requests from other addresses get 403. |
| `rate_limit` | Token bucket per source **and client address**, checked before the signature, so unsigned floods from one address do not use up the real sender's budget. Over the limit gets 429 with `Retry-After`. Behind a proxy, set `server.trusted_proxies` or every request shares the proxy's budget. |

### Rotating a webhook secret

Every source kind, `github` included, can accept two secrets at once, so a
secret can change without losing events:

1. Move the secret in use to `previous_secret_env`, put the new one in
   `secret_env`, and restart the gate. It now accepts both.
2. Change the secret at the sender.
3. When events signed with the old secret have stopped, retries included,
   remove `previous_secret_env` and restart.

```yaml
    secret_env: GITHUB_WEBHOOK_SECRET
    previous_secret_env: GITHUB_WEBHOOK_SECRET_OLD
```

If the sender generates the new secret itself, it may sign with both for a
while (Stripe does); start at step 2 and do step 1 before that period ends.

`gate validate` and the start-up log say while a rotation is active. The old
secret works until you remove it, so if it leaked, finish quickly. The gate
does not record which of the two secrets a request used.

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

For any sender that signs JSON with an HMAC, or that can at least send a
secret token. `signature.scheme` picks how requests are checked:

| `scheme` | For | Other `signature` keys |
|---|---|---|
| `hmac` (default) | An HMAC in a header, described key by key as below. | `header` (required), `prefix`, `encoding`, `algorithm`, `timestamp_header`, `signed_payload`, `tolerance` |
| `standard-webhooks` | [Standard Webhooks](https://www.standardwebhooks.com/), used by OpenAI, GitLab, Svix and others. | `tolerance` (default `5m`) |
| `stripe` | The [`Stripe-Signature`](https://docs.stripe.com/webhooks) header. | `tolerance` (default `5m`) |
| `token` | A static secret in a header. **Weaker**; see [Token sources](#token-sources). | `header` (required), `prefix` |

A setting that contradicts the scheme is a config error. Ready-made settings
for some providers are [below](#settings-for-common-providers).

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
the signed timestamp, signed message id (`standard-webhooks` only) and body for `storage.dedupe_window`. A sender that signs
neither timestamp nor id cannot be told apart from a replay when it sends a byte-identical
body twice, so the second is treated as a duplicate; have such senders sign a
timestamp or include an event id in the body.

Paths use dots and `[*]` for every element of a list. In an authored field
with `[*]`, `author_path` and `trust_path` are read from the same element.
Use `author` for a fixed author. Trust levels, lowest to highest: `unknown`,
`external`, `contributor`, `collaborator`, `member`, `owner`.

#### Standard Webhooks

- The gate reads `webhook-id`, `webhook-timestamp` and `webhook-signature`,
  or the same three with Svix's `svix-` prefix. It never mixes the two sets.
- Give the secret exactly as the sender shows it. `whsec_` is removed and the
  rest is base64-decoded; a secret that is not base64 is a config error.
- The signed message id becomes the delivery id unless `delivery_id` is set.
  An id with a `.` is refused: `.` separates the signed parts, so such an id
  would make it unclear what was signed.
- Only symmetric `v1` signatures are checked. A sender that signs only with
  asymmetric keys (`whpk_`, `v1a`, `v2a`) cannot be used yet.

#### Stripe

- Use the endpoint's signing secret as it is, including `whsec_`.
- Only `v1` signatures count. `v0`, which Stripe adds in sandboxes, and the
  unsigned debugging entries are ignored.

#### Token sources

Some senders cannot sign and only repeat a fixed secret in a header.
`scheme: token` accepts those, and it is much weaker than a signature:

- **The token does not cover the body.** Someone who can change the request
  on its way is not detected.
- **Replays with a changed body are not caught.** Only an identical body, or
  a known delivery id, is recognised as a duplicate.
- **Anyone who sees one request has the token** and can send any event.

So the envelope says `"verified": false` and `"auth": "token"`, and policy
rules see the same in `source.verified` and `source.auth`. A rule that needs
`source.verified` does not match these events. `gate validate` and the
start-up log warn about each token source. Use a signing scheme if the sender
has one; otherwise require HTTPS, use a long random token
(`openssl rand -hex 32`), and set `allow_ips` if the sender publishes its
addresses.

```yaml
  - id: telegram
    kind: generic
    secret_env: TELEGRAM_WEBHOOK_TOKEN
    signature: {scheme: token, header: X-Telegram-Bot-Api-Secret-Token}
    delivery_id: {path: update_id}
```

For a bearer token use `header: Authorization` and `prefix: "Bearer "`.

#### Limits on signature headers

For every scheme, a header with more than 16 signatures is refused. The
presets are stricter than `hmac`: they also refuse a signature header over
8 KiB, an authentication header sent twice, and any timestamp that is not
plain Unix seconds.

#### Settings for common providers

Add these lines to a source with `kind: generic` and a `secret_env`. They come
from the provider's documentation, linked in the first column (read in
December 2026), and have not been tried against the live services. Fields not
listed under `fields` arrive as untrusted text with an unknown author, so map
the ones your policy or agent relies on.

<!-- provider-table -->
| Provider | `signature` | `event_type` | `delivery_id` |
|---|---|---|---|
| [OpenAI](https://platform.openai.com/docs/guides/webhooks) | `signature: {scheme: standard-webhooks}` | `event_type: {path: type}` | signed id |
| [GitLab](https://docs.gitlab.com/user/project/integrations/webhooks/), signing token (19.0 or later) | `signature: {scheme: standard-webhooks}` | `event_type: {path: object_kind}` | signed id |
| [GitLab](https://docs.gitlab.com/user/project/integrations/webhooks/), secret token (weaker) | `signature: {scheme: token, header: X-Gitlab-Token}` | `event_type: {path: object_kind}` | `delivery_id: {header: Idempotency-Key}` |
| [Svix](https://docs.svix.com/receiving/verifying-payloads/how-manual) senders | `signature: {scheme: standard-webhooks}` | depends on the sender | signed id |
| [Stripe](https://docs.stripe.com/webhooks) | `signature: {scheme: stripe}` | `event_type: {path: type}` | `delivery_id: {path: id}` |
| [Linear](https://linear.app/developers/webhooks) | `signature: {header: Linear-Signature}` | `event_type: {header: Linear-Event}` | `delivery_id: {header: Linear-Delivery}` |
| [Sentry](https://docs.sentry.io/organization/integrations/integration-platform/webhooks/) | `signature: {header: Sentry-Hook-Signature}` | `event_type: {header: Sentry-Hook-Resource}` | `delivery_id: {header: Request-ID}` |
| [PagerDuty](https://docs.pagerduty.com/developer/verifying-webhook-signatures) v3 | `signature: {header: X-PagerDuty-Signature, prefix: "v1="}` | `event_type: {path: event.event_type}` | `delivery_id: {path: event.id}` |
| [Zendesk](https://developer.zendesk.com/documentation/webhooks/verifying/) | `signature: {header: X-Zendesk-Webhook-Signature, encoding: base64, timestamp_header: X-Zendesk-Webhook-Signature-Timestamp, signed_payload: "{timestamp}{body}"}` | depends on the body you define | `delivery_id: {header: X-Zendesk-Webhook-Invocation-Id}` |
| [Jira Cloud](https://developer.atlassian.com/cloud/jira/platform/webhooks/) | `signature: {header: X-Hub-Signature, prefix: "sha256="}` | `event_type: {path: webhookEvent}` | `delivery_id: {header: X-Atlassian-Webhook-Identifier}` |
| [Shopify](https://shopify.dev/docs/apps/build/webhooks/verify-deliveries), classic webhooks | `signature: {header: X-Shopify-Hmac-Sha256, encoding: base64}` | `event_type: {header: X-Shopify-Topic}` | `delivery_id: {header: X-Shopify-Webhook-Id}` |
| [Typeform](https://www.typeform.com/developers/webhooks/secure-your-webhooks/) | `signature: {header: Typeform-Signature, prefix: "sha256=", encoding: base64}` | `event_type: {path: event_type}` | `delivery_id: {path: event_id}` |
| [Telegram](https://core.telegram.org/bots/api#setwebhook) (weaker) | `signature: {scheme: token, header: X-Telegram-Bot-Api-Secret-Token}` | none | `delivery_id: {path: update_id}` |
<!-- /provider-table -->

Linear and Sentry send a timestamp header, but it is not part of what they
sign, so the gate cannot use it to reject old requests; replays are caught
by `storage.dedupe_window` only. The same holds for every row without a
signed timestamp (PagerDuty, Jira,
Shopify, Typeform and the token sources).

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
| `source` | map | `id`, `kind`, `verified`, `auth`, `delivery_id`. `verified` is true only when a signature over the body matched. `auth` is `"token"` for [token sources](#token-sources) and `""` for all others |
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

