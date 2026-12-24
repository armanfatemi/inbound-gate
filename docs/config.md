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
destinations: { ... } # optional: more agents, chosen by policy rules
audit:    { ... }    # decision log
sanitize: { ... }    # cleaning defaults for every source
sources:  [ ... ]    # one entry per webhook sender
detectors: [ ... ]   # optional scoring plug-ins
policy:   { ... }    # rules that decide deliver, drop or quarantine
quarantine: { ... }  # alerts about held events, and when they expire
ui:       { ... }    # optional web UI on the admin listener
```

Durations use Go syntax: `500ms`, `10s`, `5m`, `72h`.

The gate reads the file when it starts. To apply a change to a running gate,
[reload it](#reloading).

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
| `dedupe_window` | `72h` | How long delivery ids and body hashes are remembered for replay detection. At least twice the longest signature tolerance of your sources; anything shorter is an error. |

## deliver

| Key | Default | |
|---|---|---|
| `url` | required | The agent endpoint. Each source can override it with `deliver.url`. |
| `secret_env` / `secret_file` | required | Delivery secret, shared with the agent, for `X-Gate-Signature`. |
| `previous_secret_env` / `previous_secret_file` | none | During rotation the gate signs with both secrets. |
| `timeout` | `10s` | Per attempt. |
| `concurrency` | `1` | How many envelopes each destination is sent at once, 1 to 64. With 1, an agent handles one envelope at a time and they arrive in order. Above 1 the gate sends groups of up to this many, **and order is no longer kept**. |
| `max_attempts` | `8` | Then the envelope moves to quarantine. Retries back off from 1 s, doubling, up to 5 min. A 4xx other than 408, 425 and 429 goes to quarantine at once. |

Each agent has its own queue, so a slow or dead one delays only its own
events. An agent is a named destination (below) or, without a name, a URL:
sources that share a `deliver.url` share a queue. Within a queue, events go
out in the order they arrived; one waiting for a retry does not hold up the
ones behind it.

An agent that answers 429 or 503 with `Retry-After` (seconds or an HTTP
date) sets the wait before the next attempt at that event, if it is longer
than the gate's own back-off. The gate waits at most 1 hour, and the attempt
still counts toward `max_attempts`.

Redirects are not followed: an envelope goes to the configured URL or
nowhere. A 3xx answer counts as a failed attempt, so configure the final URL.

## destinations

Optional. Named agents that a policy rule can pick with `to`:

```yaml
deliver:
  url: http://restricted-agent:3000/events    # the default: your least privileged agent
  secret_env: GATE_DELIVERY_SECRET
destinations:
  maintainer:
    url: http://maintainer-agent:3000/events
    secret_env: MAINTAINER_AGENT_SECRET       # its own secret
policy:
  rules:
    - name: maintainers
      when: trust_at_least(min_trust, "collaborator")
      action: deliver
      to: maintainer
    - name: outside-issues
      when: event.type == "issues.opened"
      action: deliver                         # no "to": the default
```

| Key | Default | |
|---|---|---|
| `url` | required | The agent endpoint. |
| `secret_env` / `secret_file` | the `deliver` secret | This agent's delivery secret. Give each agent its own: whoever holds a secret can forge envelopes for every agent that accepts it. `gate validate` says when two destinations share one, and the gate warns at start-up. |
| `previous_secret_env` / `previous_secret_file` | none | As in `deliver`, for rotating this destination's own secret. |
| `timeout` | `deliver.timeout` | Per attempt. |

Names use lowercase letters, digits, `-` and `_`. `default` is taken: it
stands for the `deliver` block and any source's `deliver.url`. `max_attempts`
and `concurrency` come from `deliver`.

**The default matters.** An event that a rule held has no destination yet.
Releasing it sends it to its source's default, whoever wrote it, unless you
pick another: `gate quarantine release <id> --to NAME`. So let the default be
the least privileged agent. The web UI and the admin API have no such choice;
use the command for that.

Two kinds of held event do remember a destination and go back to it on
release: one whose delivery failed there, and one the policy would have
delivered there if a detector had not failed. `gate quarantine list` and
`show` say where a release goes; `--to default` picks the default instead.

**Changing destinations.** Events remember a destination's name. Its URL and
secret are read from the config in use when the event is sent, so a new URL or
a rotated secret applies to queued and held events too. If a config change
takes away the place an event is bound for, the gate does not guess:

| Change | Queued events | Held events |
|---|---|---|
| A named destination is removed or renamed | Move to quarantine: `destination "x" is no longer in the config` | A release is refused until you put the name back or use `--to` |
| `deliver.url` or a source's `deliver.url` changes | Move to quarantine: `its source's delivery address was changed or removed...` | A release goes to the new address |
| A source is removed | Delivered if they are for `deliver.url`, otherwise quarantine | A release is refused unless they are for `deliver.url`; use `--to` |

So let the queue drain before you move the default agent (`gate_outbox_depth`
is 0), or release the events afterwards.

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

`markdown: true` also tells the sanitizer that the text is Markdown, so that a
few rules (definitions, link titles, `title` attributes, `<?`) leave code alone.
Set it to `false` for a source that sends raw HTML, where a code fence means
nothing.

Two kinds are signals. They report text that was kept, and `hidden_content` does
not include them. On a source whose readers see rendered Markdown, such as
GitHub, you can hold those events too:

```yaml
- name: unrendered-text
  when: sanitize.unrendered_text_found > 0 || sanitize.link_text_mismatch_found > 0
  action: quarantine
  reason: text a reader of the rendered page would not see
```

## sources

```yaml
sources:
  - id: github                # URL path /in/github; lowercase letters, digits, - and _
    kind: github              # github, gitlab, slack, linear or generic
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
   `secret_env`, and restart the gate. It now accepts both. With `secret_file`
   and `previous_secret_file`, a [reload](#reloading) is enough.
2. Change the secret at the sender.
3. When events signed with the old secret have stopped, retries included,
   remove `previous_secret_env` and restart (or reload).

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

### GitLab sources

For project and group [webhooks](https://docs.gitlab.com/user/project/integrations/webhooks/)
from gitlab.com or your own GitLab. See [gitlab.md](gitlab.md) for creating
one.

```yaml
  - id: gitlab
    kind: gitlab
    secret_env: GITLAB_SIGNING_TOKEN
    signature: {scheme: standard-webhooks}   # required: standard-webhooks or token
    gitlab:
      trusted_users:              # by numeric user id
        1234: member
      agent_users: [5678]         # the agent's own accounts
    unmapped: drop                # drop (default for gitlab) or untrusted
```

**Signature.** You have to name the scheme; the gate never picks the weaker one
or falls back to it.

- `standard-webhooks` checks the signature made with the webhook's **signing
  token** (GitLab 19.0 or later). `tolerance` is the only other key.
- `token` compares the webhook's **secret token** (`X-Gitlab-Token`). It is
  weaker: the envelope says `"verified": false` and `"auth": "token"`. See
  [Token sources](#token-sources).

**Delivery id.** The signed `webhook-id`, or `Idempotency-Key` (GitLab 17.4 or
later) with `scheme: token`. Both stay the same when GitLab retries.
`X-Gitlab-Event-UUID` is not used, because events that cause each other share
it.

**Event type.** Read from the body, because the `X-Gitlab-Event` header is not
signed:

| `event.type` | |
|---|---|
| `issue.open`, `.update`, `.close`, `.reopen` | Issues |
| `work_item.<action>` | Tasks, incidents, epics and other work items, with the same actions. GitLab sends those created through its REST issues API as `issue.<action>`; `object_attributes.type` says what they are |
| `merge_request.open`, `.update`, `.close`, `.reopen`, `.merge`, `.approval`, `.approved`, `.unapproval`, `.unapproved` | Merge requests |
| `note.issue`, `note.merge_request`, `note.commit`, `note.snippet`, `note.epic`, `note.other` | Comments, by what they are on. `object_attributes.action` is `create` or `update` |
| `confidential_issue.<action>`, `confidential_work_item.<action>`, `confidential_note.<target>` | The same for confidential issues and work items, notes on them, and internal notes |
| `push`, `tag_push` | |
| `<object_kind>` or `<object_kind>.<action>` | Everything else, e.g. `pipeline`, `emoji.award`, `emoji.revoke`, `release.create`. Group member, project and subgroup events use GitLab's `event_name` |

**Trust.** GitLab sends no role, so nobody is trusted until you say so.
`trusted_users` is keyed on the numeric user id. Usernames are refused: people
can change theirs, and someone else can then take the old one. An id that is
not listed gives `external`; text whose author the event does not name gives
`unknown`. A public or private project makes no difference.

The person behind an event is often not the author of its text, so:

- Text takes the trust of who **wrote** it (`author_id`), never of who
  labelled, closed or merged it.
- If someone else **edited** it, the lower trust of the two counts. The field's
  `author` stays the original author.
  - Notes: the editor is `updated_by_id`. GitLab's `user` is then still the
    note's author, so do not rely on `user` for notes; use `actor.id`.
  - Descriptions: the editor is `last_edited_by_id`.
  - Titles and target branches: GitLab does not name the editor. The last
    person who changed anything about the issue or merge request
    (`updated_by_id`) counts as a possible one. So a trusted person's issue can
    become `external` after an unlisted person or bot changes its labels; list
    the accounts that do this.
  - If the event does not say who edited a text, it is `unknown`.
- Cloning an issue makes whoever clones it the author of someone else's words.
  The title and description of an issue that is opened with an `updated_by_id`
  are therefore `unknown`; GitLab sets it on clones, and on moved issues that
  had been changed before. **Later events** about a clone (a label, a note)
  carry no such sign, and its text then has the trust of whoever cloned it.
- GitLab only names the latest editor. Text that a stranger added before a
  trusted author's own later edit counts as the author's. For issues and merge
  requests, only the author and project members can edit.

**Text** (`untrusted`):

| Field | Author |
|---|---|
| `object_attributes.title`, `.description`, `.target_branch` (issue, work item, merge request) | The author and possible editors, as above |
| `object_attributes.source_branch`, and `.source.path_with_namespace` when it is a fork | The merge request's author, who chose them |
| `changes.title.previous`, `changes.description.previous`, `changes.target_branch.previous` | The author and whoever had edited before this event |
| `object_attributes.note` | The note's author and editor |
| `issue.*`, `merge_request.*` with the same names (on notes) | As for the issue or merge request itself |
| `snippet.title`, `.description`, `.content`, `.file_name` (on notes) | The snippet's author; `unknown` once it has been changed, as GitLab does not name the editor |
| `object_attributes.position.new_path`, `object_attributes.st_diff.*`, `commit.message` (on notes) | `unknown` |
| `ref`, `message` (of a tag), `commits[n].message` | `unknown`: the pusher may be passing on others' work, and git authors are not verified |
| `commits[n].added`, `.modified`, `.removed` | `unknown`. One field per list, one path per line |

`changes.*.current` is left out when it repeats the current text, and so is the
copy of a note that GitLab sends as `description`.

**Structural values**, where the event has them. All events: `object_kind`,
`event_type`, `event_name`, `project_id`, `project.id`,
`project.path_with_namespace`, `project.web_url`, `project.visibility_level`,
`user.id`, `user.username`, `user_id`, `user_username`,
`object_attributes.id`, `object_attributes.action`. Then:

- Issues, work items and merge requests, under `object_attributes.` (and under
  `issue.` or `merge_request.` on notes): `iid`, `state`, `type`, `url`,
  `author_id`, `updated_by_id`, `last_edited_by_id`, `assignee_ids`,
  `milestone_id`, `confidential`, `severity`, `health_status`, `weight`,
  `discussion_locked` and the timestamps; for merge requests also `draft`,
  `source_project_id`, `target_project_id`, `target_branch_protected`,
  `last_commit.id`, `oldrev`, `merge_commit_sha`, `squash_commit_sha`,
  `merge_status`, `detailed_merge_status`, `merge_user_id`, `reviewer_ids`,
  `blocking_discussions_resolved`, `first_contribution`, `system`,
  `system_action`, `head_pipeline_id` and the file and line counts.
- `labels`, `changes.labels.previous`, `changes.labels.current`,
  `issue.labels`, `merge_request.labels`: label names. Creating a label takes
  at least the Planner role (Reporter before GitLab 17.7), so they are treated
  like GitHub's.
- `assignees` and `reviewers`: usernames. Use the `_ids` lists in rules.
- Notes, under `object_attributes.`: `noteable_type`, `noteable_id`,
  `author_id`, `updated_by_id`, `internal`, `system`, `discussion_id`,
  `commit_id`, `line_code`, `type`, `url`, `resolved_by_id` and the lines and
  commits of `position`; `commit.id`, `commit.url`; `snippet.id`,
  `snippet.author_id`, `snippet.url`.
- Pushes: `before`, `after`, `checkout_sha`, `ref_protected`,
  `total_commits_count`, `commits.id`, `commits.url`.

A value that does not have the form GitLab documents is treated as unmapped.
The gate adds:

| Value | |
|---|---|
| `actor.id` | The user whose action caused the event: for an edited note, the editor. Missing when GitLab does not name them. |
| `actor.is_agent` | `actor.id` is in `agent_users`. Always present. |
| `confidential` | The issue, work item or note is confidential or internal. Always present. |
| `changes.fields` | Names of what changed, e.g. `["labels", "updated_at"]`. Always present for issues, work items and merge requests. |

An agent that comments where it also listens would trigger itself. Drop its own
actions first:

```yaml
    - name: own-actions
      when: source.kind == "gitlab" && event.structural["actor.is_agent"] == true
      action: drop
```

More examples:

```yaml
when: event.type == "issue.update" && "labels" in event.structural["changes.fields"] && "agent" in event.structural["changes.labels.current"]
when: event.type == "merge_request.open" && event.structural["object_attributes.source_project_id"] == event.structural["object_attributes.target_project_id"]   # not from a fork
when: event.type == "push" && fields.exists(f, f.name == "ref" && f.text == "refs/heads/main")
```

A rule that reads a missing key quarantines the event, so test for it first, as
the first example does. `sender` is empty for
GitLab; use `event.structural["actor.id"]`.

**Left out** with `unmapped: drop`: display names, email addresses, project and
label descriptions, the default branch, commit authors, the text of a merge
request's last commit, merge messages and approval rule names. **Other event
types** keep only the values listed under "All events", without text. Set
`unmapped: untrusted` to get the rest as text by an unknown author.

**Service Desk.** GitLab's Support Bot is the author of issues and notes that
arrive by email. Do not put it in `trusted_users`: the words are the
customer's.

**Replays with `scheme: token`.** Two events with the same body count as one
within `storage.dedupe_window`. For example, a tag that is pushed, deleted and
pushed again at the same commit is seen once. Signed sources do not have this
limit.

**Not supported:** custom webhook templates, unless they keep GitLab's own keys.
System hooks have not been tested.

### Slack sources

For the [Slack Events API](https://docs.slack.dev/apis/events-api). See
[slack.md](slack.md) for creating the Slack app.

```yaml
  - id: slack
    kind: slack
    secret_env: SLACK_SIGNING_SECRET   # the app's signing secret
    slack:
      team_trust:                 # by the author's workspace (T...) or organisation (E...)
        T012ABCDEF: collaborator
      trusted_users:              # by member id; wins over team_trust
        U012ABCDEF: owner
        T0PARTNER1/U034GHIJKL: contributor   # only when that member writes from that workspace
      trusted_bots:               # by app id (A...) or bot id (B...)
        A012ABCDEF: contributor
    unmapped: drop                # drop (default for slack) or untrusted
```

**Built in.** The signature (`X-Slack-Signature` over
`v0:{timestamp}:{body}`, at most 5 minutes old), the delivery id (`event_id`,
so Slack's retries are recognised although each has a new timestamp) and the
event type: `app_mention`, `message` or `message.<subtype>` such as
`message.message_changed`. Slack's `url_verification` check is answered once
its signature matches. It appears in the audit log with stage `handshake` and
creates no event, so it also never matches a policy rule. A source with
`insecure_allow_unsigned` accepts unsigned events but does not answer
unsigned checks.

**Trust.** Slack sends no role with a message, so nobody is trusted until you
say so. Names are never used, since people choose them. For a person:

1. An entry in `trusted_users` decides.
2. Otherwise `team_trust` applies to every workspace the event names for the
   author (`team`, `user_team`, `source_team`, `user_profile.team`) and the
   lowest result counts. An unlisted workspace gives `external`. In a channel
   shared with another organisation, `team` alone is not accepted as proof;
   nor is it when the event does not say whether the channel is shared.
3. With no workspace named, the author is `unknown`. Slack names none for a
   message with a file (`message.file_share`) or a thread reply that is also
   sent to the channel (`message.thread_broadcast`), so `team_trust` does not
   cover these. `trusted_users` does.

`team_trust` includes guests of that workspace, because events do not mark
them. The workspace that received the event (`team_id`) is never used for
trust.

Messages posted by an app, including those posted on behalf of a person, and
messages from Slackbot (`USLACKBOT`) get the trust in `trusted_bots`, and
otherwise `external`. They never get `team_trust` or `trusted_users`, because
bots repeat text that others wrote.

**Text** (`untrusted`) for `message` and `app_mention` events:

| Field | Author |
|---|---|
| `event.text`, `event.blocks[n]`, `event.metadata`, `topic`, `purpose`, channel names | The sender |
| `event.username`, `event.bot_profile.name`, `event.user_profile.*` names | The sender |
| `event.files[n].name` and `.title` | Who uploaded the file, with the lower trust if someone else edited it. `unknown` for linked documents and forwarded email |
| Other text about a file, such as `preview` | `unknown` |
| `event.attachments[n].*` | Always `unknown`: link previews and quoted messages are other people's words |
| The same under `event.message` (after an edit), `event.previous_message` (before it, or deleted) and `event.root` (the start of the thread) | The author of that message |

- **Blocks.** Slack sends a person's message twice, as `text` and as `blocks`.
  When both say the same, apart from formatting marks and white space, only
  `event.text` is delivered and `event.blocks_match_text` is `true`. When they
  differ it is `false` and both are delivered, one field per block, because
  Slack shows people the blocks and the text may not have been seen by anyone.
  Any block type is read, including ones the gate does not know. Block ids,
  action ids and styles are left out.
- **Slack's notation is decoded** before cleaning: `&lt;`, `&gt;` and `&amp;`
  are unescaped, `<!here>` becomes `@here`, and `<!subteam^S1>` and
  `<!date^...>` become `{!subteam^S1}` and `{!date^...}`. Without this the
  sanitizer would miss escaped tokens and take `<!here>` for an HTML comment.
  Mentions (`<@U012ABCDEF>`) and links (`<https://...|label>`) stay as they are.
  An HTML comment someone types as text is removed, as for every source.
- **File contents are not in the event.** The agent gets ids in
  `event.files.id`. Anything it then downloads has not passed through the gate.

**Structural values**, where the event has them: `team_id`, `api_app_id`,
`event_id`, `event_time`, `is_ext_shared_channel`, `authorizations.team_id`,
`authorizations.user_id`; and under `event.`: `subtype`, `user`, `channel`,
`channel_type`, `ts`, `event_ts`, `thread_ts`, `deleted_ts`, `team`,
`user_team`, `source_team`, `bot_id`, `app_id`, `hidden`, `client_msg_id`,
`edited.*`, `bot_profile.id` and `bot_profile.app_id`. The gate adds:

| Value | |
|---|---|
| `event.from_bot` | An app or Slackbot sent the message. Always present. |
| `event.from_this_app` | The app this event was sent to also wrote the message. For edits and deletions, the message that changed. Always present. |
| `event.blocks_match_text` | See above. Present when a message has both. |

An agent that posts where it also listens would trigger itself. Drop its own
messages first:

```yaml
    - name: own-messages
      when: source.kind == "slack" && event.structural["event.from_this_app"] == true
      action: drop
```

Other values are present only when Slack sends them, and a rule that reads a
missing key quarantines the event, so test for it first:
`"event.thread_ts" in event.structural && ...`. `sender` is empty for Slack;
use `event.structural["event.user"]`.

**Other event types** (reactions, joins and so on) keep only these structural
values. Set `unmapped: untrusted` to also get their remaining text with an
unknown author. `app_rate_limited` arrives as an event of that type.

**Not supported:** slash commands, buttons, shortcuts and modals. Slack sends
them form-encoded, and the gate answers 415. Socket Mode does not use
webhooks, so it cannot go through the gate.

### Linear sources

For [Linear's webhooks](https://linear.app/developers/webhooks), including
[agent sessions](https://linear.app/developers/agent-interaction). See
[linear.md](linear.md) for setting it up and for example rules. This source is
experimental: it has not been tested with a real workspace yet.

```yaml
  - id: linear
    kind: linear
    secret_env: LINEAR_WEBHOOK_SECRET  # the webhook's signing secret
    linear:
      trusted_users:              # by user id; wins over workspace_trust
        b5ea5f1f-8adc-4f52-b4bd-ab4e84cf51ba: member
      workspace_trust:            # everyone else in a workspace, by organizationId
        dc844923-f9a4-40a3-825c-dea7747e57d6: contributor
      own_app:                    # this agent's app user id and OAuth client id
        - a9e47000-1111-4111-8111-111111111111
      tolerance: 1m               # default; how old webhookTimestamp may be
    unmapped: drop                # drop (default for linear) or untrusted
```

**Built in.** The signature (`Linear-Signature` over the raw body), then the
age of `webhookTimestamp` in that signed body. A request without a readable one
is refused; the `Linear-Timestamp` header is not signed and not used. The clock
may be at most a minute behind Linear's, whatever `tolerance` is. `tolerance`
must be at least a minute shorter than `storage.dedupe_window`, so that a
replay is always recognised. [linear.md](linear.md#late-events-and-retries)
says when to raise it.

The delivery id is `Linear-Delivery`. An event is also recognised by its signed
body without `webhookTimestamp`, so a retry with a new time and a new id is
still a duplicate. The gate answers Linear with `200` instead of `202`, because
Linear counts any other status as a failure.

**Event types** are the payload's `type` in lower case with underscores, a dot
and its `action`: `issue.create`, `issue.update`, `issue.remove`,
`comment.create`, `project_update.create`, `issue_label.create`,
`reaction.create`, `issue_sla.breached`. Agent sessions are
`agent_session.created` and `agent_session.prompted`. The unsigned
`Linear-Event` header is not used.

**Trust.** Linear sends no role with an event, so nobody is trusted until you
say so. Names and emails are never used. A person gets their level in
`trusted_users`, otherwise the workspace's in `workspace_trust`, otherwise
`external`. `workspace_trust` includes guests and other agents, because events
do not mark them. The person who triggered an event (`actor`) lends trust to a
text only if the event shows that they wrote it:

| Text | Author |
|---|---|
| Title, name, description and content of an issue, project, label, document or initiative, and the body of a project or initiative update, in its `create` event | The creator, if they are also the actor |
| The same in any later event | `unknown`: others may have edited it, and the event does not say who |
| A comment's body, now (`data.body`) and before an edit (`updatedFrom.body`) | The commenter. If someone else posted or edited it, the lower trust of the two |
| Any of these, if the event shows it came from an integration, an app or an external user, or is synced with another service | The external user, `external`; or `unknown` if there is none. Never `trusted_users` or `workspace_trust` |
| An issue made from a comment or a template | `unknown` |
| Other old values in `updatedFrom` | `unknown` |
| `agentActivity.content.body`: what someone wrote in the session | Who wrote it, by `trusted_users` only |
| `agentSession.comment.body`, `previousComments[n].body` and other comments inside an event | The commenter, by `trusted_users` only: these do not say whether they came from outside |
| `agentSession.issue.title` and `.description`, `guidance[n].body` | `unknown`: the event names no author |
| `promptContext` | Always `unknown`: one string with text by many people |
| Names of teams, labels, states, projects and cycles inside an event; `quotedText`; emoji names | `unknown`: members choose these |

People's names and emails are left out. In `promptContext`, Linear's
`<title>...</title>` and `<user id="...">...</user>` are rewritten with braces,
as `{title}...{/title}`; the sanitizer would otherwise remove them as a hidden
element and a chat role, and report hidden content in every session.

**Structural values** are ids (`data.id`, `actor.id`, `organizationId`,
`agentSession.id` and so on), `identifier` (`ENG-123`), team keys, times,
numbers, and fixed words such as `data.state.type`, `data.health`,
`data.integrationSourceType`, `agentSession.status` and `agentActivity.signal`.
A value that does not have the exact form Linear documents for its key is not
used. An issue's address contains its title, so `url` keeps only the fixed part:
`https://linear.app/acme/issue/ENG-123`. Other addresses are left out. The gate
adds:

| Value | |
|---|---|
| `event.from_bot` | An app or integration triggered the event or wrote the comment. Always present. Linear may describe an agent as an ordinary user, so `false` does not prove a person. |
| `event.from_this_app` | The agent itself did. Always present. For comments and project updates, also when someone else edits or resolves the agent's own. Outside agent events it is only ever `true` if `own_app` is set. |
| `event.changed` | Names of the properties an update changed, such as `["title", "updatedAt"]`. Present for events with `data`. |

An agent that comments where it also listens would trigger itself. Set
`own_app` and drop its events first:

```yaml
    - name: own-events
      when: source.kind == "linear" && event.structural["event.from_this_app"] == true
      action: drop
```

Other values are present only when Linear sends them, and a rule that reads a
missing key quarantines the event, so test for it first:
`"agentActivity.signal" in event.structural && ...`. `sender` is empty for
Linear; use `event.structural["actor.id"]`.

**Other events** (cycles, customers, notifications and so on) work the same
way, with `unknown` authors. Free-form data such as `metadata` and
`syncedWith` is dropped; `unmapped: untrusted` delivers its text with an
unknown author.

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
for some providers are [below](#settings-for-common-providers). GitLab has its own
[source kind](#gitlab-sources).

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
the ones your policy or agent relies on. For GitLab, `kind: gitlab` does this for
you; see [GitLab sources](#gitlab-sources).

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
      to: triage               # optional: a name from destinations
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
| `sender` | string | `event.structural["sender.login"]` (GitHub), or `""` |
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
| `targets[].secret_env` / `secret_file` | required for `json` | Signs alerts in `X-Gate-Signature`, the way envelopes are signed. It must differ from the secrets of `deliver` and every destination: whoever can verify a signature can also create one. |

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
lowest trust and time, and for `delivery_failed` the `destination` (a name from
`destinations`, or `default`). A `json` alert looks like this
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
gate quarantine release --rule outside-issues --to triage --yes     # to another destination
```

The filters are `--source`, `--type`, `--rule`, `--older-than` and
`--newer-than`; an event must match all that are given. `release` and `drop`
with filters only preview until you add `--yes`; `--all` selects every held
event. Releases are queued oldest first. Each goes to
the destination in the list, or all go to the one given with `--to`: a name
from [destinations](#destinations), or `default`. An event that went to quarantine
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

## Testing a config

`gate test --cases` runs a file of payloads through the gate and checks the
decision each one gets. Run it in CI, and a change to the policy, the trust or
the sanitizer, or a gate upgrade, cannot alter one of those decisions
unnoticed.

```sh
gate test --config gate.yaml --cases gate-tests.yaml
```

```yaml
cases:
  - name: hidden comment is held       # required, unique
    source: github                     # a source id from the config
    event: issues                      # github sources only: X-GitHub-Event
    payload: payloads/hidden.json      # a file with the request body
    expect:
      action: quarantine
      rule: hidden-content
      modifications: [html_comments_removed]
  - name: urgent tickets go to triage
    source: helpdesk
    headers: {X-Event-Type: ticket.created}   # or the name of a headers file
    json: '{"id": 7, "priority": "urgent"}'   # the body itself, instead of payload
    expect:
      action: deliver
      destination: triage
```

`expect` needs at least one of these:

| Key | Passes when |
|---|---|
| `action` | It is `deliver`, `drop`, `quarantine`, `rejected` (refused before the policy) or `handshake`. |
| `rule` | This rule decided. `default` when none matched, `detector-error` when a detector with `on_error: quarantine` failed. |
| `destination` | The event is delivered there: a name from `destinations`, or `default`. |
| `min_trust` | This is exactly the lowest trust among the fields. |
| `redacted` | Exactly these fields were redacted. `[]` means none. |
| `modifications` | Exactly these kinds of change were made, in all fields and structural values together. `[]` means none. |
| `trust` | Each field named here has this trust, e.g. `{issue.title: external}`. Other fields are not checked. |

Files are relative to the cases file and must be inside its folder. Unknown
keys, keys without a value, missing files and a file without cases are errors,
all reported at once, and then no case runs.

The exit status is 0 when every case passed, 3 when at least one failed, 1 when
nothing was tested because of an error, and 2 for wrong usage. `--json` prints
the results as JSON.

What a run does and does not do:

- **Nothing is stored, delivered or written to the audit log**, as with every
  `gate test`.
- **Signatures are not checked.** Every request counts as correctly signed, so
  `source.verified` is true, even for a source with `insecure_allow_unsigned`,
  where it is false in a running gate. Token sources keep `verified: false`.
  `allow_ips`, rate limits and duplicates are not tested either.
- **Configured detectors are called**, over the network or as a command, with
  the cleaned text of each payload. Where one cannot be reached it fails, its
  `on_error` applies, and the case is marked `detectors failed`. To test
  without them, use a config that leaves them and the rules about them out.
- **The secrets the config names must be set**, as for `gate validate`. They
  sign and check nothing here, so in CI use any made-up value, never the real
  one. Values still have to pass the config's own checks: a `standard-webhooks`
  secret is `whsec_` and base64, an alert's `url_env` is a URL, and a `json`
  alert needs a different secret from the destinations. A `*_file` must exist.

In GitHub Actions:

```yaml
name: gate-config
on: pull_request

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    env:   # made-up values, one for each secret_env in the config
      GITHUB_WEBHOOK_SECRET: unused
      GATE_DELIVERY_SECRET: unused
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      # The version of the gate you run, v0.2.0 or later.
      - run: go install github.com/armanfatemi/inbound-gate/cmd/gate@v0.2.0
      - run: gate test --config gate.yaml --cases gate-tests.yaml
```

A config can name commands to run as detectors, so do not test one from a pull
request in a job that has secrets or a token that can write.

Passing cases show that these payloads get these decisions. They do not show
that the gate stops prompt injection.

[`examples/github-issue-agent/gate-tests.yaml`](../examples/github-issue-agent/gate-tests.yaml)
is a complete file.

## Reloading

A running gate can load its config again without a restart, so it misses no
webhooks:

```sh
gate validate --config /etc/gate/gate.yaml      # look for mistakes first
kill -HUP <pid of the gate>                     # Linux, macOS
curl -X POST -H "Authorization: Bearer $GATE_ADMIN_TOKEN" \
  http://127.0.0.1:9090/admin/reload            # any system, and it tells you the result
```

The admin endpoint exists only when `server.admin_token_env` is set. Windows
has no `SIGHUP`, so use the endpoint there. The gate never reloads by itself
when the file changes: a half-saved file must not go live.

**A reload applies completely or not at all.** The gate reads the config and
every `*_file` again, and checks and compiles all of it. If anything is wrong
it logs each problem, keeps the running config and goes on working. Each
webhook is decided by one config from start to end: the one in use when it
arrived.

What happens to work in progress:

- Webhooks being received and envelopes being sent finish with the old config.
  A slow sender can take up to 30 seconds, so a removed webhook secret can be
  accepted that much longer.
- Queued envelopes use the new addresses and secrets. If the place one was
  bound for is gone, it goes to quarantine, as described in
  [Changing destinations](#destinations).
- Rate limits keep counting. Nobody gets a new budget from a reload.
- A shorter `quarantine.retention` deletes the text of older held events within
  a minute, just as after a restart.
- If the alert settings changed, alerts already counted are sent to the old
  targets, with one attempt.

### Secrets

**The environment of a running process cannot change.** A reload cannot see a
new value for a `*_env` setting; that needs a restart. To rotate a secret
without one, keep it in a file and use `secret_file`, with
`previous_secret_file` while both are valid. Only the admin token has no file
setting.

If a reload finds the same settings and secrets as before, the gate logs a
warning that nothing changed. The usual cause is a new value in the
environment.

### What needs a restart

| Setting | |
|---|---|
| `server.listen`, `server.admin_listen` | The listeners stay open. |
| `server.admin_token_env` | It decides which admin routes exist. |
| `storage.path` | |
| `audit` | All of it. A reload does not reopen `audit.file` either; when you rotate that log, copy and truncate it. |
| `ui` | All of it. |

If one of these changed, the gate **refuses the whole reload** and names the
setting. Nothing in the file is applied, so the running config is never a mix
that no file describes. Restart, or put the old value back and reload again.

### systemd and Docker

```ini
[Service]
ExecStart=/usr/local/bin/gate serve --config /etc/gate/gate.yaml
ExecReload=/usr/local/bin/gate validate --config /etc/gate/gate.yaml
ExecReload=/bin/kill -HUP $MAINPID
```

`systemctl reload` then fails if the file has mistakes. It does not notice a
setting that needs a restart; look at the log for that.

```sh
docker kill --signal=HUP <container>
```

In Docker, mount the **directory** that holds the config, not the file itself.
Many editors save by replacing the file, and a container with a single file
mounted keeps seeing the old one. For the same reason, write a new config to
another name in the same directory and rename it, so that the gate can never
read half of it.

### Did it work?

The log says `config reloaded`, or `config not reloaded` after one line per
problem. The endpoint answers 200 with `"status": "success"` or `"unchanged"`,
or 422 with `"failed"` and the list of `problems`. Each attempt also leaves an
audit record (`stage` is `config_reloaded` or `config_reload_failed`) and
counts in `gate_config_reloads_total{result}`.
`gate_config_last_load_success_timestamp_seconds` is when the running config
was loaded. An alert on `increase(gate_config_reloads_total{result="failed"}[10m]) > 0`
catches a refused reload.

Logs, audit records, the endpoint and the web UI identify a config by
`config_sha256`, the first 12 digits of the file's hash. Compare it with
`sha256sum gate.yaml`. It covers the file only, not the secrets it points to.
