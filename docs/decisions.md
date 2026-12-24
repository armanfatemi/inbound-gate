# Design decisions

Choices the roadmap left to the builder, and the reasons for them.

## Libraries

| Need | Choice | Why |
|---|---|---|
| HTTP routing | Go standard library `net/http` (1.22+ patterns) | Method and path-value routing is built in; no dependency. |
| YAML | `gopkg.in/yaml.v3` with `KnownFields` | Strict decoding turns typos into errors instead of silently ignored settings. |
| Policy language | CEL (`cel.dev/cel-go`) | Side-effect free, terminates, type-checked at start-up, cost-limited; used by Kubernetes and Envoy for the same job. |
| Storage | SQLite through `modernc.org/sqlite` | Pure Go keeps the binary static (`CGO_ENABLED=0`). WAL mode and `BEGIN IMMEDIATE` transactions give atomic dedupe-and-enqueue under concurrency. |
| Logging | `log/slog` text to stderr; audit records as JSON lines to stdout | Operators read logs; machines read audit records. Keeping them on separate streams means neither corrupts the other. |
| Metrics | Prometheus client on a private registry | Standard scrape format; no global state in tests. |
| Unicode | `golang.org/x/text/unicode/norm` | NFC normalisation. |
| HTML | `golang.org/x/net/html` tokenizer | The HTML5 tokenizer in linear time: tags, attributes, bogus comments and entity-decoded attribute values come out exactly as a browser sees them. A hand-written parser missed several forms of hidden markup in review. |
| Rate limiting | `golang.org/x/time/rate` | Token bucket per source. |

## Contract and classification

- **The envelope package is public** (`envelope/`, not `internal/`), so Go
  consumers can import the types, `Verify` and `Decode` rather than
  re-implementing them.
- **Signature format** `t=<unix>,v1=<hex>` with one `v1` per active secret,
  HMAC-SHA256 over `<t>.<body>`. It is the format webhook consumers already
  know, and it allows key rotation without downtime.
- **GitHub sources drop unmapped fields** by default. The adapter knows which
  fields of each event are authored; anything else is either provider metadata
  the agent can fetch or attacker-supplied extra keys. Generic sources default
  to `unmapped: untrusted` because the gate cannot know their schema, and
  treating unknown text as authored by an unknown person is the safe reading.
- **Slack trust is configured, not derived.** Slack sends no role, and
  `team_id` names the workspace that received the event, not the author's. The
  author's own workspace ids are used instead, the lowest counts, and an
  ambiguous one in a shared channel counts as external.
- **Slack attachments are always by an unknown author.** They hold link
  previews and quoted messages. No documented marker reliably separates those
  from an app's own attachment.
- **Slack blocks are left out only when they repeat the text.** Delivering
  both every time would double each message; choosing one would hide content
  that an app shows in only one of them.
- **GitLab trust is configured, by numeric user id.** Payloads carry no role.
  Usernames can be changed and then taken by someone else, so the config
  refuses them instead of accepting them with a warning.
- **GitLab's `user` never sets the trust of a text.** It is whoever labelled,
  merged or closed something, and after a note is edited it is the note's
  author and not the editor. Authors come from `author_id`, known editors can
  only lower the trust, and an editor the payload does not name makes the text
  `unknown`. For titles this is stricter than needed: GitLab only says who last
  changed anything.
- **A GitLab issue opened with an `updated_by_id` is a copy.** GitLab leaves it
  empty for an issue someone writes, and fills it in when one is cloned, naming
  the person who cloned it as the author. Issues that were changed and then
  moved look the same and are treated the same, which is stricter than needed.
- **Confidential GitLab events have their own types**, following GitLab's
  `event_type`. A rule written for `issue.open` then holds a confidential
  issue instead of passing it to an agent that may answer in public.
- **The GitLab event type comes from the body.** GitLab signs the message id,
  the timestamp and the body, but not `X-Gitlab-Event`.
- **The GitLab scheme has no default.** Trying the signature first and then the
  secret token, as GitLab suggests for migrations, would let a sender choose
  the weaker check by leaving the signature out.
- **A merge request's last commit message is dropped**, not delivered. Its
  author is unverified, so it would make `min_trust` of every merge request
  `unknown`.
- **Linear trust needs proof of who wrote the text.** Anyone in a workspace can
  edit an issue, and an update names its actor but not the author of each text.
  So a title or description has an author only in the event that creates it.
  Otherwise a trusted person who changes a priority would vouch for text someone
  else put there.
- **Linear's own ids are configured.** Only agent events say which app they are
  for, so `own_app` names it for the others.
- **Structural values from Linear are matched by form.** Each key has one
  (UUID, time, single word), so free text cannot pass even where Linear's schema
  only says "string". Issue addresses lose their title part.
- **Linear's tolerance is one minute, and configurable.** That is what Linear
  advises. Its docs do not say whether a retry has a new time, so the limit can
  be raised, but not beyond what replay detection covers.
- **Handshakes are an adapter result, not a special source.** An adapter may
  return a reply instead of an event. The gate sends it only for a verified
  request, as `text/plain`, and writes one audit line. The web UI's history
  leaves it out because it is not an event.
- **Free-text names are authored.** Branch and tag names (pull request head
  and push `ref`), commit messages, file paths in review comments and the
  "from" side of edits are typed by people and go under `untrusted`. Ids,
  numbers, logins, URLs built by the provider and `author_association` are
  structural, and every structural string is still cleaned of hidden
  characters. Commit authors are unverified, so commit messages always have
  trust `unknown`.
- **No authored text means trust `unknown`.** `min_trust` of an event with no
  untrusted fields is `unknown`, so a stranger's star or fork never passes a
  rule written for maintainers.
- **Trust is per field**, and `min_trust` takes the lowest, so mixed-author
  events are judged by their least trusted part.

## Sanitizer

- **Code blocks are cleaned too.** An HTML comment opened before a code fence
  hides the fence from a reader as well, so exempting code blocks would open a
  bypass. The cost is that legitimate code samples containing `<!--` lose that
  text, and the change is reported. Rules for definitions, link titles, text
  attributes, fallback text and `<?` do skip code, because a PHP or JSX sample
  would otherwise lose most of its content. They skip only code that is code
  under every reading: top-level fences and one-line code spans, up to the first
  place where nesting or raw HTML makes that uncertain.
- **Repeat until stable.** Steps run until the text stops changing (at most 8
  rounds), so removing one construct cannot reveal another. If it never
  settles, angle brackets are escaped as a last resort.
- **Emoji are not hidden content.** A zero-width joiner between two emoji and
  one variation selector after an emoji are kept; runs of these characters,
  which hidden-text encodings need, are still removed.
- **Neither is spelling.** Persian, Arabic, Indic scripts, Khmer, Thai,
  Mongolian, Hebrew and CJK names need characters from the same ranges.
  Removing them misspells words and used to quarantine such text. One is kept
  after a visible character of the right script, never a run, and only the first
  16 supplementary selectors, so at most 4 bits hide behind one ideograph.
- **Hidden in some renderers is a signal, not a removal.** GitHub drops
  `<approve this change>`, but also `<your token here>` and half of
  `a <b and c> d`, and Slack shows all of them. No rule separates these without
  guessing at meaning, so the text stays and is reported.
- **A definition inside a paragraph is text.** CommonMark shows `[WARN]: slow`
  there, so it stays. With a title, as in `[//]: # (note)`, it is still removed,
  because other renderers hide it. So is one right below a quote or list item,
  because what ended there may have been a code block and not a paragraph.
- **Role tokens come from published tokenizer files.** Markers that are also
  ordinary words in brackets (`[ARGS]`, `[EOS]`, `<think>`, `<s>`) are left out.
- **Links and images are kept by default.** Defanging or removing them breaks
  many legitimate uses; operators who want it set `links` and `images`.

## Pipeline and delivery

- **Replay detection uses two keys**: the provider's delivery id and a hash of
  the signed timestamp and body. A replay with a forged delivery id is caught
  by the second. The cost is that a sender without a signed timestamp cannot
  send two byte-identical bodies within the dedupe window.
  Standard Webhooks also signs a message id; it joins that hash, so two events
  with the same body in the same second stay two events.
  Linear puts the sending time in the body; it is left out of the hash, so a
  retry is recognised even with a new time and a new delivery id.
- **A shared token does not make a source verified.** `source.verified` has
  always meant that a signature over the body matched, and agents and policies
  rely on that. Token sources get `verified: false` and the additional
  `source.auth: "token"`, which tells them apart from unsigned sources. The
  field appears for token sources only, so envelopes from all others are
  unchanged.
- **Signature presets fix every parameter.** A setting that contradicts one is
  an error rather than an override, so `scheme: stripe` always means what
  Stripe documents. Presets refuse what a real sender never sends (repeated
  headers, signed or oversized timestamps, more than 16 signatures) instead of
  choosing an interpretation.
- **Ids with a `.` are refused in Standard Webhooks**, because the signed
  content is `id.timestamp.body` and such an id could be split in two ways.
- **Two secrets per source, not a list.** Rotation needs the old and the new
  one. The gate does not log which matched.
- **Rate limits are per client address**, checked before the signature, so an
  unsigned flood spends the flooder's budget, not the real sender's.
- **Commit before acknowledging.** The decision, dedupe keys and outbox entry
  are written in one transaction before the sender gets 202 (200 for Linear, which counts any other status as a
  failure). Storage failures
  answer 503 so the sender retries.
- **Sequential delivery per destination, from a durable outbox.** Each
  destination has at most one worker, which drains its due entries in order.
  That keeps ordering predictable and the load on an agent bounded, and a dead
  agent delays only its own events. One scheduler looks for work with one
  index lookup per destination, so neither the number of goroutines nor the
  number of queries grows with the queue. Backoff starts at 1 s and doubles to
  at most 5 min, varied by up to 10% either way.
  A 4xx other than 408, 425 and 429 is treated as a permanent refusal and goes
  to quarantine at once.
- **The outbox stores a destination's name, never its URL or key.** Both are
  looked up when sending, so a rotated secret or moved agent applies to queued
  events, and an event whose destination is gone has nowhere to go but
  quarantine. The database also holds no secrets this way, and an older gate
  that opens it after a downgrade finds no URL to send such an event to.
- **The envelope does not name its destination.** Consumers that decode
  strictly refuse unknown fields. Separate secrets already stop an envelope
  for one agent from being accepted by another.
- **`Retry-After` can only lengthen a wait, up to 1 hour, and only for that
  event.** The agent cannot make the gate retry faster than its own backoff,
  nor park an event: attempts still count. It does not pause the whole
  destination, so one event that always gets 503 cannot stall the rest.
- **Redirects are never followed**, not even on the same host. A redirect to
  another host would hand it a signed envelope, and after a 301, 302 or 303 an
  HTTP client asks again without the body, which would count as delivered.
- **A database error after the agent accepted an envelope does not send it
  again.** The gate remembers the id and retries only the write. At shutdown,
  open requests get 5 seconds to finish, for the same reason. A crash between
  the two can still send twice: delivery is at least once.
- **`gate check` reports the destination and does not judge it.** It accepts a
  server's config without its secrets, and cannot know which agent the workflow
  runs. The `destination` output lets the workflow decide.
- **An event whose address left the config is held, not redirected.** This
  covers `deliver.url` too: sending queued events to the old address could
  reach a host that is someone else's by now, and the new one may be an agent
  with other rights than the policy had in mind. A release is a person's choice,
  so it goes to the current address.
- **A released event that fails delivery again goes back to held**, and an
  outbox entry whose move to quarantine fails is rescheduled, never left due.
- **Detector failure overrides only delivery.** With `on_error: quarantine`, a
  failed detector turns a deliver decision into quarantine; it never turns a
  drop into anything else.
- **Released envelopes stay sanitized** and carry `policy.released: true`, so
  the agent can tell a human let the event through.

## GitHub Actions

- **`gate check` is stateless.** It uses the same pipeline as the server, with
  no database, delivery or secrets. It ignores the config sections it does not
  use, so a server's config works without its secrets.
- **`source.verified` is `false`.** The gate checks no signature in this mode:
  it trusts the file the runner wrote. Saying `true` would claim a check that
  did not happen.
- **`pull_request_target` becomes `pull_request`** in the event type, because
  that is the webhook behind it and the payload is the same. Rules then work
  the same in both modes.
- **Exit status 3 for held and dropped**, apart from 1 and 2 for errors, so a
  script can tell "the policy said no" from "there was no decision".
- **Outputs carry no authored text.** They hold the action, the rule and
  reason from the config, a trust level and a path. Messages about bad
  payloads do not quote them, because the runner acts on commands in the log.
- **`version: auto` builds from source unless the action's ref is the release
  tag of its own source.** A branch or commit can differ from the last release,
  and running a different gate from the one pinned would be a surprise.

## Operations

- **Admin on a separate listener**, `127.0.0.1:9090` by default. The
  quarantine API is off unless a bearer token is configured, and the token is
  compared in constant time.
- **The quarantine CLI opens the database directly**, so it works whether or
  not the server is running and needs no token. Anyone who can read the
  database file can already read everything in it.
- **Expiry is off by default.** Turning it on deletes text, and an upgrade
  should not do that by itself. It is one setting for held and finished events,
  because the reason is the same: text nobody will read again should not stay.
- **Expired is its own status, not a drop.** A drop is a person's decision; an
  expired event is one nobody looked at, and that should be visible. One SQL
  statement checks that the event is still held and expires it, so it cannot
  also be released.
- **A reload swaps one pointer.** The config and everything compiled from it
  form a snapshot that never changes. A webhook loads the snapshot once and
  keeps it; delivery, expiry, the UI and the history ask for the current one
  each time they need a setting. So there is no moment without a policy and no
  list of parts to update in the right order. Only the alert senders are
  replaced separately, because they have goroutines and unsent counts.
- **A reload that needs a restart is refused, not applied in part.** Applying
  the rest would leave a running config that matches no file, and a hash in the
  log that describes something else. The cost is that an urgent change has to
  wait until the other one is taken out of the file.
- **No file watching.** An editor can save a file in several steps, and a
  truncated policy can be valid YAML. A person or a deploy tool says when the
  file is ready.
- **`SIGHUP` reloads, so it no longer stops the gate.** That includes closing
  the terminal a gate runs in. Use Ctrl-C or `SIGTERM` to stop it.
- **Rate limit state survives a reload**, and changed limits keep the tokens a
  client had already spent. Otherwise every reload would hand a flooding client
  a full burst.
- **Alerts are counted in memory, one summary per target.** Adding an event
  updates a counter, so a flood costs neither memory nor messages and nothing
  waits. The price is that a crash loses an unsent alert; the quarantine and
  its metrics are the durable record.
- **Alerts describe failures in fixed words.** Recorded reasons can contain
  the agent's URL (from Go's HTTP errors) or a value a rule failed on, so a
  third party gets a rewritten reason instead. Errors about the alert target
  itself are also reduced to fixed words, because its URL is a secret.
- **Json alerts need their own secret.** With an HMAC, whoever can verify can
  also sign. An alert receiver holding the delivery secret could send your
  agent forged envelopes.
- **Bulk release and drop preview first.** A filter can match more than its
  author expects, so it needs `--yes`. Ids are already explicit and act at
  once, as they did before filters existed. An empty filter value is an error,
  because an unset shell variable would otherwise match everything.
- **`gate test` skips signature checks by default.** It is for checking
  decisions on saved payloads, which rarely come with valid signatures.
  `--verify` turns the check on.
- **`gate test --cases` never passes by leaving something out.** No cases, a
  key or list item without a value, a header given twice, a second YAML document
  or a missing file is an error, and nothing runs. A rejected request meets no
  expectation but `action`.
- **In a case, `redacted` and `modifications` are the whole set.** With a
  subset, a sanitizer that starts to change more text would go unnoticed. The
  cost is that a gate upgrade can fail a case by reporting a new kind.
- **Failed cases exit with status 3**, as in `gate check`: 1 means that nothing
  was tested. A single `--expect` keeps its status 1, which scripts rely on.
- **Payload files of cases stay inside the folder of the cases file**, symbolic
  links included. The file is often part of a pull request, and should not be
  able to point at other files on the runner.
- **Audit records exclude text by default.** Logs are often shipped to
  systems with wider access than the gate itself.
- **Envelope ids** are `env_` plus 26 Crockford base32 characters, sortable by
  time, so they order naturally in listings.

## Metrics

`gate_requests_total{source,outcome}`, `gate_decisions_total{source,action,rule}`,
`gate_request_duration_seconds{source}`, `gate_delivery_attempts_total{result}`,
`gate_destination_attempts_total{destination,result}`,
`gate_outbox_depth`, `gate_detector_duration_seconds{detector,result}`,
`gate_quarantine_held`, `gate_quarantine_oldest_age_seconds`,
`gate_notifications_total{target,result}`, `gate_config_reloads_total{result}`,
`gate_config_last_load_success_timestamp_seconds`.

The two quarantine gauges are read from the database on each scrape, so they
include changes made by the CLI.
