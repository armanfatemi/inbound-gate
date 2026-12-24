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
  because other renderers hide it.
- **Role tokens come from published tokenizer files.** Markers that are also
  ordinary words in brackets (`[ARGS]`, `[EOS]`, `<think>`, `<s>`) are left out.
- **Links and images are kept by default.** Defanging or removing them breaks
  many legitimate uses; operators who want it set `links` and `images`.

## Pipeline and delivery

- **Replay detection uses two keys**: the provider's delivery id and a hash of
  the signed timestamp and body. A replay with a forged delivery id is caught
  by the second. The cost is that a sender without a signed timestamp cannot
  send two byte-identical bodies within the dedupe window.
- **Rate limits are per client address**, checked before the signature, so an
  unsigned flood spends the flooder's budget, not the real sender's.
- **Commit before acknowledging.** The decision, dedupe keys and outbox entry
  are written in one transaction before the sender gets 202. Storage failures
  answer 503 so the sender retries.
- **Sequential delivery from a durable outbox.** One worker drains due
  entries in order, which keeps ordering predictable and the load on the agent
  bounded. Backoff starts at 1 s and doubles to at most 5 min, varied by up to 10% either way.
  A 4xx other than 408, 425 and 429 is treated as a permanent refusal and goes
  to quarantine at once.
- **A released event that fails delivery again goes back to held**, and an
  outbox entry whose move to quarantine fails is rescheduled, never left due.
- **Detector failure overrides only delivery.** With `on_error: quarantine`, a
  failed detector turns a deliver decision into quarantine; it never turns a
  drop into anything else.
- **Released envelopes stay sanitized** and carry `policy.released: true`, so
  the agent can tell a human let the event through.

## Operations

- **Admin on a separate listener**, `127.0.0.1:9090` by default. The
  quarantine API is off unless a bearer token is configured, and the token is
  compared in constant time.
- **The quarantine CLI opens the database directly**, so it works whether or
  not the server is running and needs no token. Anyone who can read the
  database file can already read everything in it.
- **`gate test` skips signature checks by default.** It is for checking
  decisions on saved payloads, which rarely come with valid signatures.
  `--verify` turns the check on.
- **Audit records exclude text by default.** Logs are often shipped to
  systems with wider access than the gate itself.
- **Envelope ids** are `env_` plus 26 Crockford base32 characters, sortable by
  time, so they order naturally in listings.

## Metrics

`gate_requests_total{source,outcome}`, `gate_decisions_total{source,action,rule}`,
`gate_request_duration_seconds{source}`, `gate_delivery_attempts_total{result}`,
`gate_outbox_depth`, `gate_detector_duration_seconds{detector,result}`.
