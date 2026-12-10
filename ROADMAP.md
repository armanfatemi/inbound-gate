# Inbound Gate: roadmap and build specification

Working name: `inbound-gate` (binary: `gate`). Rename freely before first release.

This file is the complete brief for a builder agent. Background research is in
`reports/Gating untrusted inputs to AI agents.md`; read its conclusion before starting.

## 1. Intent

AI agents increasingly run unattended, triggered by webhooks and events (a new GitHub
issue, a support ticket, an inbound email). The payloads carry text written by anyone,
and today that text is usually templated straight into the agent's prompt. No open-source
tool sits at that point of entry.

Inbound Gate is a self-hosted server that receives webhooks and events on behalf of an
agent and forwards a cleaned, labelled envelope. Its job is deterministic:

1. Authenticate the sender and reject replays.
2. Record provenance: which source, which event, which author, how trusted.
3. Separate trusted structural fields from untrusted authored text.
4. Sanitize untrusted text (remove hidden and active content).
5. Apply operator policy: deliver, drop, redact or quarantine.
6. Pin the content at receipt so the agent never re-fetches something that changed.
7. Log every decision.

Detection of malicious text is a plug-in that adds a signal to policy and telemetry.
It is never the security claim.

## 2. Decisions already made

| Decision | Choice | Decided by |
|---|---|---|
| v1 channels | Inbound webhooks and events only | User |
| Form factor | Self-hosted server, single binary and container | User |
| Language | Go | User |
| Detection | Deterministic core; detectors plug in through an interface; none bundled | User |
| License | Apache-2.0 | Builder default, user may override |
| Policy language | YAML rules with CEL expressions (`cel-go`) | Builder default |
| Storage | Embedded SQLite (pure-Go driver, no cgo) | Builder default |
| v1 sources | Generic signed webhook, GitHub | Builder default |
| Config | One YAML file, validated at start-up | Builder default |

## 3. Goals, non-goals, anti-goals

**Goals**
- A developer can put the gate in front of an event-triggered agent in under 15 minutes.
- Every envelope tells the agent exactly which fields are untrusted and who wrote them.
- Behaviour is deterministic and explainable: the same payload and config always give
  the same decision, and the audit log says why.
- Fails closed: unverifiable, malformed, oversized or unclassified input never reaches
  the agent as trusted content.

**Non-goals for v1**
- MCP proxying, MCP tool-result or tool-description scanning.
- MCP Events receiver (planned next; keep the source interface ready for it).
- Proxying outbound API calls or scanning their responses.
- A hosted service, web UI, multi-tenancy, SSO.
- A bundled injection classifier.

**Anti-goals** (the project fails if it does these, even if it works)
- Claiming to stop or prevent prompt injection. Docs must state what the gate does not do.
- Rendering untrusted text into a prompt on the consumer's behalf.
- Silent pass-through on error.
- Sending payload content to any third party by default.

## 4. Architecture

```
sender ──HTTP──▶ [ ingress ] ─▶ [ authenticate ] ─▶ [ adapt + classify ] ─▶ [ sanitize ]
                                                                               │
agent ◀──signed envelope── [ deliver ] ◀── [ policy ] ◀── [ detectors (optional) ]
                                │
                          [ quarantine ]        every stage ─▶ [ audit log + metrics ]
```

### 4.1 Pipeline stages

1. **Ingress.** `POST /in/{source_id}`. Body size limit (default 1 MiB), content-type
   check, per-source rate limit. Raw body is kept for signature verification.
2. **Authenticate.** Per-source verifier: HMAC-SHA256 with configurable header and
   encoding (covers GitHub and most providers), optional timestamp tolerance, optional
   IP allow-list. Deduplicate by delivery id (header or body field) within a window.
   Failure returns 401 and writes an audit record; nothing is forwarded.
3. **Adapt and classify.** A source adapter turns the payload into a normalized event:
   event type, stable ids, and a list of fields. Each field is classified as
   `structural` (ids, enums, timestamps, URLs built by the provider) or `authored`
   (free text a person wrote). Each authored field gets an author and an author trust
   level: `owner`, `member`, `collaborator`, `contributor`, `external`, `unknown`.
   Any field an adapter does not classify is treated as `authored` by `unknown`.
   - **GitHub adapter:** issues, issue_comment, pull_request, pull_request_review,
     pull_request_review_comment, discussion, discussion_comment, push (commit
     messages). Trust comes from `author_association` plus an operator-configured list.
   - **Generic adapter:** operator maps fields with JSON paths in config and assigns
     classification and trust statically or from another field.
4. **Sanitize** (authored fields only; each step configurable, all on by default).
   - Unicode NFC normalization.
   - Remove zero-width characters, bidirectional controls, Unicode tag characters
     (U+E0000 block), variation-selector smuggling, other invisible code points.
   - Remove HTML comments, hidden HTML elements, and markdown constructs that hide text
     (comments, empty-link titles, image alt text optionally).
   - Neutralize chat-template and role tokens (for example `<|im_start|>`, `[INST]`).
   - Optionally strip or defang links and images.
   - Truncate to a per-field length limit, marking truncation.
   - Record every modification (kind, count) in the envelope; keep a hash of the
     original text. Original text is stored only if `retain_original: true`.
5. **Detectors (optional).** Zero or more plug-ins receive the sanitized authored
   fields and return `{detector, score, labels[]}`. Two transports: HTTP POST and
   local exec (JSON on stdin/stdout). Time-out per detector; on time-out or error the
   configured `on_error` applies (`ignore` or `quarantine`). Results are signals only.
6. **Policy.** Ordered rules, first match wins, default action configurable (default
   `quarantine`). A rule has a CEL `when` expression over `source`, `event`, `fields`,
   `author`, `trust`, `sanitize` (what was removed) and `detectors`, and one action:
   `deliver`, `drop`, `quarantine`, or `deliver` with `redact: [field...]`.
7. **Deliver.** POST the envelope to the configured agent endpoint, signed with the
   gate's own HMAC key, with retries and backoff. On exhausted retries the event moves
   to quarantine with reason `delivery_failed`.
8. **Quarantine.** Held events are stored in SQLite with the decision reason.
   Released or dropped by CLI or by an authenticated admin API.
9. **Audit and metrics.** One JSON line per decision (stdout and optional file):
   source, event id, content hashes, rule matched, action, modifications, detector
   results, latency. No payload text in the log unless `audit.include_content: true`.
   Prometheus metrics at `/metrics`; health at `/healthz`.

### 4.2 The envelope

The envelope is the product's contract; specify it first and publish a JSON Schema.

```json
{
  "gate_version": "0.1.0",
  "envelope_id": "…",
  "received_at": "…",
  "source": {"id": "github-main", "kind": "github", "verified": true, "delivery_id": "…"},
  "event": {"type": "issues.opened", "structural": {"repo": "org/app", "number": 42}},
  "untrusted": [
    {
      "name": "issue.title",
      "author": {"id": "someuser", "trust": "external"},
      "text": "…sanitized…",
      "original_sha256": "…",
      "modifications": [{"kind": "invisible_chars_removed", "count": 12}],
      "truncated": false
    }
  ],
  "detectors": [],
  "policy": {"rule": "external-issues", "action": "deliver"},
  "content_sha256": "…"
}
```

Rules for the envelope: authored text appears only under `untrusted`; nothing authored
is ever placed in `event.structural`; the gate never produces prompt text.

### 4.3 Command line

- `gate serve --config gate.yaml`
- `gate validate --config gate.yaml` (config and CEL rules)
- `gate test --config gate.yaml --source ID --payload file.json [--headers file]`
  prints the decision and envelope without delivering
- `gate quarantine list | show ID | release ID | drop ID`
- `gate version`

### 4.4 Repository layout

```
cmd/gate/            main and CLI
internal/ingress/    HTTP server, limits
internal/auth/       signature verifiers, replay and dedupe
internal/adapter/    adapter interface, github/, generic/
internal/sanitize/   one file per sanitizer step
internal/detector/   plug-in interface, http and exec transports
internal/policy/     rule loading, CEL evaluation
internal/envelope/   types, JSON Schema, signing
internal/deliver/    forwarding, retries
internal/store/      SQLite: dedupe, quarantine
internal/audit/      audit log, metrics
testdata/attacks/    attack fixture corpus
examples/            github-issue-agent/, detector-regex/, consumer snippets
docs/                envelope.md, config.md, threat-model.md, quickstart.md
```

## 5. Build phases

Each phase ends with passing tests and a commit. Write tests first. Do not start a
phase until the previous one meets its exit check.

| # | Phase | Deliverables | Exit check |
|---|---|---|---|
| 0 | Scaffold | `git init`, Go module, Apache-2.0 licence, CI (build, vet, lint, test, race), Makefile, README stub | CI green on empty project |
| 1 | Envelope contract | Envelope types, JSON Schema, `docs/envelope.md`, signing and verification | Schema validates golden examples; sign and verify round-trips |
| 2 | Ingress and authentication | HTTP server, size and rate limits, HMAC verifier, timestamp tolerance, dedupe store | Bad signature, replay, oversize and wrong content type are all rejected and audited |
| 3 | Sanitizer | All steps in 4.1.4 with a modification report | Table-driven tests per step; fuzz test never panics and output never contains a listed invisible code point |
| 4 | Adapters | Adapter interface, GitHub adapter, generic adapter with JSON-path mapping | Real GitHub sample payloads for every listed event classify correctly; unmapped fields come out as authored/unknown |
| 5 | Policy | YAML rules, CEL evaluation, default action, `gate validate` | Rule tests cover every action; invalid CEL fails at start-up, not at run time |
| 6 | Delivery, quarantine, audit | Signed forwarding with retries, SQLite quarantine, admin API, audit log, metrics | End-to-end test: payload in, envelope received by a test agent endpoint; failed delivery lands in quarantine |
| 7 | Detector plug-ins | Interface, HTTP and exec transports, time-outs, `on_error`, example regex detector under `examples/` | Detector score is usable in a rule; time-out follows `on_error` |
| 8 | Attack corpus and `gate test` | Fixtures modelled on published patterns (hidden HTML comment, invisible Unicode, instruction in issue title, edited-after-trigger content, low-trust author, forged structural field, oversized body), each with an expected decision | Every fixture produces its expected envelope or decision in CI |
| 9 | Docs and release | Quickstart, config reference, threat model with an explicit "what this does not stop" section, consumer snippets (Go, TypeScript, Python) that verify the envelope signature and show safe handling, Docker image, `examples/github-issue-agent`, tagged `v0.1.0` | A fresh clone reaches a delivered envelope by following the quickstart alone |

## 6. Expected final result (acceptance criteria for v0.1.0)

1. `gate serve` runs as one static binary or container with one YAML file.
2. A GitHub webhook with a valid signature produces a signed envelope at the agent
   endpoint in which all authored text sits under `untrusted` with author and trust.
3. Invalid signatures, replays, oversized bodies and malformed JSON never reach the
   agent, and each produces an audit record.
4. Hidden and invisible content listed in 4.1.4 is removed and reported in the envelope.
5. A policy rule can drop or quarantine events by source, event type, author trust,
   sanitizer findings or detector score; quarantined events can be listed and released.
6. A detector plug-in can be added through config without rebuilding the gate.
7. The same payload and config always produce the same decision.
8. Test coverage of `internal/` is at least 80%; the race detector and fuzz targets
   pass in CI; the attack corpus passes.
9. Median added latency without detectors is under 10 ms for a 50 KB payload.
10. Docs state plainly that the gate does not detect or prevent prompt injection in
    the remaining text and that the consumer must keep untrusted text out of
    instructions and restrict what the agent can do.

## 7. Left to the builder

Library choices (HTTP router, YAML parser, logging), exact config key names, the SQLite
schema, metric names, retry timings, and the internal adapter interface, provided the
envelope contract and the acceptance criteria hold. Record each choice in `docs/` or in
commit messages.

## 8. After v0.1.0 (not part of this build)

1. MCP Events receiver as a source kind (SEP-3415), reusing the same pipeline.
2. More adapters: helpdesk (Zendesk, Intercom), inbound email, Slack, Linear.
3. Envelope alignment with MCP trust annotations (SEP-1913) if it merges.
4. MCP proxy mode for tool results and tool descriptions.
5. Hosted ingress tier: managed endpoints, audit retention, policy management, teams.
