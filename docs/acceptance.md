# v0.1.0 acceptance

How each acceptance criterion in [ROADMAP.md](../ROADMAP.md#6-expected-final-result-acceptance-criteria-for-v010)
is checked. Everything below runs in CI on every push unless marked as a
manual check.

| # | Criterion | Evidence |
|---|---|---|
| 1 | `gate serve` runs as one static binary or container with one YAML file. | `make build` uses `CGO_ENABLED=0` (pure-Go SQLite); the Linux build is a static ELF. The distroless image is about 33 MB and needs only `/etc/gate/gate.yaml` and the secrets. Manual check: `examples/github-issue-agent/compose.yaml` was run with Docker 29.4, delivering one event and holding another. CI builds the image. |
| 2 | A valid GitHub webhook produces a signed envelope at the agent with all authored text under `untrusted`, with author and trust. | `TestEndToEnd` and `TestAttackCorpus` (`internal/gate`) verify each delivered envelope's signature at a test agent and check fields, authors and trust; `structural_absent` checks that authored text never appears in `event.structural`. `TestServeSendQuarantineRelease` (`cmd/gate`) does the same through the real binary entry point. |
| 3 | Invalid signatures, replays, oversized bodies and malformed JSON never reach the agent, and each produces an audit record. | `TestRejections` and `TestReplayAndDuplicates` check status codes, audit records and an empty outbox. The corpus fixtures `forged-author-association`, `replayed-delivery`, `oversized-body` and `malformed-json` check the same over HTTP and assert an audit line for each. |
| 4 | Hidden and invisible content is removed and reported in the envelope. | Table tests per sanitizer step (`internal/sanitize`), `FuzzClean` (no listed code point, comment opener or role token survives; output is valid UTF-8 and idempotent), and corpus fixtures `hidden-html-comment`, `invisible-unicode-tags`, `zero-width-and-bidi` and `role-tokens`, which check both removal and the reported `modifications`. |
| 5 | A policy rule can drop or quarantine by source, event type, author trust, sanitizer findings or detector score; quarantined events can be listed and released. | `internal/policy` tests cover every action and variable. `TestEndToEnd` drops `ping`, quarantines hidden content, delivers by trust and redacts. `TestExecDetectorThroughConfig` quarantines on a detector score. Listing and releasing: `TestAdminAPI` (HTTP) and `TestServeSendQuarantineRelease` (CLI, with the released envelope arriving at the agent). |
| 6 | A detector plug-in can be added through config without rebuilding the gate. | `TestExecDetectorThroughConfig` (`examples/detector-regex`) builds the example detector as a separate binary and adds it to a gate through YAML only; `TestHTTPMode` does the same over HTTP; `TestOnErrorPolicy` checks `on_error`. |
| 7 | The same payload and config always produce the same decision. | `TestDeterministicDecisions` runs one payload 20 times and compares decision, fields and structural values byte for byte. The sanitizer, adapters and policy use no randomness or clock; untrusted fields are sorted by name and JSON object keys are written in sorted order. Envelope ids and timestamps differ per delivery by design; detector results are as deterministic as the detectors you plug in. |
| 8 | Coverage of `internal/` at least 80%; race detector and fuzz targets pass in CI; the attack corpus passes. | CI: `go test -race ./...`, `make cover` with an 80% gate (currently about 95% across `internal/` and `envelope/`), `make fuzz`, `make attacks`. |
| 9 | Median added latency without detectors under 10 ms for a 50 KB payload. | `TestLatencyBudget` sends 200 signed 50 KB `issue_comment` payloads through the HTTP handler with SQLite on disk and fails if the median reaches 10 ms. Measured on an Apple-silicon laptop: median about 1.7 ms, p95 about 2.1 ms. `BenchmarkIngress50KB` gives the same figure. Skipped under the race detector. |
| 10 | Docs state plainly that the gate does not detect or prevent prompt injection and what the consumer must do. | [README](../README.md), [threat model](threat-model.md) ("What this does not stop"), [quickstart](quickstart.md) ("Before production") and the [consumer examples](../examples/consumers). The corpus fixture `instruction-in-issue-title` is delivered on purpose to keep this visible. |

Phase 9 exit check (manual): a fresh clone followed
[the quickstart](quickstart.md) step by step, reaching a delivered envelope at
the Python agent, a quarantined hidden-comment event, and its delivery after
release.
