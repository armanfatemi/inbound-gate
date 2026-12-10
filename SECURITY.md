# Security policy

inbound-gate sits between untrusted senders and AI agents, so a bypass is a
security bug even when nothing crashes. Examples: hidden text that reaches the
`untrusted` fields, a forged or replayed delivery that is accepted, an event
that skips policy or quarantine, or authored text that ends up in
`event.structural`.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue.

Include the gate version (`gate version`), the config you used (with secrets
removed) and the smallest request that shows the problem. A case in the format
of `testdata/attacks/` is ideal.

You can expect a first reply within 7 days. Fixes ship as a patch release, and
the attack case is added to `testdata/attacks/` so it stays fixed.

## Supported versions

Only the latest release gets security fixes.

## Scope

[docs/threat-model.md](docs/threat-model.md) lists what the gate defends
against and the known limits, such as replays of unsigned-timestamp providers
after `storage.dedupe_window`. Reports about those documented limits are still
welcome if you see a way to close them.
