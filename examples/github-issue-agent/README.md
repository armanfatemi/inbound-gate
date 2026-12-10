# GitHub issue agent example

A gate config, three GitHub `issues` payloads and a Docker Compose file for
trying Inbound Gate with the example consumers. The
[quickstart](../../docs/quickstart.md) walks through it.

| File | |
|---|---|
| `gate.yaml` | One GitHub source, delivery to `http://localhost:3000/events`, the starter policy. |
| `gate.compose.yaml` | The same, with paths and addresses for `compose.yaml`. |
| `compose.yaml` | The gate image plus the Python consumer. |
| `payloads/issue-from-maintainer.json` | Owner's issue: delivered by the `maintainers` rule. |
| `payloads/issue-from-outsider.json` | Outsider's issue: delivered by `outside-issues`, labelled `external`. |
| `payloads/issue-hidden-comment.json` | Outsider's issue with an instruction in an HTML comment: comment removed, event quarantined by `hidden-content`. |

Expected decisions, checked without a running gate:

```sh
export GITHUB_WEBHOOK_SECRET=x GATE_DELIVERY_SECRET=y
for p in issue-from-maintainer:deliver issue-from-outsider:deliver issue-hidden-comment:quarantine; do
  bin/gate test --config examples/github-issue-agent/gate.yaml --source github --event issues \
    --payload examples/github-issue-agent/payloads/${p%%:*}.json --expect ${p##*:} > /dev/null && echo "ok ${p}"
done
```
