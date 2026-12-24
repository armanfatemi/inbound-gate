# GitHub Actions example

A workflow that checks an issue or comment before an agent reads it. Read
[docs/github-actions.md](../../docs/github-actions.md) first.

| File | Copy to | |
|---|---|---|
| `workflow.yml` | `.github/workflows/agent.yml` | Runs the gate, then the agent only when `deliver` is `true`. |
| `gate.yaml` | `.github/gate/gate.yaml` | The policy. |
| `prompt.py` | `.github/gate/prompt.py` | Turns the envelope into fixed instructions plus marked data. |

Replace `FULL_COMMIT_SHA` in the workflow with the commit you reviewed, and the
last step with your agent.

Try the policy on a saved event, from a clone of this repository:

```sh
make build
bin/gate check --config examples/github-actions/gate.yaml --event-name issues \
  --event-path examples/github-issue-agent/payloads/issue-hidden-comment.json
echo "exit status $?"    # 3: held
```
