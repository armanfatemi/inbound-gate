#!/usr/bin/env bash
# Starts a gate with the web UI on, the example Go agent, and sample traffic,
# so the UI has something to show. Everything runs in a temporary directory
# that is deleted on exit. Press Ctrl-C to stop.
#
#   make demo                 # or scripts/demo.sh
#   DEMO_TRAFFIC=0 make demo  # only the first batch of events, no trickle
#   DEMO_DIR=demo make demo   # keep the database (and history) in ./demo between runs
#
# Needs Go, curl and bash; ports 8080, 9090 and 3000 on 127.0.0.1.
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)
if [ -n "${DEMO_DIR:-}" ]; then
  mkdir -p "$DEMO_DIR"
  demo=$(cd "$DEMO_DIR" && pwd)
  keep=1
else
  tmp=${TMPDIR:-/tmp}
  demo=$(mktemp -d "${tmp%/}/gate-demo.XXXXXX")
  keep=0
fi
gate="$root/bin/gate"
payloads="$root/examples/ui-demo/payloads"
issues="$root/examples/github-issue-agent/payloads"

export GITHUB_WEBHOOK_SECRET=demo-github-secret
export HELPDESK_SECRET=demo-helpdesk-secret
export GATE_DELIVERY_SECRET=demo-delivery-secret
export GATE_ADMIN_TOKEN="${GATE_ADMIN_TOKEN:-demo-token}"

pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$keep" = 0 ]; then rm -rf "$demo"; fi
}
trap cleanup EXIT
trap 'exit 0' INT TERM

for port in 8080 9090 3000; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "Port $port on 127.0.0.1 is in use. Stop whatever is using it and try again." >&2
    exit 1
  fi
done

echo "Building the gate and the example agent..."
make -s build
go build -o "$demo/agent" ./examples/consumers/go
fresh=1
[ -f "$demo/gate.db" ] && fresh=0
cp examples/ui-demo/gate.yaml "$demo/gate.yaml"

(cd "$demo" && ADDR=127.0.0.1:3000 exec ./agent >agent.log 2>&1) & pids+=($!)
(cd "$demo" && exec "$gate" serve --config gate.yaml >gate.log 2>&1) & pids+=($!)

for _ in $(seq 50); do
  curl -sf -o /dev/null http://127.0.0.1:9090/healthz && break
  sleep 0.2
done
if ! curl -sf -o /dev/null http://127.0.0.1:9090/healthz; then
  echo "The gate did not start. Its log:" >&2
  cat "$demo/gate.log" >&2
  exit 1
fi

send() { # source event payload
  "$gate" send --config "$demo/gate.yaml" --source "$1" ${2:+--event "$2"} --payload "$3" >/dev/null 2>&1 || true
}

# vary writes a copy of a payload with a new issue, PR or ticket number, so
# it is a new event rather than a replay.
vary() { # payload number
  sed -E "s/\"(number|id)\": [0-9]+/\"\\1\": $2/" "$1" >"$demo/next.json"
  echo "$demo/next.json"
}

reject() { # a request with a wrong signature
  curl -s -o /dev/null -X POST http://127.0.0.1:8080/in/github \
    -H 'Content-Type: application/json' -H 'X-GitHub-Event: issues' \
    -H 'X-Hub-Signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000' \
    --data-binary @"$issues/issue-from-outsider.json" || true
}

# The first batch shows one of each outcome. A reused DEMO_DIR already has it.
if [ "$fresh" = 1 ]; then
  echo "Sending sample events..."
  send github issues "$issues/issue-from-maintainer.json"       # delivered (maintainers)
  send github issues "$issues/issue-from-outsider.json"         # delivered (outside-issues)
  send github issues "$issues/issue-from-outsider.json"         # duplicate: same body again
  send github issues "$issues/issue-hidden-comment.json"        # held (hidden-content)
  send github issue_comment "$payloads/comment-from-contributor.json" # delivered
  send github pull_request "$payloads/pr-from-outsider.json"    # held (hidden Markdown)
  send github issues "$payloads/issue-invisible-text.json"      # held (invisible text, role tokens)
  send github ping "$payloads/ping.json"                        # dropped (ignore-pings)
  send helpdesk "" "$payloads/ticket.json"                      # retried, then held: nothing listens
  reject                                                        # rejected: bad signature
fi

cat <<EOF

  Inbound Gate demo is running.

    Web UI       http://127.0.0.1:9090/ui/
    Admin token  $GATE_ADMIN_TOKEN

    Webhooks     http://127.0.0.1:8080/in/github  and  /in/helpdesk
    Files        $demo (gate.log, audit.log, agent.log)

  Try releasing a held event from the Quarantine page, or send your own:
    GITHUB_WEBHOOK_SECRET=$GITHUB_WEBHOOK_SECRET bin/gate send --config $demo/gate.yaml \\
      --source github --event issues --payload examples/github-issue-agent/payloads/issue-hidden-comment.json

  Press Ctrl-C to stop$([ "$keep" = 0 ] && echo " and delete the demo files").
EOF

if [ "${DEMO_TRAFFIC:-1}" = "0" ]; then
  wait
  exit 0
fi

# A trickle of new events every few seconds, so the UI updates live.
n=$(( $(date +%s) % 100000 ))  # new numbers on every run, so nothing repeats
kinds=(
  "github issues $issues/issue-from-outsider.json"
  "github issues $issues/issue-from-outsider.json"
  "github issues $issues/issue-from-maintainer.json"
  "github issues $issues/issue-from-maintainer.json"
  "github issue_comment $payloads/comment-from-contributor.json"
  "github issue_comment $payloads/comment-from-contributor.json"
  "github issue_comment $payloads/comment-from-contributor.json"
  "github issues $issues/issue-hidden-comment.json"
  "github pull_request $payloads/pr-from-outsider.json"
  "github issues $payloads/issue-invisible-text.json"
  "github ping $payloads/ping.json"
  "helpdesk - $payloads/ticket.json"
  "reject"
)
while true; do
  sleep $((3 + RANDOM % 6))
  n=$((n + 1))
  pick=${kinds[$((RANDOM % ${#kinds[@]}))]}
  if [ "$pick" = "reject" ]; then
    reject
    continue
  fi
  read -r src ev file <<<"$pick"
  [ "$ev" = "-" ] && ev=""
  send "$src" "$ev" "$(vary "$file" "$n")"
done
