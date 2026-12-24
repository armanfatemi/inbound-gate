# Deploying

Examples for running the gate for real, in
[`examples/deploy`](../examples/deploy). Pick one:

| | |
|---|---|
| [`compose`](../examples/deploy/compose) | Docker Compose, with Caddy for TLS |
| [`kubernetes`](../examples/deploy/kubernetes) | Plain manifests for `kubectl apply -k`, usable as a kustomize base |
| [`systemd`](../examples/deploy/systemd) | A hardened unit for the binary, behind your own reverse proxy |
| [`prometheus`](../examples/deploy/prometheus) | Alert rules, for any of them |

Each comes with a `gate.yaml`: one GitHub source, one agent, the starter
policy. Change those to yours; [config.md](config.md) explains every key.

The gate cleans and labels what it delivers. It does not detect or prevent
prompt injection, and no deployment changes that. Read the
[threat model](threat-model.md) first.

## What must never be public

Only `/in/<source>` on the webhook listener needs to be reachable from outside.
Keep these private:

- **The admin listener** (`server.admin_listen`, port 9090): metrics without
  sign-in and, if you turn them on, the quarantine API, the reload endpoint and
  the web UI. Whoever has the admin token can release held events to your agent.
- **The agent's endpoint.** Only the gate should be able to connect to it, and
  the agent must still verify every signature.
- **The database and its backups.** They hold text from your events.
- **The config and the secret files.** Whoever can write the config decides
  what gets through.

To use the admin listener yourself, tunnel to it: `ssh -L 9090:127.0.0.1:9090
<host>` or `kubectl port-forward`.

## v0.1.2 and newer

The image tag in the examples is `0.1.2`, the latest release. Their configs and
the hardening work with it. These things need the next release, or a build from
`main`:

| | With v0.1.2 |
|---|---|
| [Reloading](config.md#reloading) | **`SIGHUP` stops the gate.** Restart it instead, and delete the `ExecReload` lines from the systemd unit. |
| `previous_secret_file`, and `previous_secret_env` for sources | Rejected as unknown keys. Only `deliver.previous_secret_env` exists. |
| [Named destinations](config.md#destinations), `deliver.concurrency` | Rejected as unknown keys. |
| GitLab, Slack and Linear sources, signature schemes | Rejected. |
| Quarantine retention and alerts, the web UI | Rejected as unknown keys. |
| Alerts `GateConfigReloadFailed`, `GateQuarantineAlertFailed`, `GateQuarantineWaiting` | Never fire: their metrics do not exist. |

`secret_file` for `deliver` and for sources is in v0.1.2. To build from `main`:

```sh
docker build -t inbound-gate:main .      # Compose: export GATE_IMAGE=inbound-gate:main
make build                               # systemd: bin/gate
```

For Kubernetes, push the image to your registry under a tag of your own and
change `image` in the StatefulSet.

## Docker Compose

```sh
cd examples/deploy/compose
mkdir secrets
openssl rand -hex 32 > secrets/github       # also goes in GitHub's webhook settings
openssl rand -hex 32 > secrets/delivery     # also goes to your agent
sudo chown -R 65532:65532 secrets           # the user in the gate's container
sudo chmod -R u=rX,go= secrets
export GATE_DOMAIN=gate.example.com         # must already point at this machine
docker compose up -d
```

Set `deliver.url` in `gate/gate.yaml` and attach your agent to the `agent`
network. Then point the webhook at `https://gate.example.com/in/github`.

- Only Caddy publishes ports. It gets a certificate by itself and forwards
  `/in/*`; everything else is a 404.
- The admin listener is bound to one address on the `monitoring` network. The
  agent and Caddy are not on that network. Put Prometheus there, or, on a Linux
  host, use `curl http://172.30.81.2:9090/metrics`.
- The gate runs as a user without privileges, with a read-only root, no
  capabilities, and only its volume and `/tmp` writable.
- There is no container health check, because the image contains nothing but the
  gate. Watch it from outside: `/healthz` on either listener, or the `GateDown`
  alert.

To change the config, edit it, check it, then reload:

```sh
docker compose exec gate gate validate --config /etc/gate/gate.yaml
docker compose kill -s HUP gate        # not with v0.1.2: it stops, and stays stopped
```

Quarantine commands work the same way:
`docker compose exec gate gate quarantine list --config /etc/gate/gate.yaml`.

Audit records go to the container's log, which the example limits to 50 MB.
Ship them elsewhere if you need to keep them.

## Kubernetes

Look for `CHANGE` in `gate.yaml`, `ingress.yaml` and `networkpolicy.yaml`. The
secrets are not in the manifests; create them first:

```sh
cd examples/deploy/kubernetes
kubectl apply -f namespace.yaml
d=$(mktemp -d)                           # readable by you only
openssl rand -hex 32 > "$d/github"       # also goes in GitHub's webhook settings
openssl rand -hex 32 > "$d/delivery"     # also goes to your agent
kubectl -n inbound-gate create secret generic gate-secrets --from-file="$d"
kubectl -n inbound-gate create secret generic gate-admin \
  --from-literal=token="$(openssl rand -hex 32)"
kubectl apply -k .
rm -r "$d"                                # once GitHub and your agent have them
```

- **Two Services.** `gate` is for webhooks and has the Ingress, limited to
  `/in/`. `gate-admin` is for metrics and the admin API and stays inside the
  cluster.
- **NetworkPolicy.** Webhooks only from the ingress controller, metrics only
  from Prometheus, and out only to DNS and the agent. Add a rule for every
  other address the gate must reach. It does nothing if your network plug-in
  does not enforce policies.
- **Probes** use `/healthz`, which fails when the database cannot be reached.
- **Storage** must be a block volume. SQLite in WAL mode does not work on
  network file systems such as NFS.

The config is a ConfigMap mounted as a directory. To change it, edit
`gate.yaml`, apply, and ask for a reload once the pod sees the new file, which
can take a minute or two:

```sh
kubectl apply -k .
kubectl -n inbound-gate port-forward svc/gate-admin 9090:9090 &
curl -X POST -H "Authorization: Bearer $GATE_ADMIN_TOKEN" http://127.0.0.1:9090/admin/reload
sha256sum gate.yaml       # its first 12 digits are the config_sha256 in the answer
```

If the hash is still the old one, wait and repeat. With v0.1.2, or to change
the admin token, use `kubectl -n inbound-gate rollout restart statefulset/gate`.
If a rollout is stuck because the pod cannot start, fix the config, apply, and
delete the pod.

## systemd

Install the binary as `/usr/local/bin/gate`. Then, from
`examples/deploy/systemd`:

```sh
sudo useradd --system --home-dir /var/lib/gate --shell /usr/sbin/nologin gate
sudo install -d -o root -g gate -m 0750 /etc/gate /etc/gate/secrets
sudo install -o root -g gate -m 0640 gate.yaml /etc/gate/
openssl rand -hex 32 | sudo install -o root -g gate -m 0640 /dev/stdin /etc/gate/secrets/github
openssl rand -hex 32 | sudo install -o root -g gate -m 0640 /dev/stdin /etc/gate/secrets/delivery
sudo install -m 0644 gate.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gate
```

The gate can read its config but not change it, and can write only
`/var/lib/gate`. `systemctl reload gate` checks the file, then sends `SIGHUP`;
with v0.1.2, delete the `ExecReload` lines. `systemd-analyze security gate`
shows what the unit still allows.

Both listeners are on `127.0.0.1`, so you need a reverse proxy on the same
machine. The [Caddyfile](../examples/deploy/compose/caddy/Caddyfile) works if
you replace `gate:8080` with `127.0.0.1:8080` and `{$GATE_DOMAIN}` with your
host name. A proxy on another machine needs a different `listen` address, a
firewall rule that lets only the proxy in, and its address in
`trusted_proxies`.

Run quarantine commands as the gate's user:
`sudo -u gate gate quarantine list --config /etc/gate/gate.yaml`.

## Behind a proxy

Behind a proxy, every connection comes from the proxy. Until you list it in
`server.trusted_proxies`, all senders share one rate limit, `allow_ips` sees
only the proxy, and the audit log records its address.

For a connection from a listed address, the gate reads `X-Forwarded-For` from
the right and takes the first address that is not listed. So:

- **List your proxies and nothing else.** Whoever connects from a listed address
  can claim to be anyone. In Kubernetes you usually have to list the range the
  ingress pods get their addresses from; the NetworkPolicy then makes sure that
  only they can connect.
- **List every proxy in the chain**, a CDN's ranges included. Otherwise the last
  one you left out counts as the client.
- **The proxy must set the header.** Caddy does. nginx needs
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`.
- **The proxy must see the client itself.** Behind a Kubernetes load balancer
  that often takes `externalTrafficPolicy: Local` on the ingress controller's
  Service. Docker Desktop always shows Caddy its own gateway address, and so can
  Docker on Linux for IPv6 clients.

To check, send any request to `/in/github` and look at `remote_ip` in the audit
log. It should be your public address.

Proxies have a size limit too. Keep it at or above `server.max_body_bytes`.

## Monitoring

Load [`gate.rules.yaml`](../examples/deploy/prometheus/gate.rules.yaml) as a
rule file and scrape the admin listener:

```yaml
rule_files: [gate.rules.yaml]
scrape_configs:
  - job_name: inbound-gate                # the GateDown alert looks for this name
    static_configs:
      - targets: ["172.30.81.2:9090"]     # Compose; Kubernetes: gate-admin.inbound-gate.svc:9090
```

With the Prometheus operator, put the file's `groups` under `spec` of a
`PrometheusRule`.

| Alert | |
|---|---|
| `GateDown` | It cannot be scraped. |
| `GateConfigReloadFailed` | A new config was refused; the old one is still in use. |
| `GateOutboxGrowing` | Events arrive faster than the agent takes them. |
| `GateDeliveryFailed` | The gate gave up on an envelope and put it in quarantine. |
| `GateQuarantineAlertFailed` | Alerts about held events do not arrive. |
| `GateQuarantineWaiting` | An event has been held for more than a day. |
| `GateRejectedRequestsSpike` | Many more rejected requests than usual for a source. |

The thresholds are guesses until you know your own traffic.

## Backups

All state is in one SQLite database: queued deliveries, the quarantine, and the
ids that catch replays. It runs in WAL mode, so recent changes can be in
`gate.db-wal`. **Do not copy `gate.db` while the gate runs**; the copy can be
damaged or out of date. SQLite's own backup is safe at any time:

```sh
# systemd (needs the sqlite3 command)
sudo -u gate sqlite3 /var/lib/gate/gate.db ".timeout 5000" ".backup /var/lib/gate/backup.db"

# Docker; the volume is called compose_gate-data unless you named the project
docker run --rm --network none --user 65532:65532 -v compose_gate-data:/var/lib/gate \
  python:3.13-slim python3 -c 'import sqlite3
sqlite3.connect("/var/lib/gate/gate.db", timeout=30).backup(sqlite3.connect("/var/lib/gate/backup.db"))'
docker compose cp gate:/var/lib/gate/backup.db .
```

Then move `backup.db` to another machine. In Kubernetes, take a
`VolumeSnapshot`: it captures the database and its WAL at the same moment, and
SQLite recovers from that as it would from a power cut.

To restore, stop the gate, delete `gate.db-wal` and `gate.db-shm`, put the
backup in place of `gate.db` with the same owner, and start the gate. An old WAL
next to a restored file can damage it. After a restore:

- Envelopes that were queued at the time of the backup are sent again. Your
  agent should ignore an `envelope_id` it has already handled.
- Events received since the backup are gone, and so is the memory of them: a
  replay of one is accepted as new.

Backups hold the text of held and queued events. Encrypt them, and delete them
on the same schedule as the quarantine.

## Upgrades

1. Read the release notes, and take a backup.
2. Check your config with the new version before you switch:

   ```sh
   docker run --rm -v "$PWD/gate:/etc/gate:ro" -v "$PWD/secrets:/run/gate-secrets:ro" \
     ghcr.io/armanfatemi/inbound-gate:<new version> validate --config /etc/gate/gate.yaml
   ```

3. Change the tag, or the binary, and restart. The new version updates the
   database when it starts.

The gate is away for a few seconds. Many senders try again; GitHub does not, so
look at the webhook's recent deliveries and redeliver what failed.

To go back, restore the backup along with the old version. An older gate also
refuses config keys it does not know.

Use a full version as the tag. `latest` can change between two restarts.

## Why one replica

The queue, the quarantine and the replay check are in one SQLite file on one
disk. Two gates with a file each would not know what the other has seen, so a
replay sent to the second would get through. Two gates on the same file would
both send the queue, so the agent would get events twice and out of order.

So do not raise `replicas` or add an autoscaler. The StatefulSet and Compose
stop the old gate before they start the new one. If the gate is down, senders
get an error from the proxy; what it had already accepted is on disk and is
delivered when it is back.

## What is tested

`go test ./examples/deploy` loads every shipped config with the gate's own
parser and policy compiler, parses all the YAML, and checks that each metric
and label in the alert rules is one the gate has. The Compose example was run
with v0.1.0 and with a build from `main`. The Kubernetes manifests were rendered
with `kubectl kustomize` but not applied to a cluster, and the systemd unit was
not run. Try those two somewhere safe first.
