# Linear

Put the gate between Linear and an agent, so the agent receives labelled,
cleaned envelopes instead of raw webhooks. This covers Linear's agent webhooks
(someone mentions the agent, delegates an issue to it or writes in its session)
and ordinary ones for issues, comments and projects. The gate does not detect
or prevent prompt injection: a comment that says "deploy to production" is
delivered as text by its author. See the [threat model](threat-model.md).

> **Experimental.** This source is built from Linear's documentation and has
> been tested only with sample payloads, not with a real workspace. Try it
> with your own events first, and
> [report](https://github.com/armanfatemi/inbound-gate/issues) what differs.

## 1. Configure the gate

```yaml
sources:
  - id: linear                         # webhook URL: https://<your host>/in/linear
    kind: linear
    secret_env: LINEAR_WEBHOOK_SECRET
    linear:
      trusted_users:                   # user ids, not names or emails
        b5ea5f1f-8adc-4f52-b4bd-ab4e84cf51ba: member
      own_app:                         # the agent's app user id and OAuth client id
        - a9e47000-1111-4111-8111-111111111111

policy:
  default: quarantine
  rules:
    - name: own-events                 # first, or the agent can answer itself
      when: source.kind == "linear" && event.structural["event.from_this_app"] == true
      action: drop
    - name: stop-requests              # let people stop the agent, whoever they are
      when: >-
        event.type == "agent_session.prompted" &&
        "agentActivity.signal" in event.structural &&
        event.structural["agentActivity.signal"] == "stop"
      action: deliver
    - name: hidden-content
      when: hidden_content
      action: quarantine
      reason: text contained hidden content
    - name: trusted-prompts            # a listed person wrote in the session
      when: >-
        event.type == "agent_session.prompted" &&
        fields.exists(f, f.name in ["agentActivity.content.body", "agentActivity.body"] && trust_at_least(f.trust, "collaborator"))
      action: deliver
    - name: trusted-mentions           # a listed person wrote the comment the session is attached to
      when: >-
        event.type == "agent_session.created" &&
        fields.exists(f, f.name == "agentSession.comment.body" && trust_at_least(f.trust, "collaborator"))
      action: deliver
```

**Do not write rules on `min_trust` for Linear.** Almost every event contains a
team or label name, and session events contain `promptContext`, whose authors
are not known. `min_trust` is then `unknown`. Name the field that matters, as
above. The other text is still delivered, labelled `unknown`, and the agent has
to treat it as data. To require that everything except names is by someone
trusted, which suits `issue.create` and `comment.create`, use:

```
fields.exists(f, !f.name.endsWith(".name")) &&
fields.filter(f, !f.name.endsWith(".name")).all(f, trust_at_least(f.trust, "collaborator"))
```

**Who started a session is not always in the event.** When an issue is
delegated without a comment, or the agent is mentioned in a reply, the event
does not hold the triggering text with its author. `agentSession.creatorId`
names the person *responsible* for the session. Linear says that for sessions
started by an automation this is the issue's assignee, who may not have done
anything. Use it to route events, not as proof of who asked. With the rules
above, a delegation without a comment waits in quarantine.

[config.md](config.md#linear-sources) lists every setting and how trust is
decided.

## 2. Create the webhook

For an **agent**:

1. Create an application under
   [Settings → API → Applications](https://linear.app/settings/api/applications/new).
2. Enable webhooks and enter `https://<your host>/in/linear` as the URL.
3. Select **Agent session events**. Linear shows session UI to people as soon
   as this is on.
4. Copy the webhook signing secret, export it as `LINEAR_WEBHOOK_SECRET` where
   the gate runs, and start the gate.
5. Install the app in the workspace with `actor=app`, as in
   [Linear's guide](https://linear.app/developers/agents).

For **issues, comments and projects** without an agent, a workspace admin
creates a webhook under **Settings → API** and selects the kinds of data. Its
signing secret is on the webhook's page. Use a second source in the gate if
you have both: they have different secrets.

Linear needs a public HTTPS URL. To accept only Linear's addresses, put the
ones from [its list](https://linear.app/.well-known/appspecific/app.linear.ips.json)
in `allow_ips`.

## 3. Try it without Linear

`gate test` shows the decision for a saved payload. `gate send` puts the
current time in it, signs it as Linear would and posts it to a running gate:

```sh
bin/gate test --config gate.yaml --source linear \
  --payload internal/adapter/testdata/linear/AgentSessionEvent.created.json
bin/gate send --config gate.yaml --source linear \
  --payload internal/adapter/testdata/linear/AgentSessionEvent.created.json
```

Sending the same file twice reports `duplicate`, although time and delivery id
differ. That is also how a retry by Linear is recognised.

## Finding ids

- **Your agent's app user id:** ask Linear's API `query { viewer { id } }` with
  the app's token. It is different in every workspace. It is also `appUserId`
  in every agent session event.
- **People and the workspace:** hold one event and read it with
  `gate quarantine show`. See `actor.id` and `organizationId`.

## Late events and retries

Linear signs the time it sent an event, and advises receivers to refuse
anything more than a minute old. The gate does that by default. Linear tries
again after 1 minute, 1 hour and 6 hours if a delivery fails, and its docs do
not say whether a retry gets a new time. Its own SDK also refuses anything
older than a minute, which would refuse every retry if it did not.

If the audit log shows `timestamp outside tolerance` for retries, set
`linear.tolerance: 7h15m`, which covers all of them. The gate still recognises
an event it has already accepted, for as long as `storage.dedupe_window`. What
you give up is that a request someone captured, and kept from reaching the
gate, stays usable for that long. If every event is refused, check the gate's
clock.

## What the agent does next

- **Answer quickly.** Linear marks a new session unresponsive when the agent
  sends no activity within 10 seconds. The gate answers Linear itself and
  forwards at once, but an event held in quarantine will miss that limit.
- **Detectors count.** Linear waits 5 seconds for the gate's answer, and the
  gate runs detectors before it answers. Keep their `timeout` well below that.
- **Reply** with `event.structural["agentSession.id"]`.
- **Prefer the separate fields to `promptContext`.** That string mixes the
  issue, comments by several people and guidance. Someone who writes
  `<guidance>` in an issue's description can make their text look like the
  workspace's guidance. In `guidance[n].body` and `agentSession.issue.*` the
  parts are kept apart.
- **Text the agent fetches itself,** such as other comments or the issue's
  current description, has not passed through the gate. Treat it as untrusted.
