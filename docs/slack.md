# Slack

Put the gate between Slack's Events API and an agent, so the agent receives
labelled, cleaned envelopes instead of raw events. The gate does not detect or
prevent prompt injection: a message that says "deploy to production" is
delivered as text by its author. See the [threat model](threat-model.md).

## 1. Configure the gate

```yaml
sources:
  - id: slack                          # request URL: https://<your host>/in/slack
    kind: slack
    secret_env: SLACK_SIGNING_SECRET
    slack:
      trusted_users:
        U012ABCDEF: member             # member ids, not names
      # team_trust:                    # or everyone in a workspace, guests included
      #   T012ABCDEF: collaborator

policy:
  default: quarantine
  rules:
    - name: own-messages               # first, or the agent can answer itself
      when: source.kind == "slack" && event.structural["event.from_this_app"] == true
      action: drop
    - name: hidden-content
      when: hidden_content
      action: quarantine
      reason: text contained hidden content
    - name: trusted-mentions
      when: event.type == "app_mention" && trust_at_least(min_trust, "collaborator")
      action: deliver
```

`min_trust` is the lowest trust in the event. A trusted person's message with
a link preview or quoted message contains text by an unknown author, so the
last rule leaves it in quarantine. To deliver it by the sender's trust, with
the rest still labelled `unknown`, use
`fields.exists(f, f.name == "event.text" && trust_at_least(f.trust, "collaborator"))`.

With `team_trust`, a message with a file and a thread reply that is also sent
to the channel are still by an `unknown` author, because Slack does not say
which workspace the author belongs to. List people in `trusted_users` if the
agent has to act on these.

[config.md](config.md#slack-sources) lists every setting and how trust is
decided.

## 2. Create the Slack app

1. Open <https://api.slack.com/apps>, choose **Create New App** and create it
   from scratch in your workspace.
2. Under **Basic Information → App Credentials**, copy the **Signing Secret**
   (not the older verification token). Export it as `SLACK_SIGNING_SECRET`
   where the gate runs, and start the gate. Slack must be able to reach it over
   HTTPS, through your reverse proxy or, for testing, a tunnel.
3. Under **Event Subscriptions**, switch events on and enter
   `https://<your host>/in/slack` as the request URL. Slack sends a signed
   check, the gate answers it and the page shows the URL as verified. The audit
   log gets a line with stage `handshake`.
4. Under **Subscribe to bot events**, add only what the agent needs:
   - `app_mention` for messages that mention the app (scope
     `app_mentions:read`).
   - `message.im` for direct messages to it (scope `im:history`).
   - `message.channels` or `message.groups` for every message in the public or
     private channels it is in (scopes `channels:history`, `groups:history`).
     With `app_mention` as well, a mention arrives as two events with
     different ids, so let your policy deliver only one of them.
5. Save, then choose **Install App** to install it, and invite the app to a
   channel with `/invite @<app name>`.

Leave **Socket Mode** off: with it on, Slack does not send events to a URL.
Slash commands, buttons and shortcuts are not supported; the gate answers 415
to them.

If the check fails, look at the audit log. `signature does not match` means
the secret is not this app's signing secret. `timestamp outside tolerance`
means the gate's clock is more than 5 minutes off.

## 3. Try it without Slack

`gate test` shows the decision for a saved payload. `gate send` signs one as
Slack would and posts it to a running gate:

```sh
bin/gate test --config gate.yaml --source slack \
  --payload internal/adapter/testdata/slack/app_mention.json
bin/gate send --config gate.yaml --source slack \
  --payload internal/adapter/testdata/slack/app_mention.json
```

Sending the same file twice reports `duplicate`, because its `event_id` is
the same. That is also how Slack's own retries are recognised.

## Finding ids

- **Member id:** open the person's profile, then **⋮ → Copy member ID**.
- **Workspace id:** the part starting with `T` in the address of Slack in a
  browser, `https://app.slack.com/client/T012ABCDEF/...`.
- **App id:** on the app's **Basic Information** page.
- Any of them: hold one event and read it with `gate quarantine show`. See
  `event.user`, `event.team` and `event.app_id`.

## What the agent does next

- Reply in the thread with `event.structural["event.channel"]` and
  `event.structural["event.thread_ts"]`, or `event.ts` when there is none.
- Slack expects an answer within 3 seconds. The gate gives it when the event
  is recorded, so the agent can take its time.
- Text the agent fetches itself, such as earlier messages or files, has not
  passed through the gate. Treat it as untrusted.
