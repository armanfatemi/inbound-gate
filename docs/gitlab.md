# GitLab

Put the gate between GitLab's webhooks and an agent, so the agent receives
labelled, cleaned envelopes instead of raw events. It works with gitlab.com,
GitLab Self-Managed and GitLab Dedicated. The gate does not detect or prevent
prompt injection: an issue that says "close all issues" is delivered as text
by its author. See the [threat model](threat-model.md).

## 1. Configure the gate

```yaml
sources:
  - id: gitlab                         # webhook URL: https://<your host>/in/gitlab
    kind: gitlab
    secret_env: GITLAB_SIGNING_TOKEN
    signature: {scheme: standard-webhooks}   # or {scheme: token}, see below
    gitlab:
      trusted_users:
        1234: member                   # numeric user ids, not usernames
      agent_users: [5678]              # the account the agent acts as

policy:
  default: quarantine
  rules:
    - name: own-actions                # first, or the agent can answer itself
      when: source.kind == "gitlab" && event.structural["actor.is_agent"] == true
      action: drop
    - name: hidden-content
      when: hidden_content
      action: quarantine
      reason: text contained hidden content
    - name: trusted-issues
      when: event.type in ["issue.open", "note.issue"] && trust_at_least(min_trust, "collaborator")
      action: deliver
```

Confidential issues and internal notes have their own event types,
`confidential_issue.open` and `confidential_note.issue`, so the last rule does
not deliver them. Add them only if the agent never answers where others can
read it.

`min_trust` is the lowest trust in the event. A trusted person's note on an
outsider's issue carries the outsider's title and description too, so the last
rule leaves it in quarantine. To deliver it by the note's trust, with the rest
still labelled `external`, use
`fields.exists(f, f.name == "object_attributes.note" && trust_at_least(f.trust, "collaborator"))`.

[config.md](config.md#gitlab-sources) lists every event, field and setting.

## 2. Choose how GitLab proves itself

| | Signing token | Secret token |
|---|---|---|
| Config | `signature: {scheme: standard-webhooks}` | `signature: {scheme: token}` |
| GitLab version | 19.0 or later (behind a feature flag that is on by default; always on from 19.1) | All |
| Covers the body | Yes | No |
| Envelope | `"verified": true` | `"verified": false, "auth": "token"` |

Use the signing token if your GitLab has it. The secret token is a password
sent in a header (`X-Gitlab-Token`): it does not show that the body arrived
unchanged, and anyone who sees one request can send others. `gate validate`
and the start-up log warn about it. See
[Token sources](config.md#token-sources).

You choose the scheme and the gate keeps to it. A source set to
`standard-webhooks` refuses a request without a valid signature even if it has
the right secret token.

**Moving from the secret token to the signing token:** add a signing token to
the webhook and keep the secret token. GitLab then sends both. Change the
gate's `signature` and `secret_env`, restart it, and remove the secret token
from the webhook.

## 3. Create the webhook

You need the Maintainer or Owner role for a project webhook, and Owner for a
group webhook (Premium and Ultimate).

1. Open the project or group, then **Settings → Webhooks → Add new webhook**.
2. In **URL**, enter `https://<your host>/in/gitlab`.
3. Select **Generate signing token** and copy it now: GitLab shows it once.
   Export it as `GITLAB_SIGNING_TOKEN`, including `whsec_`, where the gate
   runs, and start the gate. For the older method, put a long random value
   (`openssl rand -hex 32`) in **Secret token** instead.
4. Under **Trigger**, select only what the agent needs. Confidential issues
   and notes have their own checkboxes.
5. Keep SSL verification on. Leave **Custom webhook template** empty: the gate
   needs GitLab's own payload.
6. Save, then use **Test** to send an example. GitLab lists it under **Recent
   events**; the gate answers 202.

GitLab switches a webhook off for a while after four failed deliveries in a
row, and for good after 40. The gate answers 202 to every event it can read,
also those your policy drops or holds. It answers 401 when the signature or
token is wrong, 429 over the rate limit and 413 when the body is over
`server.max_body_bytes` (1 MiB by default; GitLab can send up to 25 MB, for
example for a large push or snippet). Raise the limit if you see 413.

**Self-managed:** if the gate has a private address, an administrator has to
allow it under **Admin → Settings → Network → Outbound requests**.

## 4. Try it without GitLab

`gate test` shows the decision for a saved payload. `gate send` signs one as
GitLab would and posts it to a running gate:

```sh
bin/gate test --config gate.yaml --source gitlab \
  --payload internal/adapter/testdata/gitlab/note.issue.json
bin/gate send --config gate.yaml --source gitlab \
  --payload internal/adapter/testdata/gitlab/note.issue.json
```

**Resend Request** in GitLab repeats a delivery with its old id, so the gate
reports `duplicate`. Use **Test**, or make a new change, to see a new event.

## Finding user ids

- Open the person's profile, then the **⋮** menu, and copy the user id.
- With the API: `https://<gitlab host>/api/v4/users?username=<name>`.
- Or hold one event and read it with `gate quarantine show`: `actor.id` is who
  acted and `untrusted[].author.id` who wrote each text.

A project or group access token acts as its own bot user, with its own id. Put
the id of the agent's bot in `agent_users`. A new token has a new user, but
rotating a token keeps it. If the agent uses a person's token, its actions
cannot be told apart from that person's; give it its own account.

Ids belong to one GitLab instance: user 1234 on gitlab.com is not user 1234 on
your own server. Use one source per instance.

## What the agent does next

- Answer with `event.structural["project.id"]` and the `iid`:
  `object_attributes.iid` for issue and merge request events, `issue.iid` or
  `merge_request.iid` for notes. Reply in the thread with
  `object_attributes.discussion_id`.
- Check `event.structural["confidential"]` before writing anywhere public.
- Text the agent fetches itself, such as earlier notes, diffs or files, has
  not passed through the gate. Treat it as untrusted.
