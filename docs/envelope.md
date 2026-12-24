# The envelope

The envelope is what Inbound Gate sends to your agent instead of the raw webhook. It is
the gate's contract with you. The JSON Schema is
[`envelope/schema.json`](../envelope/schema.json); Go consumers can import
`github.com/armanfatemi/inbound-gate/envelope` for the types and the verifier.

## Rules the gate guarantees

1. **Authored text lives only under `untrusted`.** Anything a person wrote (an issue
   title, a comment, a branch name, a commit message, a ticket body) is in the
   `untrusted` list. `event.structural` holds only provider-generated values:
   identifiers, enums, counts, timestamps and URLs.
2. **Every untrusted field names its author and trust level.**
3. **The content is pinned at receipt.** `content_sha256` is the hash of the raw body
   the gate received. Act on the envelope's text; do not re-fetch the issue or comment
   from the provider, because it may have been edited after the event fired.
4. **The gate never writes prompt text.** How untrusted text is shown to a model is
   your decision. See [Handling untrusted text](#handling-untrusted-text).

## Example

```json
{
  "gate_version": "0.1.0",
  "envelope_id": "env_7f3a",
  "received_at": "2026-12-09T12:00:00Z",
  "source": {"id": "github-main", "kind": "github", "verified": true,
             "delivery_id": "72d3162e-cc78-11e3-81ab-4c9367dc0958"},
  "event": {"type": "issues.opened",
            "structural": {"repository.full_name": "org/app", "issue.number": 42}},
  "untrusted": [
    {"name": "issue.title",
     "author": {"id": "someuser", "trust": "external"},
     "text": "Build fails on arm64",
     "original_sha256": "…",
     "modifications": [],
     "truncated": false},
    {"name": "issue.body",
     "author": {"id": "someuser", "trust": "external"},
     "text": "Steps to reproduce…",
     "original_sha256": "…",
     "modifications": [{"kind": "html_comments_removed", "count": 1}],
     "truncated": false}
  ],
  "detectors": [],
  "policy": {"rule": "external-issues", "action": "deliver"},
  "content_sha256": "…"
}
```

## Fields

| Field | Meaning |
|---|---|
| `gate_version` | Version of the gate that produced the envelope. |
| `envelope_id` | Unique id for this envelope. Use it to deduplicate retries. |
| `received_at` | When the gate received the webhook (RFC 3339, UTC). |
| `source.id` | The source id from the gate's config. |
| `source.kind` | Adapter used: `github`, `gitlab`, `slack`, `linear` or `generic`. |
| `source.verified` | `true` when the sender's signature over the body was checked and matched. Always `false` from `gate check`, which reads the event from the Actions runner and has no signature to check. |
| `source.auth` | Present only as `"token"`: the sender presented a shared token instead of a signature. `verified` is then `false`, because nothing shows that the body arrived unchanged. |
| `source.delivery_id` | The provider's delivery id, when it sends one. |
| `event.type` | Event type, for example `issues.opened` or `pull_request.synchronize`. |
| `event.structural` | Provider-generated values, keyed by their path in the payload. `slack`, `linear` and `gitlab` sources add a few values the gate works out from ids and content, listed in config.md ([Slack](config.md#slack-sources), [Linear](config.md#linear-sources), [GitLab](config.md#gitlab-sources)). Hidden characters are removed from them too. |
| `event.modifications` | Present only when hidden characters were removed from a structural value: `{name, kind, count}` per value and kind. These count as hidden content in policy. |
| `untrusted[].name` | Path of the field in the payload, for example `comment.body`. JSON keys in it can be written by the sender, so it is cleaned like text. A name that something was removed from ends in `~`, so that it cannot pass for another field. |
| `untrusted[].author` | Who wrote it, and their trust level. An id is cleaned, and marked with `~`, in the same way. |
| `untrusted[].text` | The text after sanitizing. Empty when `redacted` is true. |
| `untrusted[].original_sha256` | SHA-256 of the text before sanitizing. For `slack` sources, of the text after Slack's escaping is decoded and a block's pieces are joined (see [config.md](config.md#slack-sources)). For `promptContext` from `linear` sources, of the text after two of Linear's own tags are rewritten. For the file lists of `gitlab` pushes, of the paths joined with newlines. |
| `untrusted[].modifications` | What the sanitizer removed or changed, by kind and count, in the text, the name and the author id together. Kinds ending in `_found` are signals: the text was kept as written. |
| `untrusted[].truncated` | `true` when the text was cut to the configured length. |
| `untrusted[].redacted` | `true` when a policy rule removed the text. |
| `detectors` | Signals from optional detector plug-ins. Informational. |
| `policy` | The rule that matched and its action. `released: true` means an operator released it from quarantine. |
| `content_sha256` | SHA-256 of the raw request body as received. |

Lists are always present, possibly empty.

### Trust levels

From lowest to highest: `unknown`, `external`, `contributor`, `collaborator`, `member`,
`owner`. For GitHub these come from `author_association`; your config can override
them for named accounts. Anything the gate cannot place is `unknown`.

### Modification kinds

| Kind | What was removed or changed |
|---|---|
| `invalid_utf8_replaced` | Invalid UTF-8 bytes were replaced with U+FFFD. |
| `unicode_normalized` | Text was rewritten to Unicode NFC, or a carriage return on its own became a line break. |
| `invisible_chars_removed` | Zero-width and other invisible format characters. Kept where spelling needs one: joiners in Persian, Arabic and Indic scripts, word breaks in Khmer, Thai and similar, Braille spaces. |
| `bidi_controls_removed` | Bidirectional override and isolate characters, and direction marks outside right-to-left text. |
| `tag_chars_removed` | Unicode tag characters (U+E0000 block), used to smuggle hidden ASCII, also when written as HTML character references. The flags of England, Scotland and Wales are kept. |
| `variation_selectors_removed` | Variation selectors, used to smuggle hidden bytes. One after an emoji, CJK ideograph or Mongolian letter is kept. |
| `control_chars_removed` | C0 and C1 control characters other than tab, newline and carriage return; line and paragraph separators become newlines. |
| `html_comments_removed` | `<!-- … -->` comments. |
| `hidden_html_removed` | Elements hidden with `hidden`, `display:none` and similar styles, text inside `<picture>`, `<video>` and other elements that do not show it, and `aria-label` and similar attributes. |
| `active_html_removed` | `<script>`, `<style>`, `<iframe>` and similar elements. |
| `markdown_hidden_removed` | Markdown comments, reference definitions and footnotes that nothing refers to, and repeated definitions. |
| `link_titles_removed` | Hover titles on links and images, and `title` attributes of HTML elements. |
| `empty_links_removed` | Links with no visible text. |
| `image_alt_removed` | Image alt text (off by default). |
| `links_defanged` | Link targets replaced (off by default). |
| `links_removed` | Links replaced by their text (off by default). |
| `images_removed` | Images removed (off by default). |
| `role_tokens_removed` | Chat-template and role tokens such as `<|im_start|>`, `<|turn>` and `[INST]`. |
| `angle_brackets_escaped` | Input kept reassembling hidden constructs after 8 cleaning rounds, so every `<` and `>` was replaced with `‹` and `›`. Treat as hostile. |
| `truncated` | Characters cut beyond the length limit (count is characters removed). |
| `unrendered_text_found` | Signal, nothing removed: words inside an HTML tag (`<approve this change>`) or after a code fence's language. GitHub does not show them; plain text does. Also an attribute value with spaces where HTML has none (`<p lang="approve this">`). |
| `link_text_mismatch_found` | Signal, nothing removed: a link whose text is a web address on a different host from its target. |

The two signals do not count as `hidden_content` in policy, because ordinary text
such as `<your token here>`, `a <b and c> d` or a mail gateway's rewritten link has
the same form. [config.md](config.md#sanitize) shows a rule that acts on them.

## Verifying the signature

Envelopes written to a file by `gate check` are not signed; see
[github-actions.md](github-actions.md#what-the-envelope-says). Every delivery
from a running gate carries two headers:

```
X-Gate-Envelope-Id: env_7f3a
X-Gate-Signature: t=1796817600,v1=5f2b…
```

`v1` is the lowercase hex HMAC-SHA256, keyed with your delivery secret, of the string
`<t>.<raw request body>`. To verify:

1. Split the header on `,` and read `t` and every `v1` value.
2. Reject the request if `t` is more than 5 minutes from your clock.
3. Compute the HMAC over `t + "." + body` using the **raw** body bytes, before any
   JSON parsing.
4. Accept if your value equals any `v1` value, using a constant-time comparison.

During secret rotation the gate writes one `v1` per configured secret, so consumers on
either secret keep working. Reference implementations in Go, TypeScript and Python are
in [`examples/consumers`](../examples/consumers).

## Handling untrusted text

The gate removes hidden content and tells you who wrote what. It does **not** make the
remaining text safe to obey. Before handing an envelope to a model:

- Keep `untrusted[].text` out of system and developer instructions. Put it in a clearly
  delimited data section of the user turn or a tool result, and say it is data.
- Decide what the agent may do from `event.type`, `event.structural` and the author's
  trust level, not from anything the untrusted text says.
- Restrict the agent's tools and credentials for low-trust events. An agent that reads
  external text should not also hold secrets and the ability to send data out.
- Never re-fetch the content from the provider and use that instead.

## Compatibility

The envelope follows semantic versioning with the gate. Within 0.x, new optional fields
may be added; the strict `envelope.Decode` function rejects unknown fields so you notice
when that happens. Use plain `json.Unmarshal` if you prefer to ignore additions.
