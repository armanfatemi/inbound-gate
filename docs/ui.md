# Web UI

The gate can serve a small web UI on its admin listener. It shows the
latest events, what the policy decided for each and whether your agent got
it, and lets you release or drop held events. It is optional and off by
default; the gate works the same without it.

![Overview page: counts by outcome, a chart of outcomes over time, delivery health, sources and the latest events](images/ui-overview.png)

## Try it

```sh
make demo
```

This builds the gate, starts it with the UI on, starts the example Go agent
on port 3000, and sends a mix of sample webhooks: delivered issues, events
held for hidden content, a dropped ping, a duplicate, a request with a bad
signature, and a support ticket whose delivery fails three times and lands
in quarantine. A new event follows every few seconds so you can watch the
UI update. Open <http://127.0.0.1:9090/ui/> and sign in with the token the
script prints (`demo-token`). Press Ctrl-C to stop; the demo deletes its
files unless you set `DEMO_DIR=some/dir`. `DEMO_TRAFFIC=0` sends only the
first batch.

The demo needs Go, curl and free ports 8080, 9090 and 3000 on 127.0.0.1.
Its config is [examples/ui-demo/gate.yaml](../examples/ui-demo/gate.yaml).

## Turn it on

Add a `ui` block to your config and set an admin token:

```yaml
server:
  admin_listen: "127.0.0.1:9090"
  admin_token_env: GATE_ADMIN_TOKEN

ui:
  enabled: true
```

```sh
export GATE_ADMIN_TOKEN=$(openssl rand -hex 32)
bin/gate serve --config gate.yaml
# ... msg="web UI ready" url=http://127.0.0.1:9090/ui/ access="sign in with the admin token"
```

Open the URL and paste the token. It is kept for that browser tab only.

Without `admin_token_env` the UI still works, read-only: you can see
everything but not release or drop, and the gate insists that
`admin_listen` is a loopback address such as `127.0.0.1:9090`. To reach a
gate on another machine, use an SSH tunnel
(`ssh -L 9090:127.0.0.1:9090 host`) rather than opening the port.

The other settings are `retention` (default `168h`), `max_events`
(`10000`) and `store_content` (`true`). See the
[configuration reference](config.md#ui).

## Pages

**Overview.** Counts for the chosen window (1 hour to 7 days): received,
delivered, held, dropped, rejected and duplicates. Each count links to the
matching events. A stacked chart shows outcomes over time; hover a bar
for its numbers. Beside it: how many envelopes are waiting to be
delivered, how many are held, decision time (p50 and p95), and a breakdown
per source.

**Events.** Every request, newest first, updating live. Filter by source,
event type, decision, status and time, or search by envelope id, delivery
id or author. Press `/` to search, `j` and `k` (or the arrow keys) to move,
and Enter to open. Pause live updates to read a busy list without it
moving; new events are counted and shown when you resume.

**Event detail.** The full story of one event:

- A timeline from receipt through the decision to each delivery attempt,
  release or drop, with times and gaps.
- Each untrusted field after cleaning, with its author, trust level and
  what was removed (for example "2 bidirectional controls removed").
- Structural values from the provider, detector scores, the rule that
  decided and why, and request details (signature, size, content hash).
- The envelope exactly as the agent receives it, with a copy button.

If the event is held and you are signed in with a token, you can release
or drop it from here. Rejected requests show why they were rejected; their
body is never stored.

![Event detail page for a held event: release and drop buttons, timeline, cleaned text with what was removed, policy decision and request details](images/ui-event-detail.png)

**Quarantine.** Held events, with why each is here, who wrote it and how
much hidden content was removed. Release delivers the envelope marked as
released by an operator; drop keeps the record but never delivers it. Both
ask for confirmation on the page. Tabs show released, dropped and expired
events ([`quarantine.retention`](config.md#retention)); the text of an expired
event is gone, its record stays.

![Quarantine page listing held events with the reason, author, trust and hidden content removed, and release and drop buttons](images/ui-quarantine.png)

**Sources & policy.** What the gate accepts and how it decides, read from
the running config: each source's path, signature check, rate limit,
cleaning settings and field mapping; the rules in order with their
expressions and destinations; delivery and detector settings; when the config
was last loaded and the start of the file's hash. After a
[reload](config.md#reloading), open the page again to see the new one. Secrets and where they are
kept are never shown.

![Sources and policy page: each source's signature check, rate limit, cleaning and field mapping, and the policy rules in order](images/ui-sources.png)

Press `g` then `o`, `e`, `q` or `s` to jump between pages. The theme
follows your system; the button at the bottom of the sidebar switches
between system, light and dark.

![The events list in the dark theme](images/ui-events-dark.png)

More screenshots, in both themes, are in [docs/images](images).

## Security

The UI shows webhook text in a browser and can release held events, so it
is built to not weaken the gate. In short:

- **Token sign-in.** With `admin_token_env` set, every API call needs the
  token as a bearer header. It lives in `sessionStorage`, never in a cookie,
  so other sites cannot use your session.
- **Read-only without a token.** The release and drop endpoints are not
  registered, and the admin listener must be on loopback.
- **DNS rebinding.** Without a token, requests whose `Host` is not
  `localhost`, `127.0.0.1` or `[::1]` are refused.
- **Text is never HTML.** The page is built from DOM text nodes; a test
  rejects `innerHTML`, `eval`, inline scripts or styles and external URLs
  in the shipped files. A strict Content-Security-Policy backs this up.
- **Nothing external.** No CDNs, web fonts or analytics; the page talks
  only to the gate.

The [threat model](threat-model.md#the-web-ui) has the details, including
what the history stores.

## How it works

The gate already writes an audit record at each stage of an event
(received, decided, delivered, retried, failed, released, dropped,
expired, rejected). With the UI on, those records also go to a history in the
gate's SQLite database, through a bounded queue written in batches, so
decisions never wait for it. The UI is static files embedded in the binary
plus a JSON API under `/ui/api/v1/`:

| Route | |
|---|---|
| `GET meta` | Version, access mode, sources, history settings |
| `GET events` | List, newest first. Filters: `source`, `type`, `action`, `status` (comma list), `window` (`1h`, `6h`, `24h`, `7d`) or `since`/`until`, `q`, `limit`, `cursor` |
| `GET events/{ref}` | One event: summary, timeline, field summaries, envelope, quarantine state. `ref` is an envelope id or a row id |
| `GET facets` | Event types and sources seen, for filter menus |
| `GET stats` | Counts per outcome over a window, in buckets, plus outbox depth, quarantine counts and decision time |
| `GET config` | Sources, policy, delivery and detectors, without secrets, and when they were loaded |
| `GET quarantine` | Quarantine entries by `status`, with counts |
| `POST quarantine/{id}/release` | Release a held event (token only) |
| `POST quarantine/{id}/drop` | Drop a held event (token only) |
| `GET stream` | Server-sent events: one `event` message per history change |

The front end is plain ES modules with no build step, under
[internal/ui/static](../internal/ui/static), about 120 KB in all.

## Adding a page

A page is one JavaScript module that registers itself, and usually one API
route that feeds it.

1. **The API route.** Write a handler on `*Server` in
   `internal/ui/` and add one line to `routes()` in
   [internal/ui/api.go](../internal/ui/api.go):

   ```go
   {"GET", "/deliveries", false, (*Server).deliveries},
   ```

   The third field marks a route that changes state; such routes are only
   registered when an admin token is set. Authentication, the Host check
   and the security headers apply to every route without further work. Add
   a test in `ui_test.go`; `TestTokenRequiredForEveryAPICall` checks the
   new route automatically.

2. **The view.** Create `internal/ui/static/js/views/deliveries.js`:

   ```js
   import { h, mount } from "../lib/dom.js";
   import { api } from "../lib/api.js";
   import { registerView } from "../lib/registry.js";
   import { pageHead, panel, skeletonRows, errorBox, dataTable } from "../lib/components.js";

   registerView({
     id: "deliveries",
     title: "Deliveries",
     icon: "send",          // any icon name from lib/dom.js
     route: "/deliveries",  // ":name" segments become ctx.params.name
     nav: true,             // show in the sidebar
     order: 35,             // position in the sidebar
     key: "d",              // "g" then "d" opens it
     render(ctx) {
       const body = h("div", {}, skeletonRows(5));
       mount(ctx.root, pageHead("Deliveries", "Recent attempts to reach your agent."), panel(null, { flush: true }, body));
       api.get("/deliveries").then((res) => {
         const table = dataTable({
           label: "Deliveries",
           rows: res.items,
           columns: [{ label: "Envelope", cell: (d) => d.envelope_id }],
           onOpen: (d) => ctx.navigate("/events/" + d.envelope_id),
         });
         mount(body, table.el);
       }).catch((e) => mount(body, errorBox(e)));
     },
   });
   ```

3. **Register it.** Add `import "./deliveries.js";` to
   [views/index.js](../internal/ui/static/js/views/index.js). The sidebar,
   router, keyboard shortcut and page title come from the registration.

Build the DOM with `h()` (elements) and plain strings (text nodes); never
assign HTML. `lib/components.js` has the shared pieces (badges, panels,
tables with keyboard navigation, empty states, the confirm dialog, toasts)
and `lib/live.js` delivers stream events: `ctx.onCleanup(live.on("event",
fn))` subscribes for as long as the page is open. Styles go in
`css/app.css` using the existing custom properties, which carry both themes.
`TestStaticFilesAreSafe` checks the rules above and the 200 KB budget.
