// Overview: what came in over a window and what happened to it.

import { h, mount, debounce } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { live } from "../lib/live.js";
import { registerView } from "../lib/registry.js";
import { num, pct, ms } from "../lib/format.js";
import { stackedBars, legend } from "../lib/chart.js";
import {
  pageHead, panel, segmented, skeletonRows, skeletonBlock, errorBox, empty, firstEventSteps,
  dataTable, badge, decision, ago, swatch,
} from "../lib/components.js";

// SERIES group statuses into the outcomes the chart stacks.
export const SERIES = [
  { key: "delivered", label: "Delivered", tone: "delivered", statuses: ["delivered"] },
  { key: "inflight", label: "Queued or retrying", tone: "pending", statuses: ["pending", "retrying", "released"] },
  { key: "held", label: "Held", tone: "held", statuses: ["held"] },
  { key: "dropped", label: "Dropped", tone: "dropped", statuses: ["dropped", "expired"] },
  { key: "rejected", label: "Rejected", tone: "rejected", statuses: ["rejected", "error"] },
  { key: "duplicate", label: "Duplicate", tone: "duplicate", statuses: ["duplicate"] },
];

const WINDOWS = [
  { value: "1h", label: "1h" }, { value: "6h", label: "6h" }, { value: "24h", label: "24h" }, { value: "7d", label: "7d" },
];
const WINDOW_WORDS = { "1h": "the last hour", "6h": "the last 6 hours", "24h": "the last 24 hours", "7d": "the last 7 days" };

// defaultWindow is the shortest window that covers the whole history, so a
// new gate does not open on a 24-hour chart with one bar at the end.
function defaultWindow(meta) {
  const age = meta.oldest_event_at ? Date.now() - new Date(meta.oldest_event_at).getTime() : 0;
  return age < 36e5 ? "1h" : age < 6 * 36e5 ? "6h" : "24h";
}

function seriesTotals(totals) {
  const out = {};
  for (const sr of SERIES) out[sr.key] = sr.statuses.reduce((a, st) => a + (totals[st] || 0), 0);
  return out;
}

function stat({ label, tone, value, note, href }) {
  return h(href ? "a" : "div", { class: "stat", href: href || null },
    h("div", { class: "stat-label" }, tone === "received" ? h("span", { class: "swatch received", "aria-hidden": "true" }) : swatch(tone), label),
    h("div", { class: "stat-value" }, num(value)),
    h("div", { class: "stat-note" }, note || " "));
}

registerView({
  id: "overview",
  title: "Overview",
  icon: "overview",
  route: "/",
  nav: true,
  order: 10,
  key: "o",
  render(ctx) {
    let win = WINDOWS.some((w) => w.value === ctx.query.window) ? ctx.query.window : defaultWindow(ctx.meta);
    const head = h("div");
    const strip = h("div", { class: "stats", "aria-busy": "true" }, SERIES.map(() => h("div", { class: "stat" }, h("span", { class: "skeleton", css: { width: "60%" } }), h("span", { class: "skeleton", css: { width: "40%", height: "28px", "margin-top": "10px" } }))));
    const chartBody = h("div", {}, skeletonBlock());
    const side = h("div", { class: "stack" }, panel("Delivery", {}, skeletonRows(3)), panel("Sources", {}, skeletonRows(3)));
    const latestBody = h("div", {}, skeletonRows(5));
    const legendSlot = h("span", { class: "hint" });
    const layout = h("div", {},
      strip,
      h("div", { class: "grid grid-main" },
        h("div", { class: "stack" },
          h("section", { class: "panel" },
            h("div", { class: "panel-head" }, h("h2", {}, "Outcomes"), legendSlot),
            h("div", { class: "panel-body" }, chartBody)),
          h("section", { class: "panel" },
            h("div", { class: "panel-head" }, h("h2", {}, "Latest events"), h("a", { href: "#/events", class: "hint" }, "View all events")),
            h("div", { class: "panel-body flush" }, latestBody))),
        side));
    const body = h("div", {}, layout);
    mount(ctx.root, head, body);

    let stopChart = null;
    ctx.onCleanup(() => stopChart && stopChart());

    const drawHead = () => mount(head, pageHead("Overview", `What the gate received in ${WINDOW_WORDS[win]} and what happened to it.`,
      segmented(WINDOWS, win, (v) => { win = v; ctx.setQuery({ window: v }); drawHead(); load(); }, "Time window")));
    drawHead();

    async function load() {
      let stats, latest;
      try {
        [stats, latest] = await Promise.all([api.get("/stats", { window: win }), api.get("/events", { limit: 8 })]);
      } catch (e) {
        mount(body, errorBox(e));
        return;
      }
      if (!latest.events.length) {
        mount(body, h("section", { class: "panel" }, empty({
          glyph: "inbox",
          title: "No events yet",
          body: "Once a webhook reaches the gate you will see here what it decided and whether your agent received it.",
          children: firstEventSteps(ctx.meta),
        })));
        return;
      }
      if (!layout.isConnected) mount(body, layout);
      const t = stats.totals;
      const st = seriesTotals(t);
      const rec = stats.received;
      strip.removeAttribute("aria-busy");
      mount(strip,
        stat({ label: "Received", tone: "received", value: rec, note: "Accepted and decided" }),
        stat({ label: "Delivered", tone: "delivered", value: t.delivered || 0, note: rec ? `${pct(t.delivered || 0, rec)} of received` : "", href: "#/events?status=delivered" }),
        stat({ label: "Held", tone: "held", value: t.held || 0, note: `${num((stats.quarantine && stats.quarantine.held) || 0)} in quarantine now`, href: "#/quarantine" }),
        stat({ label: "Dropped", tone: "dropped", value: t.dropped || 0, note: t.expired ? `And ${num(t.expired)} expired in quarantine` : "By policy or an operator", href: "#/events?status=dropped" }),
        stat({ label: "Rejected", tone: "rejected", value: st.rejected, note: "Failed a check", href: "#/events?status=rejected" }),
        stat({ label: "Duplicates", tone: "duplicate", value: t.duplicate || 0, note: "Replays and retries ignored", href: "#/events?status=duplicate" }));

      if (stopChart) stopChart();
      mount(legendSlot, legend(SERIES.filter((sr) => st[sr.key] > 0), st));
      stopChart = stackedBars(chartBody, { buckets: stats.buckets, series: SERIES, bucketSeconds: stats.bucket_seconds });

      const held = (stats.quarantine && stats.quarantine.held) || 0;
      const sources = stats.sources.filter((x) => x.total > 0);
      mount(side,
        h("section", { class: "panel" },
          h("div", { class: "panel-head" }, h("h2", {}, "Delivery"), h("span", { class: "hint" }, "Now")),
          h("div", { class: "queue" },
            h("div", {}, h("div", { class: "lbl" }, "Waiting to deliver"), h("div", { class: "big-number" }, num(stats.outbox_depth)), h("div", { class: "muted" }, stats.outbox_depth ? "In the outbox" : "Outbox is empty")),
            h("div", {}, h("div", { class: "lbl" }, "Held for review"), h("div", { class: "big-number" }, num(held)), held ? h("a", { href: "#/quarantine" }, "Review held events") : h("div", { class: "muted" }, "Nothing held"))),
          h("div", { class: "queue-foot", title: "Time from receiving a webhook to answering the sender" },
            h("span", {}, "Decision time p50 ", h("b", {}, ms(stats.latency_p50_ms))),
            h("span", {}, "p95 ", h("b", {}, ms(stats.latency_p95_ms))))),
        panel("Sources", { hint: WINDOW_WORDS[win] },
          sources.length ? h("div", { class: "src-list" }, sources.map((src) => h("div", { class: "src-row" },
            h("div", { class: "top" }, h("a", { href: `#/events?source=${encodeURIComponent(src.source)}` }, h("b", {}, src.source)), h("span", { class: "muted" }, num(src.total) + (src.total === 1 ? " event" : " events"))),
            h("div", { class: "bar-track", role: "img", "aria-label": SERIES.map((sr) => `${sr.label} ${sr.statuses.reduce((a, x) => a + (src.counts[x] || 0), 0)}`).join(", ") },
              SERIES.map((sr) => {
                const v = sr.statuses.reduce((a, x) => a + (src.counts[x] || 0), 0);
                return v ? h("i", { class: `tone-${sr.tone}`, css: { "flex-grow": String(v) }, title: `${sr.label}: ${v}` }) : null;
              })))))
            : h("p", { class: "muted" }, "No events in this window.")));

      const table = dataTable({
        label: "Latest events",
        key: (e) => e.ref,
        rows: latest.events,
        onOpen: (e) => ctx.navigate("/events/" + encodeURIComponent(e.ref)),
        columns: [
          { label: "Received", cell: (e) => ago(e.received_at), class: "muted" },
          { label: "Source", cell: (e) => e.source },
          { label: "Event", cell: (e) => h("span", { class: "cell-main" }, e.event_type || (e.status === "rejected" ? "Rejected request" : "Unknown")) },
          { label: "Decision", cell: (e) => decision(e.action, e.rule) },
          { label: "Status", cell: (e) => badge(e.status) },
        ],
      });
      mount(latestBody, table.el);
    }

    load();
    const refresh = debounce(load, 1200);
    ctx.onCleanup(live.on("event", refresh));
    ctx.onCleanup(live.on("resync", refresh));
    const timer = setInterval(load, 60000);
    ctx.onCleanup(() => clearInterval(timer));
  },
});
