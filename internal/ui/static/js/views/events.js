// Events: every request the gate saw, newest first, updating live.

import { h, icon, mount, debounce } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { live } from "../lib/live.js";
import { registerView } from "../lib/registry.js";
import { STATUS, ACTION } from "../lib/format.js";
import {
  pageHead, skeletonRows, errorBox, empty, firstEventSteps, dataTable, badge, decision, trust, removals, ago, kbd,
} from "../lib/components.js";

const WINDOWS = { "": "Any time", "1h": "Last hour", "6h": "Last 6 hours", "24h": "Last 24 hours", "7d": "Last 7 days" };
const WINDOW_MS = { "1h": 36e5, "6h": 6 * 36e5, "24h": 24 * 36e5, "7d": 7 * 24 * 36e5 };
const KEYS = ["q", "source", "type", "action", "status", "window"];

function select(label, value, options, onChange) {
  return h("select", {
    class: value ? "select active" : "select", "aria-label": label,
    onChange: (e) => onChange(e.target.value),
  }, options.map(([v, text]) => h("option", { value: v, selected: v === value }, text)));
}

// matches reports whether a live update belongs in the filtered list.
function matches(e, f) {
  if (f.source && e.source !== f.source) return false;
  if (f.type && e.event_type !== f.type) return false;
  if (f.action && e.action !== f.action) return false;
  if (f.status && !f.status.split(",").includes(e.status)) return false;
  if (f.window && Date.now() - new Date(e.received_at).getTime() > WINDOW_MS[f.window]) return false;
  if (f.q) {
    const q = f.q.toLowerCase();
    if (![e.envelope_id, e.delivery_id, e.author].some((x) => x && x.toLowerCase().includes(q))) return false;
  }
  return true;
}

export const eventColumns = [
  { label: "Received", cell: (e) => ago(e.received_at), class: "muted" },
  { label: "Source", cell: (e) => e.source },
  {
    label: "Event", cell: (e) => h("span", {},
      h("span", { class: "cell-main" }, e.event_type || (e.status === "rejected" ? "Rejected request" : e.status === "duplicate" ? "Duplicate delivery" : "Unknown")),
      h("span", { class: "cell-sub mono" }, e.envelope_id || e.reason || "")),
  },
  { label: "Author", cell: (e) => e.author ? h("span", {}, h("span", { class: "cell-main" }, e.author), h("span", { class: "cell-sub" }, trust(e.trust))) : h("span", { class: "muted" }, "None") },
  { label: "Decision", cell: (e) => decision(e.action, e.rule) },
  { label: "Status", cell: (e) => badge(e.status) },
  { label: "Hidden content", cell: (e) => e.envelope_id ? removals(e.removals) : h("span", { class: "muted" }, "None") },
];

registerView({
  id: "events",
  title: "Events",
  icon: "events",
  route: "/events",
  nav: true,
  order: 20,
  key: "e",
  render(ctx) {
    const f = {};
    for (const k of KEYS) f[k] = ctx.query[k] || "";
    let paused = false;
    let next = "";
    let facets = { sources: [], event_types: [] };
    const queued = [];

    const head = h("div");
    const filterBar = h("div", { class: "filters", role: "search" });
    const tableBox = h("div", {}, skeletonRows(10));
    const foot = h("div");
    const panelEl = h("section", { class: "panel" }, filterBar, h("div", { class: "panel-body flush" }, tableBox, foot));
    mount(ctx.root, head, panelEl);

    const opener = (e) => ctx.navigate("/events/" + encodeURIComponent(e.ref));
    const table = dataTable({ label: "Events", key: (e) => e.ref, onOpen: opener, columns: eventColumns });

    const apply = () => {
      ctx.setQuery(Object.fromEntries(KEYS.filter((k) => f[k]).map((k) => [k, f[k]])));
      drawFilters();
      load();
    };
    const setF = (k, v) => { f[k] = v; apply(); };

    const drawHead = () => {
      const pauseBtn = h("button", {
        class: "btn", type: "button", "aria-pressed": String(paused),
        onClick: () => {
          paused = !paused;
          if (!paused) { for (const e of queued.splice(0).reverse()) table.upsert(e); }
          drawHead();
        },
      }, icon(paused ? "play" : "pause", 14), paused ? `Resume${queued.length ? ` (${queued.length} new)` : ""}` : "Pause live updates");
      mount(head, pageHead("Events", "Every request the gate received, what the policy decided and whether your agent got it. Select a row for the full story.", pauseBtn));
    };

    const search = h("input", {
      class: "input", type: "search", placeholder: "Search envelope id, delivery id or author", value: f.q,
      "aria-label": "Search events", dataset: { search: "" }, autocomplete: "off", spellcheck: "false",
      onInput: debounce((e) => setF("q", e.target.value.trim()), 300),
      onKeydown: (e) => { if (e.key === "ArrowDown") { table.focus(); e.preventDefault(); } },
    });

    const hint = kbd("/");
    const selects = h("div", { class: "filters-rest" });
    mount(filterBar, h("div", { class: "search" }, icon("search", 15), search, hint), selects);
    search.addEventListener("input", () => { hint.hidden = !!search.value; });
    hint.hidden = !!f.q;

    function drawFilters() {
      const active = KEYS.some((k) => f[k]);
      hint.hidden = !!f.q;
      mount(selects,
        select("Source", f.source, [["", "All sources"], ...facets.sources.map((x) => [x, x])], (v) => setF("source", v)),
        select("Event type", f.type, [["", "All event types"], ...facets.event_types.map((x) => [x, x])], (v) => setF("type", v)),
        select("Decision", f.action, [["", "Any decision"], ...Object.entries(ACTION).map(([k, a]) => [k, a.label])], (v) => setF("action", v)),
        select("Status", f.status, [["", "Any status"], ...Object.entries(STATUS).map(([k, st]) => [k, st.label])], (v) => setF("status", v)),
        select("Time", f.window, Object.entries(WINDOWS), (v) => setF("window", v)),
        active ? h("button", { class: "btn ghost", type: "button", onClick: () => { for (const k of KEYS) f[k] = ""; search.value = ""; apply(); } }, icon("x", 14), "Clear filters") : null);
    }

    async function load(more) {
      const params = { q: f.q, source: f.source, type: f.type, action: f.action, status: f.status, window: f.window, limit: 50 };
      if (more) params.cursor = next;
      let page;
      try {
        page = await api.get("/events", params);
      } catch (e) {
        mount(tableBox, errorBox(e));
        return;
      }
      next = page.next || "";
      if (more) table.append(page.events);
      else table.setRows(page.events);
      if (!table.rows().length) {
        const filtered = KEYS.some((k) => f[k]);
        mount(tableBox, filtered
          ? empty({ glyph: "search", title: "No events match these filters", body: "Try a wider time range or clear the filters.", actions: [h("button", { class: "btn", type: "button", onClick: () => { for (const k of KEYS) f[k] = ""; search.value = ""; apply(); } }, "Clear filters")] })
          : empty({ glyph: "inbox", title: "No events yet", body: "Events show up here the moment the gate receives them.", children: firstEventSteps(ctx.meta) }));
      } else if (!table.el.isConnected) {
        mount(tableBox, table.el);
      }
      mount(foot, next ? h("div", { class: "table-foot" }, h("button", { class: "btn", type: "button", onClick: () => load(true) }, "Load older events")) : null);
    }

    drawHead();
    drawFilters();
    load();
    api.get("/facets").then((x) => { facets = x; drawFilters(); }).catch(() => {});

    ctx.onCleanup(live.on("event", (e) => {
      const known = table.rows().some((r) => r.ref === e.ref);
      if (!known && !matches(e, f)) return;
      if (paused && !known) {
        queued.push(e);
        drawHead();
        return;
      }
      table.upsert(e);
      if (!table.el.isConnected) mount(tableBox, table.el);
      if (e.event_type && !facets.event_types.includes(e.event_type)) {
        facets.event_types = [...facets.event_types, e.event_type].sort();
        drawFilters();
      }
    }));
    ctx.onCleanup(live.on("resync", () => load()));
  },
});
