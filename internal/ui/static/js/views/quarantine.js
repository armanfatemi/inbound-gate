// Quarantine: events held for review, with release and drop.

import { h, icon, mount, debounce } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { live } from "../lib/live.js";
import { registerView } from "../lib/registry.js";
import { reason } from "../lib/format.js";
import {
  pageHead, skeletonRows, errorBox, empty, dataTable, badge, trust, removals, ago, segmented, confirm, toast,
} from "../lib/components.js";

const TABS = ["held", "released", "dropped", "expired", "all"];
const LABELS = { held: "Held", released: "Released", dropped: "Dropped", expired: "Expired", all: "All" };

registerView({
  id: "quarantine",
  title: "Quarantine",
  icon: "quarantine",
  route: "/quarantine",
  nav: true,
  order: 30,
  key: "q",
  render(ctx) {
    let tab = TABS.includes(ctx.query.status) ? ctx.query.status : "held";
    let counts = {};
    const head = h("div");
    const notice = h("div");
    const tabsBox = h("div", { class: "filters" });
    const body = h("div", {}, skeletonRows(6));
    mount(ctx.root, head, notice, h("section", { class: "panel" }, tabsBox, h("div", { class: "panel-body flush" }, body)));

    mount(head, pageHead("Quarantine",
      "Events a rule held for review, and envelopes your agent did not accept. Releasing one delivers it, marked as released; the agent still treats its text as untrusted."));
    if (!ctx.meta.can_write) {
      mount(notice, h("div", { class: "callout" }, icon("lock", 16), h("div", { class: "body" },
        h("b", {}, "Read-only."),
        h("p", {}, "This gate has no admin token, so the UI cannot change anything. Release or drop from a terminal with ", h("code", {}, "gate quarantine release <id>"),
          ", or set ", h("code", {}, "server.admin_token_env"), " and sign in to do it here."))));
    }

    const open = (q) => ctx.navigate("/events/" + encodeURIComponent(q.envelope_id));

    async function act(kind, q) {
      const releasing = kind === "release";
      const ok = await confirm({
        title: releasing ? "Release this event?" : "Drop this event?",
        body: releasing
          ? "The gate will deliver the envelope to your agent, marked as released by an operator."
          : "The event will not be delivered. Its record stays here for the audit trail.",
        detail: h("div", { class: "chips" }, h("span", { class: "chip" }, q.event_type), h("code", {}, q.envelope_id), releasing ? h("span", { class: "chip" }, "to " + (q.destination || "default")) : null),
        confirmLabel: releasing ? "Release and deliver" : "Drop event",
        tone: releasing ? "release" : "danger",
      });
      if (!ok) return;
      try {
        await api.post(`/quarantine/${encodeURIComponent(q.envelope_id)}/${kind}`);
        toast(releasing ? "Released. The gate is delivering it now." : "Dropped.");
      } catch (e) {
        toast(e.message, "bad");
      }
      load();
    }

    const columns = [
      { label: tab === "held" ? "Held since" : "Updated", cell: (q) => ago(q.updated_at), class: "muted" },
      { label: "Event", cell: (q) => h("span", {}, h("span", { class: "cell-main" }, q.event_type), h("span", { class: "cell-sub mono" }, q.envelope_id)) },
      { label: "Source", cell: (q) => q.source_id },
      { label: "Author", cell: (q) => q.author ? h("span", {}, h("span", { class: "cell-main" }, q.author), h("span", { class: "cell-sub" }, trust(q.trust)))
        : h("span", { class: "muted" }, q.in_history ? "Unknown" : "Not in history") },
      { label: "Why it is here", cell: (q) => h("span", { class: "clamp", title: q.reason }, reason(q.reason)), class: "wrap" },
      { label: "Hidden content", cell: (q) => q.in_history ? removals(q.removals) : h("span", { class: "muted" }, "None") },
      tab === "held"
        ? { label: "Actions", cell: (q) => ctx.meta.can_write ? h("span", { class: "chips" },
          h("button", { class: "btn small release", type: "button", onClick: () => act("release", q), "aria-label": `Release ${q.envelope_id}` }, "Release"),
          h("button", { class: "btn small danger", type: "button", onClick: () => act("drop", q), "aria-label": `Drop ${q.envelope_id}` }, "Drop"))
          : h("span", { class: "muted" }, "Read-only") }
        : { label: "Status", cell: (q) => badge(q.status === "held" ? "held" : q.status) },
    ];

    function drawTabs() {
      // Columns depend on the tab, so switching tabs redraws the page.
      mount(tabsBox, segmented(TABS.map((t) => ({ value: t, label: LABELS[t], count: t === "all" ? undefined : counts[t] || 0 })), tab,
        (v) => ctx.navigate("/quarantine", v === "held" ? {} : { status: v }), "Quarantine status"));
    }

    async function load() {
      let res;
      try {
        res = await api.get("/quarantine", { status: tab });
      } catch (e) {
        mount(body, errorBox(e));
        return;
      }
      counts = res.counts || {};
      ctx.setCount("quarantine", counts.held || 0);
      drawTabs();
      if (!res.items.length) {
        mount(body, tab === "held"
          ? empty({ glyph: "shieldCheck", title: "Nothing is held", body: "Events that a rule quarantines, or that your agent refuses, wait here for you. The policy's default action is quarantine, so anything no rule matches lands here too." })
          : empty({ glyph: "inbox", title: `No ${LABELS[tab].toLowerCase()} events`, body: tab === "expired" ? "With quarantine.retention set, events held for longer than that are listed here. They are never delivered." : "Released and dropped events are listed here once an operator acts on them." }));
        return;
      }
      const table = dataTable({ label: "Quarantined events", key: (q) => q.envelope_id, rows: res.items, onOpen: open, columns });
      mount(body, table.el);
    }

    drawTabs();
    load();
    const refresh = debounce(load, 500);
    ctx.onCleanup(live.on("event", (e) => { if (["held", "released", "dropped", "expired", "pending", "delivered"].includes(e.status)) refresh(); }));
    ctx.onCleanup(live.on("resync", refresh));
  },
});
