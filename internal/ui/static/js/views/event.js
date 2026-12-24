// Event detail: the full story of one event, from receipt to its outcome.

import { h, icon, mount, debounce } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { live } from "../lib/live.js";
import { registerView } from "../lib/registry.js";
import { STATUS, STAGE, ACTION, HIDDEN, modLabel, reason, exact, clock, since, ms, bytes, num } from "../lib/format.js";
import {
  panel, skeletonRows, errorBox, empty, badge, actionBadge, trust, ago, copyButton, jsonView, confirm, toast,
} from "../lib/components.js";

// stageTone picks the colour of a stop on the route.
function stageTone(st) {
  switch (st.stage) {
    case "decided": return (ACTION[st.action] || {}).tone || "dropped";
    case "delivered": return "delivered";
    case "delivery_retry": return "held";
    case "delivery_failed": case "rejected": case "error": return "rejected";
    case "released": return "pending";
    case "dropped": case "expired": return "dropped";
    case "duplicate": return "duplicate";
  }
  return "";
}

function stageText(st, d) {
  switch (st.stage) {
    case "received":
      if (d.status === "rejected" || d.status === "error") return `${d.body_bytes ? bytes(d.body_bytes) + " " : ""}from ${d.remote_ip || "an unknown address"}`;
      return [d.verified === true ? "Signature verified" : d.verified === false ? "Body not signed (unsigned or token source)" : null,
        d.body_bytes ? bytes(d.body_bytes) : null, d.remote_ip ? "from " + d.remote_ip : null].filter(Boolean).join(", ");
    case "decided": {
      const a = ACTION[st.action];
      const by = d.rule === "default" ? "No rule matched, so the default action applied" : `Rule ${d.rule}`;
      return `${by}: ${a ? a.label.toLowerCase() : st.action}${d.reason ? ". " + d.reason : ""}. Decided in ${ms(st.latency_ms)}.`;
    }
    case "delivered": return `Attempt ${st.attempt || 1}${st.http_status ? `, the agent answered HTTP ${st.http_status}` : ""}`;
    case "delivery_retry": return `Attempt ${st.attempt}: ${st.reason || "failed"}. The gate will retry.`;
    case "delivery_failed": return st.reason || "";
    case "rejected": return `HTTP ${st.http_status}: ${st.reason}. Nothing was forwarded or stored.`;
    case "duplicate": return "Already received inside the dedupe window; the sender was told it was accepted and nothing else happened.";
    default: return st.reason || "";
  }
}

function route(d) {
  const stops = [{ stage: "received", at: d.received_at }, ...d.stages.filter((s) => s.stage !== "received")];
  if (d.status === "rejected" || d.status === "duplicate") stops.splice(1); // their single stage is shown on "received"
  const rows = stops.map((st, i) => {
    const prev = i > 0 ? stops[i - 1].at : null;
    let meta = STAGE[st.stage] || { label: st.stage, icon: "events" };
    let tone = stageTone(st);
    if (st.stage === "received" && (d.status === "rejected" || d.status === "duplicate")) {
      meta = { label: d.status === "rejected" ? "Received and rejected" : "Received, duplicate", icon: d.status === "rejected" ? "x" : "copy" };
      tone = d.status;
      st = { ...st, ...d.stages[0], at: d.received_at };
    }
    const text = stageText(st, d);
    return h("li", { class: [i === stops.length - 1 ? "final" : null, tone ? `tone-${tone}` : null].filter(Boolean).join(" ") || null },
      h("span", { class: "stop", "aria-hidden": "true" }, icon(meta.icon, 12)),
      h("div", { class: "what" }, h("b", {}, meta.label), text ? h("p", {}, text) : null),
      h("div", { class: "when", title: exact(st.at) }, clock(st.at, true), prev ? h("span", { class: "delta" }, since(prev, st.at)) : null));
  });
  return h("ol", { class: "route", "aria-label": "What happened, in order" }, rows);
}

function modChips(mods, extra) {
  const list = (mods || []).filter((m) => m.kind !== "unicode_normalized");
  const chips = list.map((m) => h("span", { class: HIDDEN.has(m.kind) ? "chip warn" : "chip", title: m.kind }, modLabel(m.kind, m.count)));
  return h("div", { class: "chips" }, chips, extra);
}

function fieldsPanel(d, env) {
  const stored = d.content_stored && env;
  const fields = stored ? env.untrusted : d.untrusted;
  const redacted = new Set(d.redacted || []);
  if (!fields || !fields.length) {
    return panel("Untrusted content", { hint: "Text written by people" }, h("p", { class: "muted" }, "This event carried no authored text."));
  }
  return panel("Untrusted content", {
    flush: true,
    hint: `${fields.length} ${fields.length === 1 ? "field" : "fields"} written by people, shown after cleaning`,
  },
  stored ? null : h("div", { class: "callout", css: { margin: "12px 16px 4px" } }, icon("lock", 16),
    h("div", { class: "body" }, h("b", {}, "Text is not stored."), h("p", {}, d.status === "expired"
      ? "The event expired in quarantine, so its text was deleted. Field names, authors and what was removed are kept."
      : "ui.store_content is off, so the history keeps field names, authors and what was removed, but not the text."))),
  fields.map((f) => {
    const author = f.author && typeof f.author === "object" ? f.author : { id: f.author, trust: f.trust };
    const isRedacted = f.redacted || redacted.has(f.name);
    const extra = [
      f.truncated ? h("span", { class: "chip" }, "Truncated") : null,
      isRedacted ? h("span", { class: "chip bad" }, "Redacted by policy") : null,
    ];
    return h("div", { class: "field" },
      h("div", { class: "field-head" },
        h("span", { class: "field-name" }, f.name),
        h("span", { class: "field-author" }, "by ", h("b", {}, author.id || "unknown"), trust(author.trust)),
        modChips(f.modifications, extra)),
      stored
        ? (isRedacted ? h("pre", { class: "text-block empty" }, "The policy removed this text before delivery.")
          : f.text ? h("pre", { class: "text-block", tabindex: "0", "aria-label": `Text of ${f.name}` }, f.text)
            : h("pre", { class: "text-block empty" }, "Empty"))
        : null);
  }));
}

function structuralPanel(env) {
  const entries = Object.entries(env.event.structural || {}).sort(([a], [b]) => a.localeCompare(b));
  const mods = env.event.modifications || [];
  return panel("Structural values", { flush: true, hint: "Generated by the provider, not by a person" },
    mods.length ? h("div", { class: "callout tone-held", css: { margin: "12px 16px 4px" } }, icon("alert", 16),
      h("div", { class: "body" }, h("b", {}, "Hidden characters were removed from structural values."),
        h("p", {}, mods.map((m) => `${m.name}: ${modLabel(m.kind, m.count)}`).join("; ")))) : null,
    entries.length ? h("table", { class: "struct" }, h("tbody", {}, entries.map(([k, v]) => h("tr", {},
      h("td", {}, k), h("td", {}, typeof v === "string" ? v : JSON.stringify(v))))))
      : h("p", { class: "panel-body muted" }, "None."));
}

function detectorsPanel(list) {
  if (!list || !list.length) return null;
  return panel("Detectors", { hint: "Signals only, never a guarantee" },
    h("dl", { class: "kv" }, list.map((dr) => [
      h("dt", {}, dr.detector),
      h("dd", {}, dr.error ? h("span", { class: "chip bad", title: dr.error }, "Failed") : h("b", {}, dr.score.toFixed(2)),
        (dr.labels || []).map((l) => h("span", { class: "chip" }, l)),
        dr.error ? h("span", { class: "muted" }, dr.error) : null),
    ])));
}

function decisionPanel(d, env) {
  const p = env ? env.policy : { rule: d.rule, action: d.action, reason: d.reason, redacted: d.redacted };
  if (!d.action) return null;
  return panel("Policy decision", {},
    h("dl", { class: "kv" },
      h("dt", {}, "Action"), h("dd", {}, actionBadge(d.action)),
      h("dt", {}, "Rule"), h("dd", {}, h("a", { href: "#/config" }, h("code", {}, d.rule))),
      h("dt", {}, "Reason"), h("dd", {}, d.reason || h("span", { class: "muted" }, "None given")),
      (p && p.redacted && p.redacted.length) ? [h("dt", {}, "Redacted"), h("dd", {}, p.redacted.map((r) => h("code", {}, r)))] : null,
      (p && p.released) ? [h("dt", {}, "Released"), h("dd", {}, "Yes, by an operator")] : null,
      h("dt", {}, "Hidden content"), h("dd", {}, d.removals ? h("span", { class: "removals" }, icon("eyeOff", 14), `${num(d.removals)} removed`) : "None found")));
}

function requestPanel(d) {
  const short = (x) => (x && x.length > 16 ? x.slice(0, 12) + "…" : x);
  const row = (k, v) => (v === undefined || v === null || v === "" ? null : [h("dt", {}, k), h("dd", {}, v)]);
  return panel("Request", {},
    h("dl", { class: "kv" },
      row("Source", h("a", { href: `#/events?source=${encodeURIComponent(d.source)}` }, d.source)),
      row("Envelope", d.envelope_id ? [h("code", { title: d.envelope_id }, short(d.envelope_id)), copyButton(d.envelope_id, "Copy envelope id")] : null),
      row("Delivery id", d.delivery_id ? [h("code", { title: d.delivery_id }, short(d.delivery_id)), copyButton(d.delivery_id, "Copy delivery id")] : null),
      row("Signature", d.verified === true ? h("span", { class: "chip good" }, icon("check", 12), "Verified") : d.verified === false ? h("span", { class: "chip warn" }, "Not signed") : null),
      row("From", d.remote_ip),
      row("Body", d.body_bytes ? bytes(d.body_bytes) : null),
      row("Content hash", d.content_sha256 ? [h("code", { title: "SHA-256 of the raw body: " + d.content_sha256 }, short(d.content_sha256)), copyButton(d.content_sha256, "Copy hash")] : null),
      row("Sender got", d.http_status ? "HTTP " + d.http_status : null),
      row("Attempts", d.attempts ? num(d.attempts) : null),
      row("Received", h("span", { title: exact(d.received_at) }, ago(d.received_at)))));
}

async function act(kind, d, reload) {
  const releasing = kind === "release";
  const ok = await confirm({
    title: releasing ? "Release this event?" : "Drop this event?",
    body: releasing
      ? "The gate will deliver the envelope to your agent, marked as released by an operator. The agent still sees every field as untrusted."
      : "The event will not be delivered. Its record stays in quarantine for the audit trail.",
    detail: h("div", { class: "chips" }, h("span", { class: "chip" }, d.event_type), h("code", {}, d.envelope_id),
      releasing ? h("span", { class: "chip" }, "to " + ((d.quarantine && d.quarantine.destination) || "default")) : null),
    confirmLabel: releasing ? "Release and deliver" : "Drop event",
    tone: releasing ? "release" : "danger",
  });
  if (!ok) return;
  try {
    await api.post(`/quarantine/${encodeURIComponent(d.envelope_id)}/${kind}`);
    toast(releasing ? "Released. The gate is delivering it now." : "Dropped.");
  } catch (e) {
    toast(e.message, "bad");
  }
  reload();
}

function heldCallout(d, ctx, reload) {
  const q = d.quarantine;
  if (!q || q.status !== "held") return null;
  return h("div", { class: "callout tone-held", role: "status" }, icon("quarantine", 18),
    h("div", { class: "body" }, h("b", {}, "Held in quarantine"), h("p", { title: q.reason }, reason(q.reason) || "Waiting for review."),
      ctx.meta.can_write ? null : h("p", {}, "This UI is read-only. Release it with ", h("code", {}, `gate quarantine release ${d.envelope_id}`), ", or set server.admin_token_env to act from here.")),
    ctx.meta.can_write ? h("div", { class: "actions" },
      h("button", { class: "btn danger", type: "button", onClick: () => act("drop", d, reload) }, icon("drop", 14), "Drop"),
      h("button", { class: "btn release", type: "button", onClick: () => act("release", d, reload) }, icon("release", 14), "Release")) : null);
}

function rejectedCallout(d) {
  if (d.status !== "rejected" && d.status !== "error") return null;
  return h("div", { class: "callout tone-rejected", role: "status" }, icon("x", 18),
    h("div", { class: "body" }, h("b", {}, `Rejected with HTTP ${d.http_status || "error"}`), h("p", {}, d.reason),
      h("p", {}, "Nothing reached your agent. Rejected requests are recorded without their body.")));
}

registerView({
  id: "event",
  parent: "events",
  title: (p) => p.ref,
  icon: "events",
  route: "/events/:ref",
  render(ctx) {
    const ref = ctx.params.ref;
    const box = h("div", {}, h("div", { class: "crumbs" }, h("a", { href: "#/events" }, "Events")), panel(null, {}, skeletonRows(8)));
    mount(ctx.root, box);
    let d;

    async function load() {
      try {
        d = await api.get("/events/" + encodeURIComponent(ref));
      } catch (e) {
        mount(box, h("div", { class: "crumbs" }, h("a", { href: "#/events" }, "Events")),
          e.status === 404 ? h("section", { class: "panel" }, empty({ glyph: "search", title: "This event is not in the history", body: "It may have been pruned by ui.retention or ui.max_events, or the id is wrong. Held events stay listed under Quarantine.", actions: [h("a", { class: "btn", href: "#/events" }, "Back to events")] })) : errorBox(e));
        return;
      }
      let env = null;
      if (d.envelope) env = d.envelope;
      const title = d.event_type || (d.status === "rejected" ? "Rejected request" : d.status === "duplicate" ? "Duplicate delivery" : "Event");
      const st = STATUS[d.status] || {};
      mount(box,
        h("nav", { class: "crumbs", "aria-label": "Breadcrumb" }, h("a", { href: "#/events" }, "Events"), icon("chevron", 12), h("span", { class: "mono" }, d.envelope_id || "request " + d.ref)),
        h("header", { class: "page-head" }, h("div", {},
          h("div", { class: "detail-title" }, h("h1", {}, title), badge(d.status)),
          h("div", { class: "detail-meta" },
            h("span", {}, "From ", h("b", {}, d.source || "unknown")),
            h("span", {}, icon("clock", 14), ago(d.received_at)),
            st.help ? h("span", {}, st.help) : null)),
        null),
        heldCallout(d, ctx, load),
        rejectedCallout(d),
        h("div", { class: "grid grid-main" },
          h("div", { class: "stack" },
            panel("Timeline", { flush: true }, route(d)),
            d.envelope_id ? fieldsPanel(d, env) : null,
            env ? structuralPanel(env) : null,
            detectorsPanel(d.detectors),
            env ? panel("Envelope", { flush: true, hint: "Exactly what your agent receives, signed", actions: copyButton(JSON.stringify(env, null, 2)) }, jsonView(env)) : null),
          h("div", { class: "stack" }, decisionPanel(d, env), requestPanel(d))));
    }
    load();
    const refresh = debounce(load, 400);
    ctx.onCleanup(live.on("event", (e) => { if (e.ref === ref || (d && e.id === d.id)) refresh(); }));
  },
});
