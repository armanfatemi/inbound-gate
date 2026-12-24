// Sources & policy: a read-only view of what the gate accepts and how it
// decides. The API never sends secrets or where they are kept.

import { h, icon, mount } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { registerView } from "../lib/registry.js";
import { num, duration, exact } from "../lib/format.js";
import { pageHead, panel, skeletonRows, errorBox, actionBadge, trust } from "../lib/components.js";

const yes = (b) => (b ? "On" : "Off");

function sourcePanel(src, count) {
  const sig = src.signature;
  const sz = src.sanitize;
  const kv = (rows) => h("dl", { class: "kv" }, rows.filter(Boolean).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
  return h("section", { class: "panel" },
    h("div", { class: "panel-head" },
      h("div", { class: "source-head" },
        h("h2", {}, src.id),
        h("span", { class: "chip" }, { github: "GitHub", gitlab: "GitLab", slack: "Slack", linear: "Linear" }[src.kind] || "Generic"),
        h("span", { class: "endpoint" }, "POST " + src.path),
        src.signed ? h("span", { class: "chip good" }, icon("lock", 12), "Signed")
          : src.token_only ? h("span", { class: "chip warn" }, icon("alert", 12), "Token only: the body is not signed")
            : h("span", { class: "chip bad" }, icon("alert", 12), "Unsigned: anyone who can reach the gate can send events"),
        src.rotating ? h("span", { class: "chip" }, "Secret rotation active") : null),
      h("a", { class: "hint", href: `#/events?source=${encodeURIComponent(src.id)}&window=24h` }, `${num(count || 0)} events in 24 hours`)),
    h("div", { class: "panel-body" }, h("div", { class: "cols" },
      kv([
        sig ? ["Signature", h("span", {}, h("code", {}, sig.header), sig.algorithm ? ` ${sig.algorithm.toUpperCase()}` : "", sig.encoding ? `, ${sig.encoding}` : "",
          sig.scheme && sig.scheme !== "hmac" ? ` (${sig.scheme})` : "")] : ["Signature", "Not checked"],
        sig && sig.timestamp_header ? ["Timestamp", h("span", {}, h("code", {}, sig.timestamp_header), `, within ${sig.tolerance}`)]
          : sig && sig.timestamp_field ? ["Timestamp", h("span", {}, h("code", {}, sig.timestamp_field), ` in the body, within ${sig.tolerance}`)]
          : sig && sig.tolerance ? ["Timestamp", `In the signature header, within ${sig.tolerance}`] : null,
        ["Rate limit", `${num(src.rate_limit.per_second)} per second per address, bursts of ${num(src.rate_limit.burst)}`],
        ["Allowed IPs", src.allow_ips.length ? src.allow_ips.map((ip) => h("code", {}, ip)) : "Any"],
        ["Delivers to", h("code", {}, src.deliver_url)],
        src.kind === "generic" ? ["Unmapped fields", src.unmapped === "drop" ? "Dropped" : "Kept as untrusted, author unknown"] : null,
        src.event_type ? ["Event type from", locator(src.event_type)] : null,
        src.delivery_id ? ["Delivery id from", locator(src.delivery_id)] : null,
      ]),
      kv([
        ["Cleaning", h("span", { class: "chips" },
          chip("HTML", sz.html), chip("Markdown", sz.markdown), chip("Role tokens", sz.role_tokens), chip("Image alt text", sz.strip_image_alt))],
        ["Links", sz.links === "keep" ? "Kept" : sz.links === "defang" ? "Defanged" : "Removed"],
        ["Images", sz.images === "keep" ? "Kept" : "Removed"],
        ["Field limit", `${num(sz.max_field_chars)} characters`],
        ["Keep original body", yes(sz.retain_original) + " for held events"],
        trustRow("Trusted users", src.trusted_users),
        trustRow("Trusted bots", src.trusted_bots),
        trustRow("Trust by workspace", src.team_trust),
        src.agent_users && src.agent_users.length ? ["The agent's own users", src.agent_users.map((id) => h("code", {}, id))] : null,
        src.own_app && src.own_app.length ? ["This agent's ids", src.own_app.map((id) => h("code", {}, id))] : null,
        src.extra_structural && src.extra_structural.length ? ["Extra structural", src.extra_structural.map((p) => h("code", {}, p))] : null,
      ]))),
    src.fields && src.fields.length ? h("div", { class: "table-wrap" }, h("table", { class: "data", "aria-label": `Field mapping for ${src.id}` },
      h("thead", {}, h("tr", {}, ["Path", "Class", "Author", "Trust"].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", {}, src.fields.map((f) => h("tr", {},
        h("td", {}, h("code", {}, f.path)),
        h("td", {}, f.class === "authored" ? h("span", { class: "chip warn" }, "Authored") : h("span", { class: "chip" }, "Structural")),
        h("td", {}, f.author_path ? h("code", {}, f.author_path) : f.author || h("span", { class: "muted" }, "None")),
        h("td", {}, f.trust_path ? h("code", {}, f.trust_path) : f.trust ? trust(f.trust) : h("span", { class: "muted" }, "None"))))))) : null);
}

function trustRow(label, map) {
  if (!map || !Object.keys(map).length) return null;
  return [label, h("span", { class: "chips" }, Object.entries(map).map(([id, t]) => h("span", { class: "chip" }, id, " ", trust(t))))];
}

function chip(label, on) {
  return h("span", { class: on ? "chip good" : "chip" }, on ? icon("check", 12) : icon("x", 12), label);
}

function locator(l) {
  if (l.header) return h("span", {}, "header ", h("code", {}, l.header));
  if (l.path) return h("span", {}, "body path ", h("code", {}, l.path));
  return h("span", {}, "always ", h("code", {}, l.value));
}

function policyPanel(policy) {
  return panel("Policy", { flush: true, hint: "Rules run in order; the first that matches decides" },
    h("ol", { class: "rules" },
      policy.rules.map((r, i) => h("li", {},
        h("span", { class: "idx", "aria-hidden": "true" }, String(i + 1)),
        h("div", {},
          h("div", { class: "name" }, r.name),
          r.reason ? h("div", { class: "reason" }, r.reason) : null,
          h("code", { class: "expr" }, r.when || "true  (always matches)"),
          r.to ? h("div", { class: "reason" }, "Delivers to ", h("code", {}, r.to)) : null,
          r.redact && r.redact.length ? h("div", { class: "reason" }, "Redacts ", r.redact.map((p) => h("code", {}, p + " "))) : null),
        actionBadge(r.action))),
      h("li", { class: "otherwise" },
        h("span", { class: "idx", "aria-hidden": "true" }, icon("chevron", 12)),
        h("div", {}, h("div", { class: "name" }, "Otherwise"), h("div", { class: "reason" }, "No rule matched, or a rule failed to evaluate.")),
        actionBadge(policy.default))));
}

registerView({
  id: "config",
  title: "Sources & policy",
  icon: "sources",
  route: "/config",
  nav: true,
  order: 40,
  key: "s",
  render(ctx) {
    const box = h("div", {}, skeletonRows(10));
    mount(ctx.root, pageHead("Sources & policy", "What this gate accepts, how it cleans text, and the rules that decide. Read-only: change gate.yaml and reload the gate to edit. Secrets are never shown here."), box);

    Promise.all([api.get("/config"), api.get("/stats", { window: "24h" })]).then(([cfg, stats]) => {
      const counts = Object.fromEntries((stats.sources || []).map((s) => [s.source, s.total]));
      const d = cfg.deliver;
      mount(box, h("div", { class: "grid grid-main" },
        h("div", { class: "stack" },
          cfg.sources.map((src) => sourcePanel(src, counts[src.id])),
          policyPanel(cfg.policy)),
        h("div", { class: "stack" },
          panel("Delivery", {}, h("dl", { class: "kv" },
            h("dt", {}, "Agent"), h("dd", {}, h("code", {}, d.url)),
            h("dt", {}, "Timeout"), h("dd", {}, d.timeout),
            h("dt", {}, "Attempts"), h("dd", {}, `${d.max_attempts}, then quarantine`),
            h("dt", {}, "Signing"), h("dd", {}, d.signing_keys > 1 ? "Two secrets (rotation in progress)" : "One secret"))),
          cfg.destinations.length ? panel("Destinations", { hint: "Chosen by policy rules" }, h("dl", { class: "kv" }, cfg.destinations.map((x) => [
            h("dt", {}, x.name),
            h("dd", {}, h("code", {}, x.url), h("span", { class: "muted" }, `${x.timeout}, ${x.own_secret ? "own signing secret" : "signs with the default secret"}`)),
          ]))) : null,
          panel("Quarantine", {}, h("dl", { class: "kv" },
            h("dt", {}, "Held events"), h("dd", {}, cfg.quarantine.retention ? `Expire after ${cfg.quarantine.retention}` : "Kept until someone acts"),
            h("dt", {}, "Alerts"), h("dd", {}, cfg.quarantine.alerts.length
              ? cfg.quarantine.alerts.map((a) => h("span", { class: "chip" }, `${a.name} (${a.format})`)) : "Off"))),
          panel("Detectors", {}, cfg.detectors.length ? h("dl", { class: "kv" }, cfg.detectors.map((x) => [
            h("dt", {}, x.name),
            h("dd", {}, h("span", { class: "chip" }, x.transport), h("code", {}, x.target), h("span", { class: "muted" }, `${x.timeout}, on error ${x.on_error}`)),
          ])) : h("p", { class: "muted" }, "None configured. Detectors are optional plug-ins that score text.")),
          panel("Gate", {}, h("dl", { class: "kv" },
            h("dt", {}, "Config loaded"), h("dd", {}, exact(cfg.loaded_at).slice(0, 19), cfg.sha256 ? h("code", { title: "Start of the file's SHA-256" }, cfg.sha256) : null),
            h("dt", {}, "Webhooks"), h("dd", {}, h("code", {}, cfg.server.listen)),
            h("dt", {}, "Admin"), h("dd", {}, h("code", {}, cfg.server.admin_listen)),
            h("dt", {}, "Body limit"), h("dd", {}, `${num(cfg.server.max_body_bytes)} bytes`),
            h("dt", {}, "Dedupe window"), h("dd", {}, cfg.storage.dedupe_window),
            h("dt", {}, "Admin token"), h("dd", {}, cfg.server.admin_token ? "Set" : "Not set (UI is read-only)"),
            h("dt", {}, "Audit text"), h("dd", {}, cfg.audit.include_content ? "Included" : "Not included"))),
          panel("This UI", {}, h("dl", { class: "kv" },
            h("dt", {}, "History"), h("dd", {}, `${duration(ctx.meta.retention_seconds)}, at most ${num(cfg.ui.max_events)} events`),
            h("dt", {}, "Event text"), h("dd", {}, cfg.ui.store_content ? "Stored, shown in event details" : "Not stored, metadata only"))))));
    }).catch((e) => mount(box, errorBox(e)));
  },
});
