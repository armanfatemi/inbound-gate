// The component kit every page builds from. Each function returns a DOM
// node; none of them parse HTML.

import { h, icon, mount } from "./dom.js";
import { STATUS, ACTION, TRUST, relative, exact, num } from "./format.js";

// ---- Small pieces ----

export function badge(status) {
  const st = STATUS[status] || { label: status || "Unknown", tone: "dropped" };
  return h("span", { class: `badge tone-${st.tone}`, title: st.help }, st.label);
}

export function actionBadge(action) {
  const a = ACTION[action];
  if (!a) return h("span", { class: "muted" }, "None");
  return h("span", { class: `badge plain tone-${a.tone}` }, a.label);
}

// decision shows the policy action and the rule that chose it.
export function decision(action, rule) {
  const a = ACTION[action];
  if (!a) return h("span", { class: "muted" }, "No decision");
  return h("span", { class: "action" }, h("b", {}, a.label), rule ? h("span", { title: "Rule " + rule }, rule) : null);
}

// trust shows a level as a six-step meter plus its name.
export function trust(level) {
  if (!level) return h("span", { class: "muted" }, "None");
  const rank = Math.max(0, TRUST.indexOf(level));
  const band = rank <= 1 ? "low" : rank <= 2 ? "mid" : "high";
  return h("span", { class: "trust", title: `Trust ${rank + 1} of 6: ${level}` },
    h("span", { class: `meter ${band}`, "aria-hidden": "true" }, TRUST.map((_, i) => h("i", { class: i <= rank ? "on" : null }))),
    level);
}

export function removals(n) {
  if (!n) return h("span", { class: "removals none", title: "Nothing hidden was removed" }, "None");
  return h("span", { class: "removals", title: `${n} pieces of hidden content removed` }, icon("eyeOff", 14), num(n));
}

export function swatch(tone) {
  return h("span", { class: `swatch tone-${tone}`, "aria-hidden": "true" });
}

// ago is a relative time that keeps itself current, with the exact time
// on hover.
export function ago(t) {
  return h("time", { class: "js-ago", datetime: t, title: exact(t), dataset: { t } }, relative(t));
}

setInterval(() => {
  const now = Date.now();
  for (const el of document.querySelectorAll("time.js-ago")) el.textContent = relative(el.dataset.t, now);
}, 15000);

export function copyButton(text, label = "Copy") {
  const btn = h("button", {
    class: "btn small ghost", type: "button", title: label, "aria-label": label,
    onClick: async () => {
      try {
        await navigator.clipboard.writeText(text);
        mount(btn, icon("check", 14), "Copied");
      } catch {
        mount(btn, icon("x", 14), "Copy failed");
      }
      setTimeout(() => mount(btn, icon("copy", 14), label === "Copy" ? "Copy" : null), 1400);
    },
  }, icon("copy", 14), label === "Copy" ? "Copy" : null);
  return btn;
}

export function kbd(k) {
  return h("kbd", {}, k);
}

// ---- Layout ----

export function pageHead(title, sub, ...tools) {
  return h("header", { class: "page-head" },
    h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null),
    tools.length ? h("div", { class: "tools" }, tools) : null);
}

export function panel(title, opts, ...body) {
  const { hint, actions, flush, id } = opts || {};
  return h("section", { class: "panel", "aria-labelledby": id || null },
    title ? h("div", { class: "panel-head" }, h("h2", { id: id || null }, title), hint ? h("span", { class: "hint" }, hint) : null, actions || null) : null,
    h("div", { class: flush ? "panel-body flush" : "panel-body" }, body));
}

export function segmented(options, value, onChange, label) {
  return h("div", { class: "segmented", role: "group", "aria-label": label },
    options.map((o) => h("button", {
      type: "button", "aria-pressed": String(o.value === value),
      onClick: () => onChange(o.value),
    }, o.label, o.count !== undefined ? h("span", { class: "n" }, num(o.count)) : null)));
}

// ---- States ----

export function skeletonRows(n = 6) {
  return h("div", { class: "skeleton-rows", "aria-busy": "true", "aria-label": "Loading" },
    Array.from({ length: n }, (_, i) => h("span", { class: "skeleton", css: { width: `${92 - ((i * 17) % 40)}%` } })));
}

export function skeletonBlock() {
  return h("div", { class: "panel-body" }, h("span", { class: "skeleton block", "aria-busy": "true", "aria-label": "Loading" }));
}

export function errorBox(err) {
  return h("div", { class: "panel-body" }, h("div", { class: "error-box", role: "alert" }, err && err.message ? err.message : String(err)));
}

export function empty({ glyph = "inbox", title, body, children, actions }) {
  return h("div", { class: "empty" },
    h("span", { class: "glyph" }, icon(glyph, 22)),
    h("h3", {}, title),
    body ? h("p", {}, body) : null,
    children || null,
    actions ? h("div", { class: "actions" }, actions) : null);
}

export function command(text) {
  return h("div", { class: "cmd" }, h("code", {}, text), copyButton(text, "Copy command"));
}

// firstEventSteps tells a new operator how to get an event into the gate,
// using this gate's own source ids and config path.
export function firstEventSteps(meta) {
  const cfg = meta.config_path || "gate.yaml";
  const src = (meta.sources || [])[0] || { id: "github", kind: "github" };
  const listen = meta.listen && meta.listen.startsWith(":") ? "localhost" + meta.listen : meta.listen || "localhost:8080";
  const send = src.kind === "github"
    ? `gate send --config ${cfg} --source ${src.id} --event issues \\\n  --payload examples/github-issue-agent/payloads/issue-from-outsider.json`
    : `gate send --config ${cfg} --source ${src.id} --payload payload.json`;
  return h("div", { class: "steps" },
    h("div", {}, h("div", { class: "step-label" }, "Point your webhook sender at this gate:"), command(`http://${listen}/in/${src.id}`)),
    h("div", {}, h("div", { class: "step-label" }, "Or sign and send a sample payload from a terminal:"), command(send)),
    h("div", { class: "step-label" }, "New events appear here as they arrive; you do not need to reload."));
}

// ---- JSON viewer ----

// jsonView renders a value as a collapsible tree. Strings are text nodes.
export function jsonView(value) {
  return h("div", { class: "json", role: "tree" }, jsonNode(value, null, 0, true));
}

function scalar(v) {
  if (v === null) return h("span", { class: "b" }, "null");
  switch (typeof v) {
    case "string": return h("span", { class: "s" }, JSON.stringify(v));
    case "number": return h("span", { class: "n" }, String(v));
    case "boolean": return h("span", { class: "b" }, String(v));
  }
  return h("span", {}, String(v));
}

function jsonNode(v, key, depth, last) {
  const keyEl = key === null ? null : [h("span", { class: "k" }, JSON.stringify(key)), h("span", { class: "p" }, ": ")];
  const comma = last ? null : h("span", { class: "p" }, ",");
  if (v === null || typeof v !== "object") return h("div", { class: "row" }, keyEl, scalar(v), comma);
  const isArr = Array.isArray(v);
  const entries = isArr ? v.map((x, i) => [i, x]) : Object.entries(v);
  const [open, close] = isArr ? ["[", "]"] : ["{", "}"];
  if (!entries.length) return h("div", { class: "row" }, keyEl, h("span", { class: "p" }, open + close), comma);
  return h("details", { open: depth < 3 },
    h("summary", {}, keyEl, h("span", { class: "p" }, open),
      h("span", { class: "closer p" }, ` ${entries.length} ${isArr ? "items" : "keys"} ${close}`), comma),
    entries.map(([k, x], i) => jsonNode(x, isArr ? null : k, depth + 1, i === entries.length - 1)),
    h("div", { class: "p" }, close, comma));
}

// ---- Dialog and toasts ----

// confirm asks inside the page (never window.confirm) and resolves to
// true when the operator confirms.
export function confirm({ title, body, detail, confirmLabel, tone }) {
  return new Promise((resolve) => {
    let result = false;
    const ok = h("button", { class: `btn ${tone === "danger" ? "danger solid" : "release"}`, type: "button", onClick: () => { result = true; dlg.close(); } }, confirmLabel);
    const dlg = h("dialog", { class: "confirm", "aria-labelledby": "dlg-title" },
      h("div", { class: "d-body" }, h("h2", { id: "dlg-title" }, title), h("p", {}, body), detail ? h("div", { class: "d-id" }, detail) : null),
      h("div", { class: "d-foot" },
        h("button", { class: "btn", type: "button", onClick: () => dlg.close() }, "Cancel"), ok));
    dlg.addEventListener("close", () => { dlg.remove(); resolve(result); });
    document.body.append(dlg);
    dlg.showModal();
    ok.focus();
  });
}

let toastBox;
export function toast(message, tone) {
  if (!toastBox) {
    toastBox = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
    document.body.append(toastBox);
  }
  const el = h("div", { class: `toast ${tone || ""}` }, icon(tone === "bad" ? "alert" : "check", 16), message);
  toastBox.append(el);
  setTimeout(() => el.remove(), 4000);
}

// ---- Data table ----

// dataTable renders rows with keyboard navigation: j/k or arrows move,
// Enter opens. columns: [{label, cell(row), class, num}]. It returns
// {el, setRows, prepend, update, focus}.
export function dataTable({ columns, rows, onOpen, key, label, freshKeys }) {
  const tbody = h("tbody");
  const table = h("table", { class: "data", "aria-label": label },
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { scope: "col", class: c.num ? "num" : null }, c.label)))),
    tbody);
  let data = [];
  let sel = -1;

  const rowEl = (r) => {
    const tr = h("tr", {
      class: onOpen ? "clickable" : null, tabindex: "-1", dataset: { key: key(r) },
      onClick: (e) => { if (!e.target.closest("button, a")) onOpen && onOpen(r); },
    }, columns.map((c) => h("td", { class: [c.class, c.num ? "num" : null].filter(Boolean).join(" ") || null }, c.cell(r))));
    return tr;
  };
  const select = (i, focus) => {
    const trs = tbody.children;
    if (!trs.length) return;
    i = Math.max(0, Math.min(trs.length - 1, i));
    if (sel >= 0 && trs[sel]) { trs[sel].setAttribute("aria-selected", "false"); trs[sel].tabIndex = -1; }
    sel = i;
    trs[i].setAttribute("aria-selected", "true");
    trs[i].tabIndex = 0;
    if (focus) trs[i].focus({ preventScroll: false });
    trs[i].scrollIntoView({ block: "nearest" });
  };
  table.addEventListener("keydown", (e) => {
    if (e.target.closest("input, select, button, a")) return;
    if (e.key === "j" || e.key === "ArrowDown") { select(sel + 1, true); e.preventDefault(); }
    else if (e.key === "k" || e.key === "ArrowUp") { select(sel - 1, true); e.preventDefault(); }
    else if (e.key === "Enter" && sel >= 0 && onOpen) { onOpen(data[sel]); e.preventDefault(); }
  });
  table.addEventListener("focusin", (e) => {
    const tr = e.target.closest("tbody tr");
    if (tr) {
      const i = Array.prototype.indexOf.call(tbody.children, tr);
      if (i !== sel) select(i, false);
    }
  });

  const api = {
    el: h("div", { class: "table-wrap" }, table),
    rows: () => data,
    setRows(rs) {
      data = rs.slice();
      sel = -1;
      mount(tbody, data.map(rowEl));
      if (tbody.firstChild) tbody.firstChild.tabIndex = 0;
    },
    append(rs) {
      for (const r of rs) { data.push(r); tbody.append(rowEl(r)); }
    },
    // upsert puts r first if new, or redraws it in place.
    upsert(r, { prependIfNew = true } = {}) {
      const k = key(r);
      const i = data.findIndex((x) => key(x) === k);
      const tr = rowEl(r);
      if (i >= 0) {
        data[i] = r;
        const old = tbody.children[i];
        if (i === sel) { tr.setAttribute("aria-selected", "true"); tr.tabIndex = 0; }
        old.replaceWith(tr);
      } else if (prependIfNew) {
        data.unshift(r);
        tbody.prepend(tr);
        tr.classList.add("fresh");
        if (sel >= 0) sel++;
      }
      return i < 0;
    },
    remove(k) {
      const i = data.findIndex((x) => key(x) === k);
      if (i < 0) return;
      data.splice(i, 1);
      tbody.children[i].remove();
      if (sel >= i) sel--;
    },
    focus() { select(sel < 0 ? 0 : sel, true); },
  };
  api.setRows(rows || []);
  if (freshKeys) for (const tr of tbody.children) if (freshKeys.has(tr.dataset.key)) tr.classList.add("fresh");
  return api;
}
