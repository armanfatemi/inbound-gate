// Entry point: checks access, draws the shell, and routes between views.

import { h, icon, mount } from "./lib/dom.js";
import { api, ApiError } from "./lib/api.js";
import { live } from "./lib/live.js";
import { navViews, match } from "./lib/registry.js";
import "./views/index.js";

const app = document.getElementById("app");
let meta = null;
let current = null; // {cleanups: []}
const counts = {};
const countEls = {};

// ---- Theme ----

const THEMES = ["system", "light", "dark"];
function theme() {
  return document.documentElement.dataset.theme || "system";
}
function setTheme(t) {
  if (t === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
  try {
    if (t === "system") localStorage.removeItem("gate.theme");
    else localStorage.setItem("gate.theme", t);
  } catch { /* ignore */ }
}
function themeButton() {
  const label = () => `Theme: ${theme()} (click to change)`;
  const btn = h("button", { class: "btn icon small ghost", type: "button", title: label(), "aria-label": label() }, icon(theme(), 15));
  btn.addEventListener("click", () => {
    setTheme(THEMES[(THEMES.indexOf(theme()) + 1) % THEMES.length]);
    mount(btn, icon(theme(), 15));
    btn.title = label();
    btn.setAttribute("aria-label", label());
  });
  return btn;
}

// ---- Brand ----

function brand() {
  return h("a", { class: "brand", href: "#/", "aria-label": "Inbound Gate overview" },
    h("span", { class: "brand-mark" }, icon("gate", 26)),
    h("span", { class: "brand-text" }, h("div", { class: "brand-name" }, "Inbound Gate"), h("div", { class: "brand-sub" }, "Webhook gate for agents")));
}

// ---- Sign in ----

function signIn(message) {
  live.stop();
  const input = h("input", { class: "input", id: "token", type: "password", autocomplete: "current-password", required: true, spellcheck: "false" });
  const err = h("div", { class: "err", role: "alert" }, message || "");
  const form = h("form", {
    onSubmit: async (e) => {
      e.preventDefault();
      api.setToken(input.value.trim());
      try {
        await boot();
      } catch (ex) {
        api.clearToken();
        err.textContent = ex.status === 401 ? "That token was not accepted. Check the value of the variable named in server.admin_token_env." : ex.message;
      }
    },
  },
  // A fixed, hidden user name lets password managers file the token.
  h("input", { type: "text", name: "username", autocomplete: "username", value: "gate admin", hidden: true, "aria-hidden": "true", tabindex: "-1" }),
  h("label", { for: "token" }, "Admin token"), input, err,
  h("button", { class: "btn primary", type: "submit" }, icon("lock", 15), "Sign in"));
  mount(app, h("main", { class: "signin" }, h("div", { class: "card" },
    brand(),
    h("h1", {}, "Sign in to this gate"),
    h("p", {}, "This gate has an admin token. Enter it to see events and act on held ones."),
    form,
    h("p", { class: "note" }, "The token stays in this browser tab only and is sent as a header on each request. Closing the tab signs you out."))));
  input.focus();
}

// ---- Shell ----

function shell() {
  const nav = h("nav", { class: "nav", "aria-label": "Pages" }, navViews().map((v) => {
    countEls[v.id] = h("span", { class: "count", "aria-label": "" });
    return h("a", { href: "#" + v.route, dataset: { view: v.id }, title: v.title }, icon(v.icon, 17), h("span", { class: "label" }, v.title), countEls[v.id]);
  }));
  const liveEl = h("span", { class: "live", dataset: { state: live.state() } }, h("span", { class: "label" }, liveLabel(live.state())));
  live.on("status", (st) => {
    liveEl.dataset.state = st;
    mount(liveEl, h("span", { class: "label" }, liveLabel(st)));
    liveEl.title = liveLabel(st);
  });
  const access = meta.auth === "token"
    ? h("button", { class: "btn small ghost", type: "button", title: "Sign out", onClick: () => { api.clearToken(); signIn(); } }, icon("logout", 14), h("span", { class: "label" }, "Sign out"))
    : h("span", { class: "label", title: "No admin token is set, so this UI cannot release or drop events." }, "Read-only");
  const main = h("main", { class: "main", id: "main", tabindex: "-1" });
  mount(app, h("div", { class: "shell" },
    h("aside", { class: "sidebar" }, brand(), nav,
      h("div", { class: "sidebar-foot" },
        h("div", { class: "row" }, liveEl, themeButton()),
        h("div", { class: "row" }, access),
        meta.version ? h("div", { class: "version label", title: "Gate version " + meta.version }, "Version " + meta.version.replace(/^v/, "")) : null)),
    main));
  return main;
}

function liveLabel(st) {
  return st === "live" ? "Live" : st === "connecting" ? "Connecting" : "Offline, retrying";
}

function setCount(id, n) {
  counts[id] = n;
  const el = countEls[id];
  if (el) {
    el.textContent = n ? String(n) : "";
    el.setAttribute("aria-label", n ? `${n} held` : "");
  }
}

// ---- Router ----

function parseHash() {
  const raw = location.hash.replace(/^#/, "") || "/";
  const [path, qs] = raw.split("?");
  return { path: path || "/", query: Object.fromEntries(new URLSearchParams(qs || "")) };
}

function hashFor(path, query) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query || {})) if (v !== undefined && v !== null && v !== "") q.set(k, v);
  const qs = q.toString();
  return "#" + path + (qs ? "?" + qs : "");
}

function navigate(path, query) {
  location.hash = hashFor(path, query);
}

let mainEl;
let lastPath = null;

function route() {
  const { path, query } = parseHash();
  const found = match(path) || match("/");
  if (current) for (const fn of current.cleanups) try { fn(); } catch { /* ignore */ }
  current = { cleanups: [] };
  const { view, params } = found;
  for (const a of document.querySelectorAll(".nav a")) {
    const on = a.dataset.view === view.id || (view.parent && a.dataset.view === view.parent);
    if (on) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  document.title = (typeof view.title === "function" ? view.title(params) : view.title) + " · Inbound Gate";
  const root = h("div", { class: "page" });
  mount(mainEl, root);
  const ctx = {
    root, params, query, meta,
    navigate,
    setQuery(q) { history.replaceState(null, "", hashFor(path, q)); ctx.query = q; },
    onCleanup(fn) { current.cleanups.push(fn); },
    setCount,
  };
  const cleanup = view.render(ctx);
  if (typeof cleanup === "function") current.cleanups.push(cleanup);
  if (lastPath !== null && lastPath !== path) mainEl.focus({ preventScroll: true });
  if (lastPath !== path) window.scrollTo(0, 0);
  lastPath = path;
}

// ---- Keyboard: "/" searches, "g" then a key jumps to a page ----

let pendingG = 0;
document.addEventListener("keydown", (e) => {
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  const t = e.target;
  if (t.closest && t.closest("input, textarea, select, dialog")) {
    if (e.key === "Escape" && t.matches("input")) t.blur();
    return;
  }
  if (e.key === "/") {
    const s = document.querySelector("[data-search]");
    if (s) { s.focus(); e.preventDefault(); }
    return;
  }
  // j or k from anywhere on the page starts on the first table row; inside
  // a table, the table handles them.
  if ((e.key === "j" || e.key === "k") && !(t.closest && t.closest("table.data")) && !(pendingG && Date.now() - pendingG < 1200)) {
    const row = mainEl && mainEl.querySelector("table.data tbody tr[tabindex]");
    if (row) { row.focus(); e.preventDefault(); }
    return;
  }
  if (e.key === "g") { pendingG = Date.now(); return; }
  if (pendingG && Date.now() - pendingG < 1200) {
    pendingG = 0;
    const v = navViews().find((x) => x.key === e.key);
    if (v) { navigate(v.route); e.preventDefault(); }
  }
});

// ---- Boot ----

async function boot() {
  meta = await api.get("/meta");
  mainEl = shell();
  window.removeEventListener("hashchange", route);
  window.addEventListener("hashchange", route);
  live.start();
  route();
  refreshHeld();
  live.on("event", (e) => { if (e.status === "held" || e.status === "released" || e.status === "dropped" || e.status === "expired") refreshHeld(); });
}

async function refreshHeld() {
  try {
    const q = await api.get("/quarantine", { status: "held" });
    setCount("quarantine", (q.counts && q.counts.held) || 0);
  } catch { /* the count is a nicety */ }
}

api.onUnauthorized(() => {
  if (meta && meta.auth === "token") signIn("Your session ended. Sign in again.");
});

boot().catch((e) => {
  if (e instanceof ApiError && e.status === 401) signIn();
  else mount(app, h("main", { class: "signin" }, h("div", { class: "card" }, brand(), h("h1", {}, "Cannot reach the gate"), h("p", {}, e.message))));
});
