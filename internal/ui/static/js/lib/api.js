// API client for /ui/api/v1. The admin token, when the gate has one, lives
// in sessionStorage (this tab only, gone when it closes) and travels as an
// Authorization header. It is never put in a cookie or a URL.

const BASE = "api/v1";
const TOKEN_KEY = "gate.token";

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const listeners = new Set();

export const api = {
  token() {
    try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
  },
  setToken(t) {
    try { sessionStorage.setItem(TOKEN_KEY, t); } catch { /* storage off: token lasts until reload */ }
    memoryToken = t;
  },
  clearToken() {
    try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ }
    memoryToken = "";
  },
  // onUnauthorized registers fn to run whenever the API answers 401.
  onUnauthorized(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  },
  get(path, params) {
    return request("GET", path, params);
  },
  post(path) {
    return request("POST", path);
  },
  headers,
  url,
};

let memoryToken = "";

function headers() {
  const h = { Accept: "application/json" };
  const t = api.token() || memoryToken;
  if (t) h.Authorization = "Bearer " + t;
  return h;
}

function url(path, params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  }
  const qs = q.toString();
  return BASE + path + (qs ? "?" + qs : "");
}

async function request(method, path, params) {
  let res;
  try {
    res = await fetch(url(path, params), { method, headers: headers(), cache: "no-store", credentials: "omit" });
  } catch {
    throw new ApiError(0, "The gate is not reachable. Is it still running?");
  }
  let body = null;
  try { body = await res.json(); } catch { /* not JSON */ }
  if (res.status === 401) for (const fn of listeners) fn();
  if (!res.ok) throw new ApiError(res.status, (body && body.error) || `HTTP ${res.status}`);
  return body;
}
