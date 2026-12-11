// Live updates: one Server-Sent Events stream for the whole app, read with
// fetch so it can carry the Authorization header (EventSource cannot).
// Views subscribe with live.on("event" | "resync" | "status", fn).

import { api } from "./api.js";

const handlers = { event: new Set(), resync: new Set(), status: new Set() };
let state = "connecting";
let controller = null;
let stopped = true;

function emit(kind, data) {
  for (const fn of handlers[kind]) {
    try { fn(data); } catch (e) { console.error(e); }
  }
}

function setState(s) {
  if (s === state) return;
  state = s;
  emit("status", s);
}

async function connect() {
  let delay = 1000;
  while (!stopped) {
    controller = new AbortController();
    setState("connecting");
    try {
      const res = await fetch(api.url("/stream"), { headers: api.headers(), cache: "no-store", credentials: "omit", signal: controller.signal });
      if (res.status === 401) { setState("offline"); return; }
      if (!res.ok || !res.body) throw new Error("HTTP " + res.status);
      setState("live");
      // Anything may have happened while disconnected.
      if (delay > 1000) emit("resync");
      delay = 1000;
      await read(res.body);
    } catch {
      if (stopped) return;
    }
    setState("offline");
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 15000);
  }
}

async function read(body) {
  const reader = body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buf += value;
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, i);
      buf = buf.slice(i + 2);
      let kind = "message";
      const data = [];
      for (const line of block.split("\n")) {
        if (line.startsWith("event:")) kind = line.slice(6).trim();
        else if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
      }
      if (kind === "event" && data.length) {
        try { emit("event", JSON.parse(data.join("\n"))); } catch { /* ignore a bad message */ }
      } else if (kind === "resync") {
        emit("resync");
      }
    }
  }
}

export const live = {
  start() {
    if (!stopped) return;
    stopped = false;
    connect();
  },
  stop() {
    stopped = true;
    if (controller) controller.abort();
    setState("offline");
  },
  state() { return state; },
  on(kind, fn) {
    handlers[kind].add(fn);
    return () => handlers[kind].delete(fn);
  },
};
