// Formatting: times, numbers, and the words the UI uses for statuses,
// actions, stages and sanitizer findings.

const nf = new Intl.NumberFormat();

export function num(n) {
  return nf.format(n || 0);
}

export function pct(part, whole) {
  if (!whole) return "";
  const p = (100 * part) / whole;
  return (p > 0 && p < 1 ? "<1" : Math.round(p)) + "%";
}

export function ms(v) {
  if (v === undefined || v === null) return "";
  if (v < 1) return v.toFixed(2) + " ms";
  if (v < 100) return v.toFixed(1) + " ms";
  if (v < 1000) return Math.round(v) + " ms";
  return (v / 1000).toFixed(v < 10000 ? 2 : 1) + " s";
}

export function bytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(1) + " MB";
}

export function duration(seconds) {
  if (seconds % 86400 === 0) return seconds / 86400 + (seconds === 86400 ? " day" : " days");
  if (seconds % 3600 === 0) return seconds / 3600 + (seconds === 3600 ? " hour" : " hours");
  if (seconds % 60 === 0) return seconds / 60 + " min";
  return seconds + " s";
}

const pad = (n, w = 2) => String(n).padStart(w, "0");

// exact is the full local time, for tooltips and detail views.
export function exact(t) {
  const d = new Date(t);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export function clock(t, withSeconds) {
  const d = new Date(t);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}` + (withSeconds ? `:${pad(d.getSeconds())}` : "");
}

const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function day(t) {
  const d = new Date(t);
  return `${months[d.getMonth()]} ${d.getDate()}`;
}

// relative is "just now", "42s ago", "5m ago", "3h ago", or a date.
export function relative(t, now = Date.now()) {
  const s = Math.round((now - new Date(t).getTime()) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  if (s < 86400) return Math.floor(s / 3600) + "h ago";
  if (s < 7 * 86400) return Math.floor(s / 86400) + "d ago";
  return day(t);
}

// since is the gap between two times, for the timeline: "+1.2 ms", "+3 s".
export function since(a, b) {
  const d = new Date(b).getTime() - new Date(a).getTime();
  if (d <= 0) return "";
  if (d < 1000) return "+" + d + " ms";
  if (d < 60000) return "+" + (d / 1000).toFixed(d < 10000 ? 1 : 0) + " s";
  if (d < 3600000) return "+" + Math.round(d / 60000) + " min";
  return "+" + (d / 3600000).toFixed(1) + " h";
}

// Statuses: where an event is now. tone picks the colour.
export const STATUS = {
  delivered: { label: "Delivered", tone: "delivered", help: "The agent accepted the envelope." },
  pending: { label: "Queued", tone: "pending", help: "Waiting in the outbox for delivery." },
  retrying: { label: "Retrying", tone: "pending", help: "An attempt failed; the gate will try again." },
  released: { label: "Released", tone: "pending", help: "Released by an operator and queued for delivery." },
  held: { label: "Held", tone: "held", help: "In quarantine, waiting for review." },
  dropped: { label: "Dropped", tone: "dropped", help: "Discarded by policy or by an operator." },
  expired: { label: "Expired", tone: "dropped", help: "Held longer than quarantine.retention; never delivered, and its text was deleted." },
  rejected: { label: "Rejected", tone: "rejected", help: "Failed a check before any decision; nothing was forwarded." },
  duplicate: { label: "Duplicate", tone: "duplicate", help: "Already received inside the dedupe window." },
  error: { label: "Error", tone: "rejected", help: "Internal failure; the sender was asked to retry." },
};

export const ACTION = {
  deliver: { label: "Deliver", tone: "delivered" },
  quarantine: { label: "Quarantine", tone: "held" },
  drop: { label: "Drop", tone: "dropped" },
};

export const STAGE = {
  received: { label: "Received", icon: "received" },
  decided: { label: "Decided", icon: "decided" },
  delivered: { label: "Delivered", icon: "check" },
  delivery_retry: { label: "Delivery attempt failed", icon: "retry" },
  delivery_failed: { label: "Delivery failed, moved to quarantine", icon: "alert" },
  released: { label: "Released by an operator", icon: "release" },
  dropped: { label: "Dropped by an operator", icon: "drop" },
  expired: { label: "Expired in quarantine", icon: "clock" },
  rejected: { label: "Rejected", icon: "x" },
  duplicate: { label: "Duplicate, ignored", icon: "copy" },
  error: { label: "Internal error", icon: "alert" },
};

// Trust levels, lowest to highest.
export const TRUST = ["unknown", "external", "contributor", "collaborator", "member", "owner"];

const MODS = {
  invalid_utf8_replaced: ["invalid UTF-8 byte replaced", "invalid UTF-8 bytes replaced"],
  unicode_normalized: ["normalised to Unicode NFC", "normalised to Unicode NFC"],
  control_chars_removed: ["control character removed", "control characters removed"],
  invisible_chars_removed: ["invisible character removed", "invisible characters removed"],
  bidi_controls_removed: ["bidirectional control removed", "bidirectional controls removed"],
  tag_chars_removed: ["Unicode tag character removed", "Unicode tag characters removed"],
  variation_selectors_removed: ["variation selector removed", "variation selectors removed"],
  html_comments_removed: ["HTML comment removed", "HTML comments removed"],
  hidden_html_removed: ["hidden HTML element removed", "hidden HTML elements removed"],
  active_html_removed: ["script or active element removed", "scripts or active elements removed"],
  markdown_hidden_removed: ["hidden Markdown removed", "hidden Markdown pieces removed"],
  link_titles_removed: ["link title removed", "link titles removed"],
  empty_links_removed: ["empty link removed", "empty links removed"],
  image_alt_removed: ["image alt text removed", "image alt texts removed"],
  links_defanged: ["link defanged", "links defanged"],
  links_removed: ["link removed", "links removed"],
  images_removed: ["image removed", "images removed"],
  role_tokens_removed: ["chat role token removed", "chat role tokens removed"],
  angle_brackets_escaped: ["angle brackets escaped (hostile input)", "angle brackets escaped (hostile input)"],
  truncated: ["character cut (length limit)", "characters cut (length limit)"],
  unrendered_text_found: ["text some renderers hide, kept", "texts some renderers hide, kept"],
  link_text_mismatch_found: ["link shows another address, kept", "links show another address, kept"],
};

// HIDDEN are the kinds that mean someone hid text from a human reader;
// they match the gate's hidden_content policy variable.
export const HIDDEN = new Set([
  "invisible_chars_removed", "bidi_controls_removed", "tag_chars_removed", "variation_selectors_removed",
  "html_comments_removed", "hidden_html_removed", "active_html_removed", "markdown_hidden_removed",
  "link_titles_removed", "empty_links_removed", "role_tokens_removed", "angle_brackets_escaped", "control_chars_removed",
]);

export function modLabel(kind, count) {
  const w = MODS[kind];
  if (kind === "unicode_normalized") return w[0];
  if (!w) return `${count} × ${kind}`;
  return `${num(count)} ${count === 1 ? w[0] : w[1]}`;
}

// reason turns a gate reason into a short sentence for tables. The full
// text stays available (callers put it in a title).
export function reason(r) {
  if (!r) return "";
  const m = /^delivery_failed: (.*)$/s.exec(r);
  if (m) {
    const parts = m[1].split(": ");
    return "Delivery failed: " + parts[parts.length - 1];
  }
  return r;
}
