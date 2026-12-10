// A stacked bar chart drawn as SVG. One bar per time bucket, one segment
// per series, a hover tooltip per bar. Colours come from tone classes, so
// the chart follows the theme.

import { h, s, mount } from "./dom.js";
import { num, clock, day } from "./format.js";

function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

// stackedBars draws into container. series: [{key, label, tone, statuses}];
// buckets: [{start, counts}]. It redraws on resize and returns a cleanup.
export function stackedBars(container, { buckets, series, bucketSeconds }) {
  const tip = h("div", { class: "tooltip", hidden: true, role: "status" });
  const host = h("div", { class: "chart" });
  mount(container, host, tip);

  const values = buckets.map((b) => series.map((sr) => sr.statuses.reduce((a, st) => a + (b.counts[st] || 0), 0)));
  const totals = values.map((v) => v.reduce((a, b) => a + b, 0));
  const max = niceMax(Math.max(0, ...totals));
  const longRange = bucketSeconds >= 3600;
  const label = (t) => (longRange ? `${day(t)} ${clock(t)}` : clock(t));

  const draw = () => {
    const W = host.clientWidth || 600;
    const H = host.clientHeight || 240;
    const left = 36, right = 4, top = 8, bottom = 24;
    const pw = W - left - right, ph = H - top - bottom;
    const n = buckets.length;
    const slot = pw / n;
    const bw = Math.max(2, Math.min(28, slot - Math.max(2, slot * 0.28)));
    const y = (v) => top + ph - (v / max) * ph;

    const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Outcomes over time, ${num(totals.reduce((a, b) => a + b, 0))} events` });
    for (const f of [0, 0.5, 1]) {
      const v = max * f;
      svg.append(s("line", { class: "grid-line", x1: left, x2: W - right, y1: y(v), y2: y(v) }));
      svg.append(s("text", { class: "axis-label", x: left - 8, y: y(v) + 4, "text-anchor": "end" }, num(v)));
    }
    const every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor(pw / 90))));
    for (let i = 0; i < n; i += every) {
      svg.append(s("text", { class: "axis-label", x: left + slot * i + slot / 2, y: H - 6, "text-anchor": "middle" }, label(buckets[i].start)));
    }
    buckets.forEach((_, i) => {
      const x = left + slot * i + (slot - bw) / 2;
      let acc = 0;
      values[i].forEach((v, j) => {
        if (!v) return;
        const gap = acc > 0 ? 1.5 : 0; // a sliver of background between segments
        const yb = y(acc) - gap, yt = y(acc + v);
        acc += v;
        const hgt = Math.max(1.5, yb - yt);
        svg.append(s("rect", { class: `bar tone-${series[j].tone}`, x, y: yb - hgt, width: bw, height: hgt, rx: Math.min(2, bw / 4) }));
      });
      const hit = s("rect", { class: "hit", x: left + slot * i, y: top, width: slot, height: ph, rx: 3 });
      hit.addEventListener("mouseenter", () => show(i, left + slot * i + slot / 2, W));
      hit.addEventListener("mouseleave", () => { tip.hidden = true; });
      svg.append(hit);
    });
    mount(host, svg);
  };

  const show = (i, cx, W) => {
    const b = buckets[i];
    const end = new Date(new Date(b.start).getTime() + bucketSeconds * 1000);
    mount(tip,
      h("div", { class: "tt-title" }, `${label(b.start)} – ${clock(end)}`),
      series.map((sr, j) => values[i][j] ? h("div", { class: "tt-row" }, h("span", { class: `swatch tone-${sr.tone}` }), sr.label, h("b", {}, num(values[i][j]))) : null),
      totals[i] ? null : h("div", { class: "tt-row muted" }, "No events"));
    tip.hidden = false;
    const tw = tip.offsetWidth;
    tip.style.left = Math.max(0, Math.min(W - tw, cx - tw / 2)) + "px";
    tip.style.top = "-8px";
    tip.style.transform = "translateY(-100%)";
  };

  draw();
  const ro = new ResizeObserver(() => draw());
  ro.observe(host);
  return () => ro.disconnect();
}

// legend lists the series with their totals.
export function legend(series, totals) {
  return h("div", { class: "legend" }, series.map((sr) => h("span", {}, h("span", { class: `swatch tone-${sr.tone}` }), sr.label, totals ? h("b", {}, num(totals[sr.key] || 0)) : null)));
}
