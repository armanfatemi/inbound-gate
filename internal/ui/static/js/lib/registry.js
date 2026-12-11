// The view registry. Each page is a module that calls registerView once;
// the sidebar and the router are built from what is registered.
//
//   registerView({
//     id: "events",            // unique
//     title: "Events",         // nav label and document title
//     icon: "events",          // a name from dom.js icons
//     route: "/events",        // hash route; ":name" segments become params
//     nav: true,               // show in the sidebar
//     order: 20,               // sidebar position
//     key: "e",                // optional: "g" then this key opens it
//     render(ctx) { ... },     // draw into ctx.root; return an optional cleanup
//   })
//
// ctx: {root, params, query, meta, navigate(path, query), setQuery(query),
//       onCleanup(fn), setCount(viewId, n)}

const views = [];

export function registerView(v) {
  if (!v.id || !v.route || typeof v.render !== "function") throw new Error("registerView: id, route and render are required");
  if (views.some((x) => x.id === v.id)) throw new Error("registerView: duplicate id " + v.id);
  views.push({ nav: false, order: 100, ...v, parts: v.route.split("/").filter(Boolean) });
}

export function navViews() {
  return views.filter((v) => v.nav).sort((a, b) => a.order - b.order);
}

export function allViews() {
  return views.slice();
}

// match finds the view for a path such as "/events/env_123".
export function match(path) {
  const parts = path.split("/").filter(Boolean);
  for (const v of views) {
    if (v.parts.length !== parts.length) continue;
    const params = {};
    let ok = true;
    v.parts.forEach((p, i) => {
      if (p.startsWith(":")) params[p.slice(1)] = decodeURIComponent(parts[i]);
      else if (p !== parts[i]) ok = false;
    });
    if (ok) return { view: v, params };
  }
  return null;
}
