// DOM helpers. All dynamic content goes through textContent / text nodes (never innerHTML).
export function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "style" && typeof v === "object") Object.assign(e.style, v);
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else if (v === true) e.setAttribute(k, "");
    else e.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
export const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };

// Replace children, flattening arrays (native append() would stringify arrays).
export function fill(el, ...kids) {
  clear(el);
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}

export function toast(msg, err = false) {
  const t = h("div", { class: "toast" + (err ? " err" : ""), role: "status" }, msg);
  document.body.append(t); setTimeout(() => t.remove(), err ? 7000 : 3500);
}
export const fail = (e) => toast(e.message || String(e), true);

const BADGE = { "Anomaly Detected": "b-anom", "No Anomaly Detected": "b-none", "Inconclusive": "b-inc",
  "Analysis Failed": "b-fail", "Unsupported Input": "b-unsup" };
export const badge = (s) => h("span", { class: "badge " + (BADGE[s] || "b-inc") }, s);

export function table(cols, rows, { onRow, selected } = {}) {
  return h("table", {}, h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c.label)))),
    h("tbody", {}, rows.map((r) => h("tr", { class: (onRow ? "click " : "") + (selected && selected(r) ? "sel" : ""),
      onclick: onRow ? () => onRow(r) : null }, cols.map((c) => h("td", { class: c.mono ? "mono" : "" }, c.render ? c.render(r) : r[c.key] ?? ""))))));
}
export const pretty = (o) => JSON.stringify(o, null, 1);
export const short = (s, n = 12) => (s || "").slice(0, n);

export function section(title, ...kids) { return h("div", { class: "card" }, title ? h("h3", { style: { marginTop: 0 } }, title) : null, kids); }
