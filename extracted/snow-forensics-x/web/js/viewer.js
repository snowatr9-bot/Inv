import { h } from "./ui.js";

export function loadImage(url) {
  return new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error("image decode failed")); i.src = url; });
}

// Working-copy transforms (canvas only; originals are never touched).
export function channelCanvas(img, mode) {
  const c = document.createElement("canvas"); c.width = img.naturalWidth; c.height = img.naturalHeight;
  const x = c.getContext("2d", { willReadFrequently: true }); x.drawImage(img, 0, 0);
  if (mode === "rgb") return c;
  const d = x.getImageData(0, 0, c.width, c.height), p = d.data;
  const m = /^(r|g|b)$/.exec(mode), bp = /^bit:([rgb]):(\d)$/.exec(mode);
  for (let i = 0; i < p.length; i += 4) {
    let v;
    if (m) v = p[i + "rgb".indexOf(m[1])];
    else if (bp) v = ((p[i + "rgb".indexOf(bp[1])] >> +bp[2]) & 1) * 255;
    else v = p[i];
    p[i] = p[i + 1] = p[i + 2] = v;
  }
  x.putImageData(d, 0, 0); return c;
}

export class Viewer {
  constructor({ height = 480, onView } = {}) {
    this.canvas = h("canvas", { tabindex: 0, "aria-label": "Image viewer" });
    this.hud = h("div", { class: "hud" }, "no image");
    this.el = h("div", { class: "viewer", style: { height: height + "px" } }, this.canvas, this.hud);
    this.layers = []; this.rects = []; this.view = { s: 1, tx: 0, ty: 0 }; this.onView = onView; this.sel = null; this.info = "";
    this.probe = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
    this._events();
    new ResizeObserver(() => { this._fit(); this.draw(); }).observe(this.el);
  }
  get base() { return this.layers[0] && this.layers[0].src; }
  setLayers(layers, rects = []) {
    this.layers = layers; this.rects = rects;
    if (this.base) { this.probe.canvas.width = this.base.width || this.base.naturalWidth; this.probe.canvas.height = this.base.height || this.base.naturalHeight; this.probe.drawImage(this.base, 0, 0); }
    this.hud.textContent = this.base ? `${this.dims()[0]}x${this.dims()[1]}  hover for pixel values` : "no image";
    this.fit(); this.draw();
  }
  dims() { const b = this.base; return b ? [b.width || b.naturalWidth, b.height || b.naturalHeight] : [1, 1]; }
  fit() { this._fitDone = false; this._fit(); }
  _fit() {
    if (this._fitDone || !this.base || !this.el.clientWidth) return;
    const [w, hh] = this.dims(); const s = Math.min(this.el.clientWidth / w, this.el.clientHeight / hh);
    this.view = { s, tx: (this.el.clientWidth - w * s) / 2, ty: (this.el.clientHeight - hh * s) / 2 }; this._fitDone = true;
  }
  setView(v, silent) { this.view = { ...v }; this._fitDone = true; this.draw(); if (!silent && this.onView) this.onView(this.view); }
  draw() {
    const c = this.canvas, W = this.el.clientWidth, H = this.el.clientHeight;
    if (c.width !== W || c.height !== H) { c.width = W; c.height = H; }
    const x = c.getContext("2d"); x.setTransform(1, 0, 0, 1, 0, 0); x.fillStyle = "#05080c"; x.fillRect(0, 0, W, H);
    const { s, tx, ty } = this.view; x.setTransform(s, 0, 0, s, tx, ty); x.imageSmoothingEnabled = s < 1;
    for (const L of this.layers) { x.globalAlpha = L.alpha ?? 1; x.globalCompositeOperation = L.blend || "source-over"; x.drawImage(L.src, 0, 0); }
    x.globalAlpha = 1; x.globalCompositeOperation = "source-over";
    x.lineWidth = 2 / s; x.font = `${12 / s}px monospace`;
    for (const r of this.rects) { x.strokeStyle = r.color || "#ffb26b"; x.strokeRect(r.x, r.y, r.w, r.h); x.fillStyle = r.color || "#ffb26b"; if (r.label) x.fillText(r.label, r.x + 2 / s, r.y - 3 / s); }
    if (this.sel) { x.strokeStyle = "#4aa3ff"; x.setLineDash([6 / s, 4 / s]); x.strokeRect(this.sel.x, this.sel.y, this.sel.w, this.sel.h); x.setLineDash([]); }
  }
  toImg(ev) { const r = this.canvas.getBoundingClientRect(); const { s, tx, ty } = this.view; return [Math.floor((ev.clientX - r.left - tx) / s), Math.floor((ev.clientY - r.top - ty) / s)]; }
  _events() {
    const c = this.canvas; let drag = null;
    c.addEventListener("wheel", (e) => {
      e.preventDefault(); const r = c.getBoundingClientRect(); const mx = e.clientX - r.left, my = e.clientY - r.top;
      const f = Math.exp(-e.deltaY * 0.0015), { s, tx, ty } = this.view, ns = Math.min(64, Math.max(0.02, s * f));
      this.setView({ s: ns, tx: mx - (mx - tx) * ns / s, ty: my - (my - ty) * ns / s });
    }, { passive: false });
    c.addEventListener("pointerdown", (e) => { c.setPointerCapture(e.pointerId); drag = { x: e.clientX, y: e.clientY, v: { ...this.view }, sel: e.shiftKey, start: this.toImg(e) }; });
    c.addEventListener("pointermove", (e) => {
      const [ix, iy] = this.toImg(e); const [w, hh] = this.dims();
      if (drag && drag.sel) { const [sx, sy] = drag.start; this.sel = { x: Math.min(sx, ix), y: Math.min(sy, iy), w: Math.abs(ix - sx) + 1, h: Math.abs(iy - sy) + 1 }; this.draw(); }
      else if (drag) this.setView({ s: drag.v.s, tx: drag.v.tx + e.clientX - drag.x, ty: drag.v.ty + e.clientY - drag.y });
      if (ix >= 0 && iy >= 0 && ix < w && iy < hh && this.base) {
        const p = this.probe.getImageData(ix, iy, 1, 1).data;
        this.hud.textContent = `x=${ix} y=${iy}  RGB(${p[0]},${p[1]},${p[2]})  ${(this.view.s * 100).toFixed(0)}%  ${this.info}`;
      }
    });
    c.addEventListener("pointerup", () => { if (drag && drag.sel && this.sel) this.hud.textContent = this.regionStats(); drag = null; });
    c.addEventListener("dblclick", () => { this.sel = null; this.fit(); this.draw(); if (this.onView) this.onView(this.view); });
  }
  regionStats() {
    const r = this.sel; if (!r) return ""; const [w, hh] = this.dims();
    const x0 = Math.max(0, r.x), y0 = Math.max(0, r.y), x1 = Math.min(w, r.x + r.w), y1 = Math.min(hh, r.y + r.h);
    if (x1 <= x0 || y1 <= y0) return "";
    const d = this.probe.getImageData(x0, y0, x1 - x0, y1 - y0).data, n = d.length / 4; const m = [0, 0, 0], q = [0, 0, 0];
    for (let i = 0; i < d.length; i += 4) for (let k = 0; k < 3; k++) { m[k] += d[i + k]; q[k] += d[i + k] * d[i + k]; }
    const mean = m.map((v) => v / n), sd = q.map((v, k) => Math.sqrt(Math.max(0, v / n - mean[k] ** 2)));
    return `region (${x0},${y0}) ${x1 - x0}x${y1 - y0}  mean RGB ${mean.map((v) => v.toFixed(1))}  sd ${sd.map((v) => v.toFixed(1))}`;
  }
}
