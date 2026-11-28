import { api, authBlob } from "./api.js";
import { h, clear, badge, fail, pretty, toast, table } from "./ui.js";
import { state } from "./state.js";

const HIDDEN = new Set(["other_path", "reference_paths", "other_evidence_id", "reference_evidence_ids"]);
const OPTIONS = { register: ["none", "similarity", "homography"] };

export function paramInputs(engine) {
  const inputs = {};
  const rows = Object.entries(engine.default_params).filter(([k]) => !HIDDEN.has(k)).map(([k, v]) => {
    const el = typeof v === "boolean" ? h("input", { type: "checkbox", checked: v })
      : OPTIONS[k] ? h("select", {}, OPTIONS[k].map((o) => h("option", { value: o, selected: o === v }, o)))
      : h("input", { type: typeof v === "number" ? "number" : "text", step: "any", value: v, style: { width: "100px" } });
    inputs[k] = { el, def: v };
    return h("div", {}, h("label", {}, k), el);
  });
  const read = () => Object.fromEntries(Object.entries(inputs).map(([k, { el, def }]) =>
    [k, typeof def === "boolean" ? el.checked : typeof def === "number" ? Number(el.value) : el.value]));
  return { node: h("div", { class: "row" }, rows), read };
}

export async function artifactImg(analysisId, art) {
  const img = h("img", { alt: art.name, loading: "lazy" });
  authBlob(`/analyses/${analysisId}/artifact/${art.path}`).then((u) => (img.src = u)).catch(() => (img.alt = "unavailable"));
  return h("figure", { class: "art", style: { margin: "6px 10px 6px 0" } }, img,
    h("figcaption", { class: "dim", style: { maxWidth: "520px" } }, h("b", {}, art.name), ": ", art.legend, " ",
      h("i", {}, art.scale ? "Scale: " + art.scale : ""), art.explanation ? " " + art.explanation : ""));
}

export function renderResult(analysisId, r) {
  const wrap = h("div", {});
  wrap.append(h("div", { class: "row dim" }, h("b", {}, r.engine + " v" + r.version), badge2(r.exec_status),
    `${r.processing_seconds}s`, r.peak_memory_mb ? `peak RSS ${r.peak_memory_mb} MB` : "",
    h("span", { class: "mono" }, "evidence " + r.evidence_sha256.slice(0, 16) + "…  output " + r.output_sha256.slice(0, 16) + "…")));
  if (r.error) wrap.append(h("div", { class: "notice" }, r.error));
  for (const f of r.findings) {
    const cls = f.status === "Anomaly Detected" ? "anom" : f.status === "No Anomaly Detected" ? "none" : f.status === "Analysis Failed" ? "fail" : "";
    wrap.append(h("div", { class: "finding " + cls },
      h("div", { class: "row" }, badge(f.status), h("span", { class: "mono" }, f.finding_id)),
      h("div", {}, h("span", { class: "k" }, "Observation "), f.observation),
      f.interpretation ? h("div", {}, h("span", { class: "k" }, "Interpretation (not a conclusion) "), f.interpretation) : null,
      f.caveat ? h("div", { class: "notice" }, f.caveat) : null,
      f.regions.length ? h("div", {}, h("span", { class: "k" }, "Regions x,y,w,h "), f.regions.slice(0, 20).map((g) => `[${g.x},${g.y},${g.w},${g.h}] `)) : null,
      h("details", {}, h("summary", {}, "Measurements, methodology, limitations, reproducibility"),
        h("div", { class: "k" }, "Methodology"), h("div", {}, f.methodology),
        h("div", { class: "k" }, "Measurements"), h("pre", {}, pretty(f.measurements)),
        h("div", { class: "k" }, "Limitations"), h("ul", {}, f.limitations.map((l) => h("li", {}, l))),
        h("div", { class: "k" }, "Reproducibility"), h("pre", {}, pretty(f.reproducibility)))));
  }
  const arts = h("div", {}); wrap.append(arts);
  r.artifacts.forEach(async (a) => arts.append(await artifactImg(analysisId, a)));
  wrap.append(h("details", {}, h("summary", {}, "Raw measurements"), h("pre", {}, pretty(r.raw_measurements))));
  return wrap;
}
const badge2 = (s) => h("span", { class: "badge " + (s === "completed" ? "b-none" : s === "failed" ? "b-fail" : "b-inc") }, s);

export async function openAnalysis(id, into) {
  clear(into); into.append(h("div", { class: "dim" }, "loading…"));
  try { const r = await api(`/analyses/${id}`); clear(into); into.append(renderResult(id, r)); } catch (e) { fail(e); }
}

// Reusable lab: pick evidence (multi for batch) + engines + params, run via queue, live progress, cancel, history.
export function EngineLab({ engines, title, extra }) {
  const root = h("div", {});
  const all = state.engines.filter((e) => engines.includes(e.name));
  const evSel = h("select", { multiple: true, size: 6, style: { minWidth: "280px" }, "aria-label": "Evidence" },
    state.evidence.map((e) => h("option", { value: e.id }, `${e.evidence_no}  ${e.original_name}`)));
  const picks = all.map((e) => ({ e, chk: h("input", { type: "checkbox", checked: true }), p: paramInputs(e) }));
  const jobBox = h("div", {}), resBox = h("div", {}), histBox = h("div", {});
  let timer = null;
  const mine = new Set();

  async function run() {
    const ids = [...evSel.selectedOptions].map((o) => +o.value);
    const sel = picks.filter((x) => x.chk.checked);
    if (!ids.length || !sel.length) return toast("Select evidence and at least one engine", true);
    try {
      const params = {}; sel.forEach((x) => (params[x.e.name] = { ...x.p.read(), ...(extra ? extra(x.e.name) : {}) }));
      const jobs = await api("/jobs/submit", { method: "POST", body: { engines: sel.map((x) => x.e.name), evidence_ids: ids, params } });
      jobs.forEach((j) => mine.add(j.id)); poll();
    } catch (e) { fail(e); }
  }
  async function poll() {
    clearTimeout(timer);
    try {
      const jobs = (await api("/jobs")).filter((j) => mine.has(j.id));
      clear(jobBox).append(table([{ label: "Engine", key: "engine" }, { label: "Evidence", render: (j) => j.evidence_id },
        { label: "State", key: "state" }, { label: "Progress", render: (j) => h("div", { class: "bar" }, h("i", { style: { width: j.progress * 100 + "%" } })) },
        { label: "Stage", key: "message" }, { label: "Error", key: "error" },
        { label: "", render: (j) => ["queued", "running"].includes(j.state) ? h("button", { class: "danger", onclick: () => api(`/jobs/${j.id}/cancel`, { method: "POST" }).then(poll) }, "Cancel")
          : j.analysis_id ? h("button", { onclick: () => openAnalysis(j.analysis_id, resBox) }, "View") : null }], jobs));
      if (jobs.some((j) => ["queued", "running"].includes(j.state))) timer = setTimeout(poll, 400);
      else { history(); showAll(jobs.filter((j) => j.analysis_id)); }
    } catch (e) { fail(e); }
  }
  async function showAll(done) {
    clear(resBox);
    for (const j of done) {
      const slot = h("div", { style: { borderTop: "1px solid var(--line)", paddingTop: "6px" } }); resBox.append(slot);
      await openAnalysis(j.analysis_id, slot);
    }
  }
  async function history() {
    const ids = [...evSel.selectedOptions].map((o) => +o.value);
    if (ids.length !== 1) return clear(histBox).append(h("div", { class: "dim" }, "Select one evidence item to see its result history."));
    const rows = (await api(`/analyses?evidence_id=${ids[0]}`)).filter((a) => engines.includes(a.engine));
    clear(histBox).append(table([{ label: "#", key: "id" }, { label: "Engine", key: "engine" }, { label: "Ver", key: "engine_version" },
      { label: "Exec", key: "status" }, { label: "When (UTC)", key: "finished_utc" }, { label: "s", key: "seconds" }, { label: "Output hash", render: (a) => a.output_sha256.slice(0, 12), mono: true }],
      rows, { onRow: (a) => openAnalysis(a.id, resBox) }));
  }
  evSel.addEventListener("change", history);
  root.append(h("div", { class: "card" }, title ? h("h2", {}, title) : null,
    h("div", { class: "row", style: { alignItems: "flex-start" } },
      h("div", {}, h("label", {}, "Evidence (ctrl/shift = batch)"), evSel),
      h("div", { style: { flex: 1 } }, picks.map((x) => h("div", { class: "card", style: { padding: "6px 10px", margin: "0 0 6px" } },
        h("label", { style: { margin: 0, textTransform: "none", color: "var(--text)" } }, x.chk, " ", h("b", {}, x.e.name), h("span", { class: "dim" }, " v" + x.e.version + " — " + x.e.input_requirements)),
        x.p.node, h("details", {}, h("summary", { class: "dim" }, "Known limitations"), h("ul", {}, x.e.limitations.map((l) => h("li", {}, l)))))))),
    h("div", { class: "row" }, h("button", { class: "primary", onclick: run }, "Run analysis"))),
    h("div", { class: "card" }, h("h3", { style: { marginTop: 0 } }, "Analysis queue"), jobBox),
    h("div", { class: "card" }, h("h3", { style: { marginTop: 0 } }, "Result"), resBox),
    h("div", { class: "card" }, h("h3", { style: { marginTop: 0 } }, "Result history"), histBox));
  history();
  return root;
}
