import { api, session } from "./api.js";
import { h, clear, fill, fail, toast } from "./ui.js";
import { state } from "./state.js";
import * as M from "./modules.js";

const root = document.getElementById("app");
const PAGES = [
  ["Overview", [["dashboard", "Main Dashboard", M.dashboard], ["investigations", "Investigations", M.investigations], ["evidence", "Evidence", M.evidence]]],
  ["Analysis", [["viewer", "Forensic Viewer", M.viewer], ["manipulation", "Manipulation Lab", M.manipulation], ["camera", "Camera Forensics", M.camera], ["metadata", "Metadata Intelligence", M.metadata],
    ["stego", "Steganography Lab", M.stego], ["structure", "File Structure", M.structure], ["compare", "Comparison Lab", M.compare], ["visualization", "Visualization", M.visualization]]],
  ["Output", [["reports", "Report Generator", M.reports], ["audit", "Audit Log", M.audit]]],
  ["System", [["settings", "Settings", M.settings], ["diagnostics", "Diagnostics", M.diagnostics]]],
];

async function loadState() {
  [state.investigations, state.evidence, state.engines] = await Promise.all([api("/investigations"), api("/evidence"), api("/engines")]);
  if (!state.investigationId && state.investigations.length) state.investigationId = state.investigations[0].id;
}

function authScreen(needsSetup) {
  const u = h("input", { autocomplete: "username", "aria-label": "Username" }), p = h("input", { type: "password", autocomplete: needsSetup ? "new-password" : "current-password", "aria-label": "Password" });
  const go = async () => {
    try {
      if (needsSetup) await api("/setup", { method: "POST", body: { username: u.value, password: p.value } });
      const r = await api("/login", { method: "POST", body: { username: u.value, password: p.value } });
      session.set(r.token); location.reload();
    } catch (e) { fail(e); }
  };
  p.addEventListener("keydown", (e) => e.key === "Enter" && go());
  clear(root).append(h("div", { class: "login card" }, h("h2", {}, h("span", { class: "brand" }, "SNOW ", h("b", {}, "FORENSICS"), " X")),
    h("div", { class: "dim" }, needsSetup ? "First run: create the administrator account." : "Sign in"), h("label", {}, "Username"), u, h("label", {}, "Password (≥10 characters)"), p,
    h("div", { style: { marginTop: "10px" } }, h("button", { class: "primary", onclick: go }, needsSetup ? "Create admin & sign in" : "Sign in"))));
}

async function shell() {
  await loadState();
  const nav = h("nav", {}), main = h("main", {}), jobs = h("span", { class: "dim" }), invSel = h("select", { "aria-label": "Active investigation" });
  const fillInv = () => { fill(invSel, h("option", { value: "" }, "— no investigation —"), state.investigations.map((i) => h("option", { value: i.id, selected: i.id === state.investigationId }, `${i.case_number}: ${i.title}`))); };
  fillInv(); invSel.addEventListener("change", () => { state.investigationId = +invSel.value || null; route(); });
  clear(root).append(h("div", { class: "shell" }, h("div", { class: "top" }, h("span", { class: "brand" }, "SNOW ", h("b", {}, "FORENSICS"), " X"), invSel, jobs, h("span", { class: "spacer" }),
    h("span", { class: "dim" }, `${state.user.username} · ${state.user.role}`)), nav, main));
  const refresh = async () => { await loadState(); fillInv(); route(); };
  async function route() {
    const id = location.hash.slice(1) || "dashboard"; clear(nav);
    for (const [grp, items] of PAGES) { nav.append(h("h6", {}, grp)); for (const [k, label] of items) nav.append(h("a", { class: k === id ? "on" : "", href: "#" + k }, label)); }
    const page = PAGES.flatMap(([, i]) => i).find(([k]) => k === id) || PAGES[0][1][0];
    clear(main).append(h("div", { class: "dim" }, "loading…"));
    try { const node = await page[2](refresh); clear(main).append(node); } catch (e) { clear(main).append(h("div", { class: "notice" }, "Error: " + e.message)); }
  }
  window.addEventListener("hashchange", () => loadState().then(() => { fillInv(); route(); }));
  route();
  setInterval(async () => { try { const j = await api("/jobs"); const n = j.filter((x) => ["queued", "running"].includes(x.state)).length; jobs.textContent = n ? `⏳ ${n} job(s) running` : ""; } catch (e) {} }, 2500);
}

(async function start() {
  try {
    const st = await fetch("/api/status").then((r) => r.json());
    if (st.needs_setup) return authScreen(true);
    if (!session.token) return authScreen(false);
    try { state.user = await api("/me"); } catch (e) { session.set(null); return authScreen(false); }
    await shell();
  } catch (e) { root.textContent = "Server unreachable: " + e.message; }
})();
