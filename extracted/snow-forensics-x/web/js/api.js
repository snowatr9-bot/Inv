let token = null;
try { token = sessionStorage.getItem("snowfx_token"); } catch (e) { /* storage unavailable */ }
export const session = {
  get token() { return token; },
  set(t) { token = t; try { t ? sessionStorage.setItem("snowfx_token", t) : sessionStorage.removeItem("snowfx_token"); } catch (e) {} },
};

export async function api(path, { method = "GET", body, form } = {}) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  const r = await fetch("/api" + path, { method, headers, body: payload });
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : null;
  if (!r.ok) {
    const err = new Error((data && data.error) || r.statusText);
    err.status = r.status;
    if (r.status === 401 && token) { session.set(null); location.reload(); }
    throw err;
  }
  return data;
}

const urlCache = new Map();
export async function authBlob(path) {
  if (urlCache.has(path)) return urlCache.get(path);
  const r = await fetch("/api" + path, { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) throw new Error("download failed: " + r.status);
  const u = URL.createObjectURL(await r.blob());
  urlCache.set(path, u);
  return u;
}

export async function download(path, filename) {
  const r = await fetch("/api" + path, { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) throw new Error("download failed");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await r.blob()); a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
