"""HTTP API (Starlette). Bearer-token auth, role checks, rate-limited login, hardened uploads.

Roles: viewer = read-only; analyst = upload/analyse/report; admin = + user management.
All state-changing and evidence-reading actions are written to the hash-chained audit log.
"""
from __future__ import annotations

import io
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import time
from collections import defaultdict, deque
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from ..core.engine import REGISTRY
from ..engines import load_all
from ..engines.imgutil import MAX_PIXELS
from ..evidence.store import AuthError, Forbidden, IntegrityError, SetupDone, Store, Throttled
from ..jobs.queue import JobManager, QueueFull
from ..security.upload import UploadRejected, validate_upload
from ..reports import builder

log = logging.getLogger("snowfx.api")
WEB_DIR = Path(__file__).resolve().parents[2] / "web"
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; "
                               "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
# Only meaningful (and only safe to send) when the service is actually reached over TLS via a reverse proxy.
if os.environ.get("SNOWFX_BEHIND_TLS") == "1":
    SECURITY_HEADERS["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}
SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,200}$")


class LoginLimiter:
    """Per-(ip,username) failure throttle: 5 failures / 5 min -> 429."""
    def __init__(self, limit=5, window=300):
        self.limit, self.window, self.fails = limit, window, defaultdict(deque)

    def check(self, key: str) -> bool:
        q = self.fails[key]; now = time.time()
        while q and now - q[0] > self.window:
            q.popleft()
        return len(q) < self.limit

    def fail(self, key: str) -> None:
        self.fails[key].append(time.time())


class Api:
    def __init__(self, data_dir: str, workers: int = 2, max_upload_bytes: int = 512 * 1024 * 1024):
        load_all()
        self.store = Store(data_dir, max_upload_bytes)
        self.jobs = JobManager(self.store, workers)
        self.limiter = LoginLimiter()
        self.tmp = Path(data_dir) / "tmp"
        self.tmp.mkdir(parents=True, exist_ok=True)
        for stale in self.tmp.glob("up-*"):          # leftovers from a crash mid-upload (never evidence)
            try:
                stale.unlink() if stale.is_file() else shutil.rmtree(stale, ignore_errors=True)
            except OSError:
                pass

    # ------------------------------------------------------------- helpers
    def user(self, request: Request, min_role: str = "viewer") -> dict:
        h = request.headers.get("authorization", "")
        tok = h[7:] if h.lower().startswith("bearer ") else None
        u = self.store.user_for_token(tok)
        if not u:
            raise HttpError(401, "authentication required")
        if ROLE_RANK[u["role"]] < ROLE_RANK[min_role]:
            raise HttpError(403, f"requires role {min_role}")
        u["token"] = tok
        return u

    @staticmethod
    def qint(request: Request, name: str, default: int | None = None, lo: int = 0, hi: int = 10**9) -> int | None:
        raw = request.query_params.get(name)
        if raw in (None, ""):
            return default
        try:
            v = int(raw)
        except ValueError:
            raise HttpError(400, f"query parameter '{name}' must be an integer")
        if not lo <= v <= hi:
            raise HttpError(400, f"query parameter '{name}' out of range")
        return v

    @staticmethod
    def pid(request: Request, name: str = "id") -> int:
        try:
            return int(request.path_params[name])
        except (KeyError, ValueError):
            raise HttpError(400, "invalid identifier")

    @staticmethod
    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    @staticmethod
    async def body(request: Request) -> dict:
        try:
            d = await request.json()
        except Exception:
            raise HttpError(400, "invalid JSON body")
        if not isinstance(d, dict):
            raise HttpError(400, "JSON object expected")
        return d

    # --------------------------------------------------------------- auth
    async def status(self, request):
        return JSONResponse({"needs_setup": self.store.needs_setup(), "engines": len(REGISTRY)})

    async def setup(self, request):
        d = await self.body(request)
        try:
            self.store.setup_first_admin(str(d.get("username", "")), str(d.get("password", "")))
        except SetupDone:
            raise HttpError(403, "setup already completed")
        except ValueError as e:
            raise HttpError(400, str(e))
        return JSONResponse({"ok": True})

    async def login(self, request):
        d = await self.body(request)
        username, ip = str(d.get("username", ""))[:64], self.client_ip(request)
        try:
            self.store.throttle_check(username, ip)
        except Throttled as e:
            self.store.audit(username[:64], "auth.throttled", {"ip": ip})
            raise HttpError(429, "too many failed logins; try again later", {"Retry-After": str(e.retry_after)})
        try:
            tok = self.store.login(username, str(d.get("password", "")))
        except AuthError:
            self.store.throttle_fail(username, ip)
            raise HttpError(401, "invalid credentials")
        self.store.throttle_clear(username, ip)
        u = self.store.user_for_token(tok)
        return JSONResponse({"token": tok, "user": u})

    async def logout(self, request):
        u = self.user(request)
        self.store.logout(u["token"]); self.store.audit(u["username"], "auth.logout")
        return JSONResponse({"ok": True})

    async def me(self, request):
        u = self.user(request); u.pop("token")
        return JSONResponse(u)

    async def create_user(self, request):
        u = self.user(request, "admin"); d = await self.body(request)
        role = d.get("role", "analyst")
        if role not in ROLE_RANK:
            raise HttpError(400, "invalid role")
        try:
            uid = self.store.create_user(str(d.get("username", "")), str(d.get("password", "")), role)
        except ValueError as e:
            raise HttpError(400, str(e))
        except sqlite3.IntegrityError:
            raise HttpError(409, "username already exists")
        self.store.audit(u["username"], "user.create_by_admin", {"id": uid, "role": role})
        return JSONResponse({"id": uid})

    # ------------------------------------------------------- investigations
    async def investigations(self, request):
        if request.method == "GET":
            u = self.user(request)
            return JSONResponse(self.store.list_investigations(u))
        u = self.user(request, "analyst"); d = await self.body(request)
        try:
            iid = self.store.create_investigation(u, str(d.get("case_number", ""))[:128], str(d.get("title", ""))[:256],
                                                  str(d.get("description", ""))[:10000])
        except ValueError as e:
            raise HttpError(400, str(e))
        except sqlite3.IntegrityError:
            raise HttpError(409, "case number already exists")
        return JSONResponse({"id": iid})

    async def members(self, request):
        """GET: list members (read access). POST {username, access|revoke:true}: owner/admin only."""
        u = self.user(request); iid = self.pid(request)
        if request.method == "GET":
            return JSONResponse(self.store.list_members(u, iid))
        d = await self.body(request)
        try:
            if d.get("revoke"):
                self.store.revoke_access(u, iid, str(d.get("username", "")))
            else:
                self.store.grant_access(u, iid, str(d.get("username", "")), str(d.get("access", "read")))
        except ValueError as e:
            raise HttpError(400, str(e))
        return JSONResponse({"ok": True})

    # ------------------------------------------------------------- evidence
    async def upload(self, request):
        u = self.user(request, "analyst")
        clen = request.headers.get("content-length")
        try:
            if clen and int(clen) > self.store.max_upload_bytes + 1_000_000:
                raise HttpError(413, "upload too large")
        except ValueError:
            raise HttpError(400, "bad content-length")
        form = await request.form(max_files=1, max_fields=20)
        f = form.get("file")
        if f is None or not hasattr(f, "filename"):
            raise HttpError(400, "multipart field 'file' required")
        try:
            iid = int(form.get("investigation_id"))
        except (TypeError, ValueError):
            raise HttpError(400, "investigation_id required")
        self.store.require_access(u, iid, "write", "upload")         # before spending disk/CPU on the body
        fd, tmp = tempfile.mkstemp(dir=self.tmp, prefix="up-")
        try:
            size = 0
            with os.fdopen(fd, "wb") as out:
                while chunk := await f.read(1024 * 1024):
                    size += len(chunk)
                    if size > self.store.max_upload_bytes:
                        raise HttpError(413, "upload too large")
                    out.write(chunk)
            try:
                info = validate_upload(tmp, f.filename or "")
            except UploadRejected as e:
                self.store.audit(u["username"], "upload.rejected", {"reason": e.reason, "status": e.status,
                                                                    "name": (f.filename or "")[:80], "bytes": size})
                raise HttpError(e.status, e.reason)
            try:
                ev = self.store.ingest(u, iid, tmp, f.filename or "upload", str(form.get("notes", ""))[:5000])
            except ValueError as e:
                raise HttpError(400, str(e))
            ev.pop("stored_rel_path", None)
            ev["detected_format"] = info.format
            ev["width"], ev["height"] = info.width, info.height
            return JSONResponse(ev)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _ev(self, u: dict, eid: int, need: str = "read", action: str = "evidence") -> dict:
        return self.store.require_evidence_access(u, eid, need, action)

    async def evidence_list(self, request):
        u = self.user(request)
        iid = self.qint(request, "investigation_id")
        if iid:
            self.store.require_access(u, iid, "read", "evidence.list")
        rows = self.store.list_evidence(u, iid, request.query_params.get("q", "")[:100])
        for r in rows:
            r.pop("stored_rel_path", None)
        return JSONResponse(rows)

    async def evidence_get(self, request):
        u = self.user(request); ev = self._ev(u, self.pid(request)); ev.pop("stored_rel_path", None)
        return JSONResponse(ev)

    async def evidence_verify(self, request):
        u = self.user(request, "analyst"); eid = self.pid(request)
        self._ev(u, eid, "read", "evidence.verify")
        return JSONResponse(self.store.verify_evidence(u, eid))

    async def evidence_custody(self, request):
        u = self.user(request); eid = self.pid(request); self._ev(u, eid, "read", "evidence.custody")
        return JSONResponse(self.store.custody_events(eid))

    async def evidence_preview(self, request):
        """Browser-displayable PNG working copy (original is never altered). ?raw=1 streams original bytes.
        The evidence hash is re-verified before either is served."""
        u = self.user(request); eid = self.pid(request); ev = self._ev(u, eid, "read", "evidence.preview")
        raw = bool(request.query_params.get("raw"))
        if raw and u["role"] == "viewer":
            self.store.audit(u["username"], "authz.denied", {"evidence_id": eid, "action": "download-original"})
            raise HttpError(403, "requires role analyst")
        self.store.assert_intact(u, ev, "download-original" if raw else "preview")
        path = self.store.evidence_path(ev)
        self.store.log_access(u, eid, "download-original" if raw else "preview")
        if raw:
            fname = re.sub(r"[^A-Za-z0-9._-]", "_", ev["original_name"])[:120] or "evidence"
            return FileResponse(path, media_type="application/octet-stream", filename=fname)
        from PIL import Image
        try:
            with Image.open(path) as im:
                if im.size[0] * im.size[1] > MAX_PIXELS:
                    raise HttpError(413, "image exceeds the pixel budget for preview")
                im.load(); buf = io.BytesIO(); im.convert("RGBA" if im.mode in ("RGBA", "LA", "P") else "RGB").save(buf, "PNG")
        except HttpError:
            raise
        except Exception:
            raise HttpError(422, "image cannot be decoded for preview")
        return Response(buf.getvalue(), media_type="image/png")

    # ------------------------------------------------------------- analysis
    async def engines(self, request):
        self.user(request)
        return JSONResponse(self.jobs.engines())

    async def submit(self, request):
        u = self.user(request, "analyst"); d = await self.body(request)
        engines = d.get("engines") or ([d["engine"]] if d.get("engine") else [])
        ids = d.get("evidence_ids") or ([d["evidence_id"]] if d.get("evidence_id") else [])
        if not isinstance(engines, list) or not isinstance(ids, list) or not engines or not ids:
            raise HttpError(400, "engines and evidence_ids required")
        if len(engines) * len(ids) > 64:
            raise HttpError(400, "at most 64 jobs per request")
        params = d.get("params") or {}
        if not isinstance(params, dict):
            raise HttpError(400, "params must be an object")
        try:
            jobs = [self.jobs.submit(u, str(e), int(i), params.get(e) if len(engines) > 1 and e in params else
                                     (params if len(engines) == 1 else None)) for i in ids for e in engines]
        except (ValueError, TypeError) as e:
            raise HttpError(400, str(e) if isinstance(e, ValueError) else "evidence_ids must be integers")
        except KeyError:
            raise HttpError(404, "not found")
        return JSONResponse([j.public() for j in jobs])

    async def jobs_list(self, request):
        u = self.user(request); return JSONResponse(self.jobs.list(u))

    async def job_cancel(self, request):
        u = self.user(request, "analyst")
        return JSONResponse({"cancelled": self.jobs.cancel(request.path_params["id"], u)})

    async def analyses(self, request):
        u = self.user(request)
        eid = self.qint(request, "evidence_id")
        if eid:
            self._ev(u, eid, "read", "analyses.list")
        rows = self.store.list_analyses(u, eid)
        for r in rows:
            r.pop("result_rel_path", None)
        return JSONResponse(rows)

    def _analysis_dir(self, u: dict, aid: int, action: str) -> Path:
        try:
            iid = self.store.analysis_investigation(aid)
        except KeyError:
            self.store.audit(u["username"], "authz.denied", {"analysis_id": aid, "action": action, "have": "missing"})
            raise Forbidden("not found or not permitted")
        self.store.require_access(u, iid, "read", action)
        a = self.store.get_analysis(aid)
        d = (self.store.analysis_dir / a["result_rel_path"]).resolve()
        if self.store.analysis_dir not in d.parents:
            raise HttpError(400, "bad path")
        return d

    async def analysis_get(self, request):
        u = self.user(request)
        d = self._analysis_dir(u, self.pid(request), "analysis.get")
        return Response((d / "result.json").read_text(), media_type="application/json")

    async def artifact(self, request):
        u = self.user(request)
        name = request.path_params["name"]
        if not SAFE_NAME.match(name) or not name.endswith(".png"):
            raise HttpError(400, "invalid artifact name")
        d = self._analysis_dir(u, self.pid(request), "analysis.artifact")
        p = (d / name).resolve()
        if p.parent != d or not p.is_file():          # no symlink/traversal escape from the analysis dir
            raise HttpError(404, "artifact not found")
        return FileResponse(p, media_type="image/png")

    # -------------------------------------------------------------- reports
    async def report(self, request):
        u = self.user(request, "analyst"); d = await self.body(request)
        try:
            iid = int(d.get("investigation_id")); kind = d.get("kind", "pdf")
            fn = {"pdf": builder.write_pdf, "json": builder.write_json}[kind]
        except (TypeError, ValueError, KeyError):
            raise HttpError(400, "investigation_id and kind (pdf|json) required")
        try:
            path = fn(self.store, u, iid, str(d.get("notes", ""))[:20000])
        except KeyError:
            raise HttpError(404, "not found")
        return JSONResponse({"file": os.path.basename(path)})

    async def exports_list(self, request):
        u = self.user(request)
        out = []
        for r in self.store.list_exports(u):
            p = self.store.root / r["rel_path"]
            if p.is_file():
                out.append({"name": p.name, "bytes": p.stat().st_size, "investigation_id": r["investigation_id"],
                            "kind": r["kind"], "sha256": r["sha256"], "created": r["ts_utc"]})
        return JSONResponse(out)

    async def exports(self, request):
        u = self.user(request)
        name = request.path_params["name"]
        if not SAFE_NAME.match(name):
            raise HttpError(404, "not found")
        rec = self.store.export_for_name(u, name)          # ACL on the owning investigation
        p = (self.store.root / rec["rel_path"]).resolve()
        if p.parent != self.store.export_dir or not p.is_file():
            raise HttpError(404, "not found")
        from ..evidence.store import hash_file
        if hash_file(str(p))[0] != rec["sha256"]:           # exported report was modified after creation
            self.store.audit(u["username"], "export.integrity_failure", {"name": name})
            raise HttpError(409, "export failed integrity verification")
        self.store.audit(u["username"], "export.download", {"name": name})
        return FileResponse(p, filename=name)

    # ----------------------------------------------------------- audit/diag
    async def audit(self, request):
        self.user(request, "admin")        # the audit trail names every user and action: administrators only
        return JSONResponse(self.store.audit_entries(self.qint(request, "limit", 300, 1, 2000),
                                                     request.query_params.get("q", "")[:100]))

    async def audit_verify(self, request):
        self.user(request); return JSONResponse(self.store.verify_audit_chain())

    async def diagnostics(self, request):
        self.user(request)
        import cv2, numpy, scipy, PIL, skimage
        tools = {t: shutil.which(t) is not None for t in ("exiftool", "convert", "binwalk", "zsteg", "foremost")}
        return JSONResponse({
            "engines": self.jobs.engines(), "software": builder._software(),
            "external_tools_available": tools,
            "notes": [f"{t} not installed: native implementation used or feature unavailable"
                      for t, ok in tools.items() if not ok],
            "limits": {"max_upload_bytes": self.store.max_upload_bytes},
        })

    async def selftest(self, request):
        """Runs every engine on a built-in deterministic synthetic image and reports real outcomes."""
        u = self.user(request, "analyst")
        import numpy as np
        from PIL import Image
        from ..core.engine import RunContext
        rng = np.random.default_rng(0)
        arr = (rng.normal(128, 30, (256, 256, 3))).clip(0, 255).astype("uint8")
        d = tempfile.mkdtemp(dir=self.tmp)
        try:
            p = os.path.join(d, "selftest.jpg"); Image.fromarray(arr).save(p, quality=90)
            import hashlib
            sha = hashlib.sha256(open(p, "rb").read()).hexdigest()
            out = []
            for name, eng in REGISTRY.items():
                if name in ("compare", "prnu"):
                    continue
                r = eng.execute(RunContext(p, sha, os.path.join(d, name), {}))
                out.append({"engine": name, "exec_status": r.exec_status.value, "seconds": r.processing_seconds,
                            "statuses": sorted({f.status.value for f in r.findings}), "error": r.error})
            self.store.audit(u["username"], "diagnostics.selftest", {"engines": len(out)})
            return JSONResponse(out)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class SecurityHeadersMiddleware:
    """Pure-ASGI middleware: adds hardening headers to every HTTP response (including errors/static)."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                present = {k.lower() for k, _ in msg["headers"]}
                msg["headers"] = list(msg["headers"]) + [(k.lower().encode(), v.encode())
                                                         for k, v in SECURITY_HEADERS.items()
                                                         if k.lower().encode() not in present]
            await send(msg)
        await self.app(scope, receive, wrapped)


class HttpError(Exception):
    def __init__(self, code: int, msg: str, headers: dict | None = None):
        self.code, self.msg, self.headers = code, msg, headers or {}


async def http_error(request, exc: HttpError):
    return JSONResponse({"error": exc.msg}, status_code=exc.code, headers=exc.headers)


async def forbidden(request, exc: Forbidden):
    # same answer for "does not exist" and "not allowed": no existence oracle across investigations
    return JSONResponse({"error": "not found"}, status_code=404)


async def integrity(request, exc: IntegrityError):
    return JSONResponse({"error": "evidence integrity verification failed; operation refused"}, status_code=409)


async def queue_full(request, exc: QueueFull):
    return JSONResponse({"error": "analysis queue is full; retry later"}, status_code=503, headers={"Retry-After": "30"})


async def unhandled(request, exc: Exception):
    # never leak internals or paths to the client; keep the detail in the server log
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"error": "internal error"}, status_code=500)


def create_app(data_dir: str | None = None, workers: int = 2, max_upload_bytes: int = 512 * 1024 * 1024) -> Starlette:
    data_dir = data_dir or os.environ.get("SNOWFX_DATA", "./snowfx-data")
    a = Api(data_dir, workers, max_upload_bytes)
    R = lambda path, fn, methods: Route(path, fn, methods=methods)
    routes = [
        R("/api/status", a.status, ["GET"]), R("/api/setup", a.setup, ["POST"]),
        R("/api/login", a.login, ["POST"]), R("/api/logout", a.logout, ["POST"]), R("/api/me", a.me, ["GET"]),
        R("/api/users", a.create_user, ["POST"]),
        R("/api/investigations", a.investigations, ["GET", "POST"]),
        R("/api/investigations/{id:int}/members", a.members, ["GET", "POST"]),
        R("/api/evidence", a.evidence_list, ["GET"]), R("/api/evidence/upload", a.upload, ["POST"]),
        R("/api/evidence/{id:int}", a.evidence_get, ["GET"]),
        R("/api/evidence/{id:int}/verify", a.evidence_verify, ["POST"]),
        R("/api/evidence/{id:int}/custody", a.evidence_custody, ["GET"]),
        R("/api/evidence/{id:int}/preview", a.evidence_preview, ["GET"]),
        R("/api/engines", a.engines, ["GET"]), R("/api/jobs", a.jobs_list, ["GET"]),
        R("/api/jobs/submit", a.submit, ["POST"]), R("/api/jobs/{id}/cancel", a.job_cancel, ["POST"]),
        R("/api/analyses", a.analyses, ["GET"]), R("/api/analyses/{id:int}", a.analysis_get, ["GET"]),
        R("/api/analyses/{id:int}/artifact/{name}", a.artifact, ["GET"]),
        R("/api/reports", a.report, ["POST"]), R("/api/exports", a.exports_list, ["GET"]), R("/api/exports/{name}", a.exports, ["GET"]),
        R("/api/audit", a.audit, ["GET"]), R("/api/audit/verify", a.audit_verify, ["GET"]),
        R("/api/diagnostics", a.diagnostics, ["GET"]), R("/api/diagnostics/selftest", a.selftest, ["POST"]),
    ]
    if WEB_DIR.is_dir():
        routes.append(Mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web"))
    app = Starlette(routes=routes, exception_handlers={HttpError: http_error, Forbidden: forbidden, IntegrityError: integrity,
                                              QueueFull: queue_full, Exception: unhandled},
                    middleware=[Middleware(SecurityHeadersMiddleware)])
    app.state.api = a
    return app
