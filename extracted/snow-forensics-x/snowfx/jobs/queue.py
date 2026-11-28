"""Persistent background analysis queue: real progress, cancellation, ownership, recovery.

State machine lives in SQLite (table `jobs`): queued -> running -> completed|failed|cancelled|unsupported,
plus `interrupted` for jobs that were queued/running when the process died.
 * Duplicate execution: a partial UNIQUE index on `dedupe_key` (evidence+engine+params) rejects a second
   identical live job at the database level; submit() returns the existing job instead.
 * Recovery: at start-up every queued/running row is marked `interrupted` (never silently re-run - the
   analyst must resubmit, which keeps the audit trail honest). Orphaned work directories are removed.
 * Bounded resources: the pending queue is capped (MAX_QUEUED) and submit() raises QueueFull beyond it;
   evidence larger than MAX_PIXELS is refused before decoding by the engine layer's pixel budget.
 * Authorization: every job belongs to an investigation; list/cancel require access to it
   (owners/administrators may cancel any job in scope; others only their own).
Job results (analyses) remain persistent, hash-bound records as before.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from ..core.engine import REGISTRY, RunContext
from ..core.models import ExecStatus
from ..engines import load_all
from ..evidence.store import Store, hash_file, utcnow

MAX_QUEUED = 64                       # bounded queue: live (queued+running) jobs
TERMINAL = ("completed", "failed", "cancelled", "unsupported", "interrupted")


class QueueFull(Exception):
    pass


class Job:
    def __init__(self, engine: str, evidence_id: int, params: dict, user: dict, investigation_id: int = 0):
        self.id = uuid.uuid4().hex[:12]
        self.investigation_id = investigation_id
        self.engine = engine
        self.evidence_id = evidence_id
        self.params = params
        self.user = user
        self.state = "queued"           # queued|running|completed|failed|cancelled|unsupported
        self.progress = 0.0
        self.message = ""
        self.error: str | None = None
        self.analysis_id: int | None = None
        self.created = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.cancel_event = threading.Event()

    def public(self) -> dict:
        return {"id": self.id, "engine": self.engine, "evidence_id": self.evidence_id, "state": self.state,
                "progress": round(self.progress, 3), "message": self.message, "error": self.error,
                "analysis_id": self.analysis_id, "created": self.created, "user": self.user["username"]}


class JobManager:
    def __init__(self, store: Store, workers: int = 2, max_queued: int = MAX_QUEUED):
        load_all()
        self.store = store
        self.max_queued = max_queued
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="snowfx")
        self.jobs: dict[str, Job] = {}          # live in-memory handles (cancel events, progress)
        self._lock = threading.Lock()
        self.recovered = self._recover()

    # ----------------------------------------------------------- persistence
    def _recover(self) -> int:
        """Mark jobs left queued/running by a previous process as `interrupted` and clean their work dirs."""
        with self.store.conn() as c:
            rows = c.execute("SELECT id, evidence_id, engine FROM jobs WHERE state IN ('queued','running')").fetchall()
            c.execute("UPDATE jobs SET state='interrupted', message='server restarted before completion', "
                      "updated_utc=? WHERE state IN ('queued','running')", (utcnow(),))
        for r in rows:
            try:
                ev = self.store.get_evidence(r["evidence_id"])
                shutil.rmtree(self.store.analysis_dir / ev["evidence_no"] / f"work-{r['engine']}-{r['id']}",
                              ignore_errors=True)
            except KeyError:
                pass
        if rows:
            self.store.audit("system", "job.recovered", {"interrupted": [r["id"] for r in rows]})
        return len(rows)

    def _persist(self, job: Job, **extra) -> None:
        cols = {"state": job.state, "progress": job.progress, "message": job.message, "error": job.error,
                "analysis_id": job.analysis_id, "updated_utc": utcnow(), **extra}
        with self.store.conn() as c:
            c.execute("UPDATE jobs SET " + ",".join(f"{k}=?" for k in cols) + " WHERE id=?",
                      [*cols.values(), job.id])

    @staticmethod
    def _dedupe_key(engine: str, evidence_id: int, params: dict) -> str:
        blob = json.dumps({"e": engine, "ev": evidence_id, "p": params}, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()

    def engines(self) -> list[dict]:
        return [{"name": e.name, "version": e.version, "input_requirements": e.input_requirements,
                 "default_params": e.default_params, "limitations": e.limitations}
                for e in REGISTRY.values()]

    # ----------------------------------------------------------------- submit
    def submit(self, user: dict, engine: str, evidence_id: int, params: dict | None = None) -> Job:
        if engine not in REGISTRY:
            raise ValueError(f"unknown engine '{engine}'")
        params = dict(params or {})
        for k in ("other_path", "reference_paths"):          # clients never supply filesystem paths
            params.pop(k, None)
        ev = self.store.require_evidence_access(user, evidence_id, "write", f"submit:{engine}")
        # every extra input evidence must also be readable by the submitter (no cross-investigation reads)
        extra_ids = ([params["other_evidence_id"]] if params.get("other_evidence_id") else []) + \
                    list(params.get("reference_evidence_ids") or [])
        for eid in extra_ids:
            self.store.require_evidence_access(user, int(eid), "read", f"job-input:{engine}")
        key = self._dedupe_key(engine, evidence_id, params)
        job = Job(engine, evidence_id, params, user, ev["investigation_id"])
        with self._lock:
            with self.store.conn() as c:
                live = c.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','running')").fetchone()[0]
                dup = c.execute("SELECT id FROM jobs WHERE dedupe_key=? AND state IN ('queued','running')",
                                (key,)).fetchone()
                if dup:
                    existing = self.jobs.get(dup["id"])
                    if existing:
                        return existing
                if live >= self.max_queued:
                    raise QueueFull(f"queue is full ({self.max_queued} live jobs); try again later")
                try:
                    c.execute("INSERT INTO jobs(id,evidence_id,investigation_id,engine,params_json,dedupe_key,state,"
                              "submitted_by,created_utc,updated_utc) VALUES (?,?,?,?,?,?, 'queued',?,?,?)",
                              (job.id, evidence_id, ev["investigation_id"], engine,
                               json.dumps(params, sort_keys=True, default=str), key, user["id"], utcnow(), utcnow()))
                except sqlite3.IntegrityError:            # lost a cross-process race: identical live job exists
                    raise ValueError("an identical analysis is already queued or running")
            self.jobs[job.id] = job
        self.store.audit(user["username"], "job.submit", {"job": job.id, "engine": engine, "evidence_id": evidence_id})
        self.pool.submit(self._run, job)
        return job

    def submit_batch(self, user: dict, engines: list[str], evidence_ids: list[int], params: dict | None = None):
        return [self.submit(user, e, i, (params or {}).get(e)) for i in evidence_ids for e in engines]

    # ----------------------------------------------------------- cancel / list
    def _row(self, job_id: str):
        with self.store.conn() as c:
            return c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()

    def cancel(self, job_id: str, user: dict) -> bool:
        from ..evidence.store import Forbidden
        row = self._row(job_id)
        if not row:
            raise Forbidden("not found or not permitted")
        self.store.require_access(user, row["investigation_id"], "read", "job.cancel")
        is_owner = self.store.access_level(user, row["investigation_id"]) == "owner"
        if row["submitted_by"] != user["id"] and not is_owner:
            self.store.audit(user["username"], "authz.denied", {"job": job_id, "action": "job.cancel"})
            raise Forbidden("not found or not permitted")
        if row["state"] in TERMINAL:
            return False
        job = self.jobs.get(job_id)
        if job:
            job.cancel_event.set()
        self.store.audit(user["username"], "job.cancel", {"job": job_id})
        return True

    def list(self, user: dict | None = None) -> list[dict]:
        if user is None:
            raise TypeError("list requires the requesting user")
        sub, sargs = self.store._visible_ids_sql(user)
        with self.store.conn() as c:
            rows = c.execute(f"SELECT j.*, u.username FROM jobs j JOIN users u ON u.id=j.submitted_by "
                             f"WHERE j.investigation_id IN ({sub}) ORDER BY j.created_utc DESC, j.rowid DESC LIMIT 500",
                             sargs).fetchall()
        out = []
        for r in rows:
            live = self.jobs.get(r["id"])
            out.append({"id": r["id"], "engine": r["engine"], "evidence_id": r["evidence_id"], "state": r["state"],
                        "progress": round(live.progress if live and r["state"] == "running" else r["progress"], 3),
                        "message": (live.message if live and r["state"] == "running" else r["message"]),
                        "error": r["error"], "analysis_id": r["analysis_id"], "created": r["created_utc"],
                        "user": r["username"]})
        return out

    def _resolve_inputs(self, job: Job, params: dict) -> dict:
        """Translate evidence-id parameters into hash-verified file paths (clients never send paths)."""
        params.pop("other_path", None); params.pop("reference_paths", None)
        def resolve(eid: int) -> tuple[str, dict]:
            e = self.store.require_evidence_access(job.user, int(eid), "read", f"job-input:{job.engine}")
            pth = self.store.evidence_path(e)
            if hash_file(pth)[0] != e["sha256"]:
                self.store.custody(e["id"], job.user, "INTEGRITY_FAILURE", {"during": "job-input", "job": job.id})
                raise RuntimeError(f"input evidence {e['evidence_no']} hash mismatch - analysis refused")
            self.store.log_access(job.user, e["id"], f"input-for:{job.engine}")
            return pth, {"evidence_no": e["evidence_no"], "sha256": e["sha256"]}
        if params.get("other_evidence_id"):
            params["other_path"], params["other_input"] = resolve(params["other_evidence_id"])
        if params.get("reference_evidence_ids"):
            pairs = [resolve(i) for i in params["reference_evidence_ids"]]
            params["reference_paths"] = [p for p, _ in pairs]
            params["reference_inputs"] = [m for _, m in pairs]
        return params

    def _run(self, job: Job) -> None:
        if job.cancel_event.is_set():
            job.state = "cancelled"; job.message = "cancelled before start"; self._persist(job); return
        job.state = "running"; job.message = "started"
        self._persist(job, attempts=1)
        try:
            # access may have been revoked while the job waited in the queue: re-check at execution time
            ev = self.store.require_evidence_access(job.user, job.evidence_id, "write", f"run:{job.engine}")
            path = self.store.evidence_path(ev)
            sha, _, _ = hash_file(path)
            if sha != ev["sha256"]:
                self.store.custody(ev["id"], job.user, "INTEGRITY_FAILURE", {"during": "job", "job": job.id})
                raise RuntimeError("evidence hash mismatch - analysis refused")
            self.store.log_access(job.user, ev["id"], f"analysis:{job.engine}")
            params = self._resolve_inputs(job, dict(job.params))
            params.setdefault("original_name", ev["original_name"])
            work = self.store.analysis_dir_for(ev, job.engine, job.id)
            ctx = RunContext(path, ev["sha256"], work, params,
                             progress_cb=lambda f, m: (setattr(job, "progress", f), setattr(job, "message", m)),
                             cancel_event=job.cancel_event)
            res = REGISTRY[job.engine].execute(ctx)
            if res.exec_status == ExecStatus.CANCELLED:
                job.state = "cancelled"; job.message = "cancelled"
                shutil.rmtree(work, ignore_errors=True)
                self._persist(job)
                self.store.audit(job.user["username"], "job.cancelled", {"job": job.id})
                return
            payload = res.model_dump_json(indent=2)
            aid = self.store.record_analysis(job.user, ev, res, payload)
            final = self.store.analysis_dir / self.store.get_analysis(aid)["result_rel_path"]
            for a in res.artifacts:
                shutil.move(os.path.join(work, a.path), final / a.path)
            shutil.rmtree(work, ignore_errors=True)
            job.analysis_id = aid
            job.progress = 1.0
            job.state = {"completed": "completed", "failed": "failed", "unsupported": "unsupported"}[res.exec_status.value]
            job.error = res.error
            self._persist(job)
        except Exception as e:  # noqa: BLE001
            job.state = "failed"
            # log the detail in the audit trail; expose only the exception class to API clients (no paths)
            job.error = type(e).__name__
            job.message = "job failed; see audit log for detail"
            self.store.audit(job.user["username"], "job.error", {"job": job.id, "error": f"{type(e).__name__}: {e}"})
            self._persist(job)
        finally:
            with self._lock:
                self.jobs.pop(job.id, None) if job.state in TERMINAL else None
