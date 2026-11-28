"""Engine contract, registry and execution wrapper.

An engine subclasses :class:`BaseEngine` and implements ``_run``. The wrapper
``BaseEngine.execute`` guarantees: evidence hash is recorded, wall time and peak
memory are measured, cooperative cancellation is honoured, exceptions become
``Analysis Failed`` results (never silent), and a canonical output hash is stored.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import resource
import time
import threading
from datetime import datetime, timezone
from typing import Any, Callable

import numpy as np

from .models import (Artifact, EngineResult, ExecStatus, Finding, Region,
                     Status)

PLATFORM_INFO = {
    "python": platform.python_version(),
    "numpy": np.__version__,
}


class Cancelled(Exception):
    pass


class UnsupportedInput(Exception):
    pass


class RunContext:
    """Per-execution context: input file, output dir, progress, cancellation."""

    def __init__(self, path: str, evidence_sha256: str, out_dir: str,
                 params: dict[str, Any] | None = None,
                 progress_cb: Callable[[float, str], None] | None = None,
                 cancel_event: threading.Event | None = None):
        self.path = path
        self.evidence_sha256 = evidence_sha256
        self.out_dir = out_dir
        self.params = params or {}
        self._progress_cb = progress_cb
        self._cancel = cancel_event or threading.Event()
        self.artifacts: list[Artifact] = []
        self._fid = 0
        os.makedirs(out_dir, exist_ok=True)

    # -- progress is real: engines call this at actual stage boundaries --
    def progress(self, fraction: float, message: str = "") -> None:
        self.check_cancel()
        if self._progress_cb:
            self._progress_cb(max(0.0, min(1.0, fraction)), message)

    def check_cancel(self) -> None:
        if self._cancel.is_set():
            raise Cancelled()

    def next_finding_id(self, engine: str) -> str:
        self._fid += 1
        return f"{engine}-{self.evidence_sha256[:8]}-{self._fid:03d}"

    def save_png(self, name: str, array: np.ndarray, *, legend: str,
                 scale: str = "", parameters: dict | None = None,
                 explanation: str = "") -> Artifact:
        import cv2
        arr = np.asarray(array)
        if arr.dtype != np.uint8:
            raise ValueError("save_png expects uint8 pixel data")
        rel = f"{name}.png"
        full = os.path.join(self.out_dir, rel)
        if arr.ndim == 3:
            arr = cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
        cv2.imwrite(full, arr)
        with open(full, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        art = Artifact(name=name, path=rel, sha256=digest, legend=legend,
                       scale=scale, parameters=parameters or {},
                       explanation=explanation)
        self.artifacts.append(art)
        return art


class BaseEngine:
    name = "base"
    version = "0.0.0"
    input_requirements = ""
    default_params: dict[str, Any] = {}
    limitations: list[str] = []

    def _run(self, ctx: RunContext, params: dict[str, Any]) -> tuple[dict, list[Finding]]:
        raise NotImplementedError

    def finding(self, ctx: RunContext, status: Status, observation: str, *,
                methodology: str, measurements: dict | None = None,
                interpretation: str = "", regions: list[Region] | None = None,
                artifacts: list[str] | None = None,
                limitations: list[str] | None = None,
                params: dict | None = None) -> Finding:
        return Finding(
            finding_id=ctx.next_finding_id(self.name),
            evidence_sha256=ctx.evidence_sha256, engine=self.name,
            engine_version=self.version, status=status, observation=observation,
            interpretation=interpretation, measurements=measurements or {},
            regions=regions or [], artifacts=artifacts or [],
            methodology=methodology,
            limitations=(limitations if limitations is not None else list(self.limitations)),
            reproducibility={"engine": self.name, "engine_version": self.version,
                             "parameters": params or {},
                             "evidence_sha256": ctx.evidence_sha256})

    def execute(self, ctx: RunContext) -> EngineResult:
        params = {**self.default_params, **ctx.params}
        t0 = time.perf_counter()
        started = datetime.now(timezone.utc).isoformat()
        rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        res = EngineResult(engine=self.name, version=self.version,
                           exec_status=ExecStatus.COMPLETED, parameters=params,
                           input_requirements=self.input_requirements,
                           started_utc=started, limitations=list(self.limitations),
                           evidence_sha256=ctx.evidence_sha256)
        ctx.artifacts = []
        try:
            raw, findings = self._run(ctx, params)
            res.raw_measurements = raw
            res.findings = findings
        except Cancelled:
            res.exec_status = ExecStatus.CANCELLED
            res.error = "Cancelled by user"
        except UnsupportedInput as e:
            res.exec_status = ExecStatus.UNSUPPORTED
            res.error = str(e)
            res.findings = [self.finding(
                ctx, Status.UNSUPPORTED, str(e),
                methodology="Input validation before analysis.", params=params)]
        except Exception as e:  # noqa: BLE001 - converted to a visible failure
            res.exec_status = ExecStatus.FAILED
            res.error = f"{type(e).__name__}: {e}"
            res.findings = [self.finding(
                ctx, Status.FAILED, f"Engine raised {type(e).__name__}.",
                methodology="Engine execution wrapper.", params=params)]
        res.artifacts = list(ctx.artifacts)
        res.processing_seconds = round(time.perf_counter() - t0, 4)
        rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        res.peak_memory_mb = round(rss1 / 1024.0, 1)  # process high-water mark (Linux KB)
        res.finished_utc = datetime.now(timezone.utc).isoformat()
        res.reproducibility = {
            "engine": self.name, "engine_version": self.version,
            "parameters": params, "evidence_sha256": ctx.evidence_sha256,
            "platform": PLATFORM_INFO,
            "note": "Deterministic: same evidence + parameters + library versions "
                    "yield identical measurements.",
        }
        res.output_sha256 = canonical_hash(res)
        return res


def canonical_hash(res: EngineResult) -> str:
    payload = {"m": res.raw_measurements,
               "f": [f.model_dump(mode="json") for f in res.findings],
               "a": [a.sha256 for a in res.artifacts]}
    blob = json.dumps(payload, sort_keys=True, default=_json_default,
                      separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def _json_default(o: Any):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    return str(o)


REGISTRY: dict[str, BaseEngine] = {}


def register(engine: BaseEngine) -> BaseEngine:
    REGISTRY[engine.name] = engine
    return engine
