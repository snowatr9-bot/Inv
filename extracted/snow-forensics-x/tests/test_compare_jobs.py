import os
import threading
import time

import cv2
import numpy as np
import pytest
from PIL import Image

from snowfx.core.models import Status
from snowfx.engines.compare import CompareEngine
from snowfx.jobs.queue import JobManager
from tests.conftest import synth_scene
from tests.helpers import run_engine

CE = CompareEngine()


def png(tmp_path, arr, name):
    p = str(tmp_path / name); Image.fromarray(arr).save(p); return p


def test_compare_identical(tmp_path):
    s = synth_scene(256, 256, 3)
    r = run_engine(CE, png(tmp_path, s, "a.png"), {"other_path": png(tmp_path, s, "b.png")})
    assert r.findings[0].status == Status.NO_ANOMALY and r.raw_measurements["ssim"] == 1.0


def test_compare_detects_localised_difference(tmp_path):
    s = synth_scene(256, 256, 3); t = s.copy(); t[100:140, 60:100] = 0
    r = run_engine(CE, png(tmp_path, s, "a.png"), {"other_path": png(tmp_path, t, "b.png")})
    f = r.findings[0]
    assert f.status == Status.ANOMALY and r.raw_measurements["ssim"] < 1
    big = max(f.regions, key=lambda g: g.w * g.h)
    assert (big.x, big.y) == (60, 100) or abs(big.x - 60) < 4


def test_compare_registration_recovers_rotation(tmp_path):
    s = synth_scene(400, 400, 4)
    M = cv2.getRotationMatrix2D((200, 200), 5, 1.0)
    rot = cv2.warpAffine(s, M, (400, 400))
    r0 = run_engine(CE, png(tmp_path, s, "a.png"), {"other_path": png(tmp_path, rot, "b.png")})
    r1 = run_engine(CE, png(tmp_path, s, "a.png"), {"other_path": png(tmp_path, rot, "b.png"), "register": "similarity"})
    assert r1.raw_measurements["registration"]["success"]
    assert r1.raw_measurements["ssim"] > r0.raw_measurements["ssim"]
    assert len(r1.raw_measurements["registration"]["matrix"]) == 3   # documented transform


def test_compare_requires_other(tmp_path):
    r = run_engine(CE, png(tmp_path, synth_scene(256, 256, 3), "a.png"))
    assert r.findings[0].status == Status.UNSUPPORTED


# ----------------------------------------------------------------- jobs
def wait(jm, job, timeout=60):
    t0 = time.time()
    while job.state in ("queued", "running") and time.time() - t0 < timeout:
        time.sleep(0.05)
    return job


@pytest.fixture
def jm_env(store, user, tmp_path, scene):
    inv = store.create_investigation(user, "C-1", "t")
    p = tmp_path / "e.png"; Image.fromarray(scene).save(p)
    ev = store.ingest(user, inv, str(p), "e.png")
    return JobManager(store, workers=2), ev, user


def test_job_runs_records_and_stores_artifacts(jm_env, store):
    jm, ev, user = jm_env
    j = wait(jm, jm.submit(user, "ela", ev["id"]))
    assert j.state == "completed" and j.progress == 1.0 and j.analysis_id
    a = store.get_analysis(j.analysis_id)
    assert a["evidence_sha256"] == ev["sha256"]
    d = store.analysis_dir / a["result_rel_path"]
    assert (d / "result.json").exists() and any(f.suffix == ".png" for f in d.iterdir())
    assert any(e["event_type"] == "ANALYZED" for e in store.custody_events(ev["id"]))
    assert store.verify_audit_chain()["ok"]


def test_batch_and_unknown_engine(jm_env):
    jm, ev, user = jm_env
    jobs = jm.submit_batch(user, ["ela", "file_structure", "metadata"], [ev["id"]])
    assert len(jobs) == 3 and all(wait(jm, j).state == "completed" for j in jobs)
    with pytest.raises(ValueError):
        jm.submit(user, "nope", ev["id"])


def test_cancellation(jm_env, monkeypatch):
    jm, ev, user = jm_env
    from snowfx.core.engine import REGISTRY, BaseEngine

    class Slow(BaseEngine):
        name = "slow_test"; version = "0"
        def _run(self, ctx, p):
            for i in range(200):
                ctx.progress(i / 200, "working"); time.sleep(0.02)
            return {}, []
    monkeypatch.setitem(REGISTRY, "slow_test", Slow())
    j = jm.submit(user, "slow_test", ev["id"])
    time.sleep(0.3); assert j.state == "running" and 0 < j.progress < 1
    assert jm.cancel(j.id, user)
    wait(jm, j)
    assert j.state == "cancelled" and j.analysis_id is None


def test_tampered_evidence_refused(jm_env, store):
    jm, ev, user = jm_env
    path = store.evidence_path(ev)
    os.chmod(os.path.dirname(path), 0o700); os.chmod(path, 0o600)
    with open(path, "ab") as fh:
        fh.write(b"x")
    j = wait(jm, jm.submit(user, "ela", ev["id"]))
    assert j.state == "failed" and "hash mismatch" in j.error
    assert any(e["event_type"] == "INTEGRITY_FAILURE" for e in store.custody_events(ev["id"]))
