import json
import time

from PIL import Image

from snowfx.jobs.queue import JobManager
from snowfx.reports import builder


def test_reports_contain_real_results(store, user, tmp_path, scene):
    inv = store.create_investigation(user, "R-1", "report test")
    p = tmp_path / "e.jpg"; Image.fromarray(scene).save(p, quality=88)
    ev = store.ingest(user, inv, str(p), "e.jpg")
    jm = JobManager(store)
    jobs = jm.submit_batch(user, ["ela", "metadata", "file_structure", "steganography"], [ev["id"]])
    t0 = time.time()
    while any(j.state in ("queued", "running") for j in jobs) and time.time() - t0 < 120:
        time.sleep(0.1)
    assert all(j.state == "completed" for j in jobs), [j.error for j in jobs]
    jp = builder.write_json(store, user, inv, "analyst note XYZ")
    data = json.loads(open(jp).read())
    assert data["analyst_notes"] == "analyst note XYZ"
    e = data["evidence"][0]
    assert e["evidence"]["sha256"] == ev["sha256"]
    assert {a["engine"] for a in e["analyses"]} == {"ela", "metadata", "file_structure", "steganography"}
    assert all(a["result"]["evidence_sha256"] == ev["sha256"] for a in e["analyses"])
    assert "stored_rel_path" not in e["evidence"] and "analysis_dir" not in e["analyses"][0]   # no path leakage
    assert str(store.root) not in open(jp).read()
    pdf = builder.write_pdf(store, user, inv, "analyst note XYZ")
    raw = open(pdf, "rb").read()
    assert raw.startswith(b"%PDF") and len(raw) > 20000                  # includes rendered artifact images
    assert len([x for x in store.audit_entries(100) if x["action"] == "export.create"]) == 2
    assert store.verify_audit_chain()["ok"]
