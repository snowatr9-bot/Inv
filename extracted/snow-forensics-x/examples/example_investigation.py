"""End-to-end example: creates a case, ingests a forged image, runs engines, verifies integrity, writes PDF+JSON.
Run:  python examples/example_investigation.py [output_dir]"""
import os, sys, tempfile, time
import cv2, numpy as np
from PIL import Image
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/tests")
from conftest import synth_scene
from snowfx.evidence.store import Store
from snowfx.jobs.queue import JobManager
from snowfx.reports import builder

out = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="snowfx-example-")
store = Store(os.path.join(out, "data")); store.create_user("examiner", "example-password-1", "analyst")
user = store.user_for_token(store.login("examiner", "example-password-1"))
inv = store.create_investigation(user, "EX-001", "Duplicated-region example", "Synthetic demonstration image")
img = synth_scene(640, 480, 11); img[250:350, 401:501] = img[60:160, 60:160]            # planted copy-move
src = os.path.join(out, "suspect.png"); Image.fromarray(img).save(src)
ev = store.ingest(user, inv, src, "suspect.png", "planted copy-move (ground truth known)")
jm = JobManager(store)
jobs = jm.submit_batch(user, ["file_structure", "metadata", "copy_move", "splicing", "pixel_stats"], [ev["id"]])
while any(j.state in ("queued", "running") for j in jobs): time.sleep(0.2)
for j in jobs:
    a = store.get_analysis(j.analysis_id); import json
    r = json.loads((store.analysis_dir / a["result_rel_path"] / "result.json").read_text())
    print(f"{j.engine:15s} {j.state:10s}", [f['status'] for f in r['findings']])
print("evidence integrity:", store.verify_evidence(user, ev["id"]))
print("audit chain:", store.verify_audit_chain())
print("JSON:", builder.write_json(store, user, inv, "Example run."))
print("PDF :", builder.write_pdf(store, user, inv, "Example run."))
