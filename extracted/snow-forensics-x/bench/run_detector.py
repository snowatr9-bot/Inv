"""Run ONE detector over its ground-truth samples in this (fresh) process and print JSON.
A separate process per detector makes ru_maxrss a true per-detector peak-memory measurement."""
import hashlib
import json
import os
import resource
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from snowfx.core.engine import REGISTRY, RunContext  # noqa: E402
from snowfx.core.models import Status  # noqa: E402
from snowfx.engines import load_all  # noqa: E402


def main(det, root):
    load_all()
    gt = json.load(open(os.path.join(root, "ground_truth.json")))["items"]
    eng = REGISTRY[det]; rows = []; t_all = []
    for it in [g for g in gt if g["detector"] == det]:
        path = os.path.join(root, it["file"]); sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
        params = {"original_name": it.get("name", os.path.basename(path))}
        if det == "prnu":
            params["reference_paths"] = [os.path.join(root, r) for r in it["refs"]]
        t0 = time.perf_counter()
        r = eng.execute(RunContext(path, sha, tempfile.mkdtemp(prefix="bench-"), params))
        dt = time.perf_counter() - t0; t_all.append(dt)
        sts = {f.status for f in r.findings}
        if det == "prnu":
            pred = any(f.measurements.get("result_class") == "sensor_consistent" for f in r.findings)
        else:
            pred = Status.ANOMALY in sts
        rows.append({"file": it["file"], "kind": it["kind"], "truth": it["label"], "pred": int(pred),
                     "statuses": sorted(s.value for s in sts), "exec": r.exec_status.value, "seconds": round(dt, 4),
                     "output_sha256": r.output_sha256})
    print(json.dumps({"detector": det, "version": eng.version, "rows": rows,
                      "mean_seconds": sum(t_all) / max(len(t_all), 1),
                      "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0}))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
