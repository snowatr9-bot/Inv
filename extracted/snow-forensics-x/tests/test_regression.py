"""Detector-behaviour regression test: re-runs the real benchmark and compares confusion counts and
engine versions against bench/baseline.json (generated from an executed run, never hand-written).
If a detector legitimately changes, regenerate deliberately:  python bench/run_benchmark.py --update-baseline"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_detector_behaviour_matches_baseline(tmp_path):
    base = json.load(open(os.path.join(ROOT, "bench", "baseline.json")))["detectors"]
    p = subprocess.run([sys.executable, os.path.join(ROOT, "bench", "run_benchmark.py"), "--out", str(tmp_path)],
                       capture_output=True, text=True, timeout=900)
    assert p.returncode == 0, p.stderr[-800:]
    now = json.load(open(tmp_path / "results.json"))["detectors"]
    assert set(now) == set(base)
    for d, b in base.items():
        got = {k: now[d][k] for k in ("tp", "fp", "tn", "fn", "version")}
        assert got == b, f"{d}: behaviour changed. baseline={b} now={got}"
