"""Security-hardening regression suite (P0 remediation).

Each script in tests/hardening/ is a self-contained checker that prints PASS/FAIL per assertion and exits
non-zero on any failure. They are run as subprocesses so that threads/races (first-run setup, job queue)
and crash-recovery are exercised against a real SQLite file in an isolated temp directory.
"""
import os
import subprocess
import sys

import pytest

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hardening")


@pytest.mark.parametrize("script", ["check_store.py", "check_queue.py", "check_upload.py", "check_api.py"])
def test_hardening_script(script):
    r = subprocess.run([sys.executable, os.path.join(HERE, script)], capture_output=True, text=True, timeout=900)
    fails = [ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")]
    assert r.returncode == 0 and not fails, "\n".join(fails) + r.stderr[-2000:]
