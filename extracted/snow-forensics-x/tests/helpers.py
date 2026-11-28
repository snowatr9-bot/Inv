import hashlib
import os
import tempfile

from snowfx.core.engine import RunContext
from snowfx.core.models import Status


def run_engine(engine, path, params=None, name=None):
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    out = tempfile.mkdtemp(prefix="snowfx-test-")
    p = dict(params or {})
    if name:
        p["original_name"] = name
    return engine.execute(RunContext(path, sha, out, p))


def statuses(res):
    return {f.status for f in res.findings}
