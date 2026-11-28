import io
import os
import sqlite3
import stat

import numpy as np
import pytest
from PIL import Image

from snowfx.api.app import create_app
from snowfx.core.models import Status
from snowfx.engines.ela import ELAEngine
from snowfx.evidence.store import Store
from tests.asgi_client import Client, multipart
from tests.helpers import run_engine


def test_hostile_filename_cannot_escape_storage(store, user, tmp_path, scene):
    inv = store.create_investigation(user, "S-1", "t")
    p = tmp_path / "x.png"; Image.fromarray(scene).save(p)
    ev = store.ingest(user, inv, str(p), "../../../../tmp/evil.png")
    path = store.evidence_path(ev)
    assert os.path.realpath(path).startswith(str(store.evidence_dir)) and ".." not in ev["stored_rel_path"]


def test_stored_evidence_is_read_only(store, user, tmp_path, scene):
    inv = store.create_investigation(user, "S-2", "t")
    p = tmp_path / "x.png"; Image.fromarray(scene).save(p)
    ev = store.ingest(user, inv, str(p), "x.png")
    mode = os.stat(store.evidence_path(ev)).st_mode
    assert not mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)


def test_tampered_evidence_detected_and_recorded(store, user, tmp_path, scene):
    inv = store.create_investigation(user, "S-3", "t")
    p = tmp_path / "x.png"; Image.fromarray(scene).save(p)
    ev = store.ingest(user, inv, str(p), "x.png")
    assert store.verify_evidence(user, ev["id"])["ok"]
    path = store.evidence_path(ev); os.chmod(os.path.dirname(path), 0o700); os.chmod(path, 0o600)
    open(path, "ab").write(b"\0")
    assert store.verify_evidence(user, ev["id"])["ok"] is False
    assert store.custody_events(ev["id"])[-1]["event_type"] == "INTEGRITY_FAILURE"


def test_audit_chain_detects_modification_and_deletion(store, user):
    store.audit("a", "x", "1"); store.audit("a", "y", "2"); store.audit("a", "z", "3")
    assert store.verify_audit_chain()["ok"]
    with sqlite3.connect(store.db_path) as c:                       # layer 1: DB triggers refuse edits
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            c.execute("UPDATE audit_log SET detail='forged' WHERE action='y'")
    with sqlite3.connect(store.db_path) as c:                       # layer 2: attacker drops the trigger
        c.execute("DROP TRIGGER audit_no_update")
        c.execute("UPDATE audit_log SET detail='forged' WHERE action='y'")
    assert store.verify_audit_chain()["ok"] is False                # hash chain still exposes it


def test_audit_chain_detects_row_deletion(tmp_path):
    s = Store(str(tmp_path / "d")); s.create_user("someone", "long-password-1")
    for i in range(4):
        s.audit("a", f"act{i}")
    with sqlite3.connect(s.db_path) as c:
        c.execute("DROP TRIGGER audit_no_delete")
        c.execute("DELETE FROM audit_log WHERE action='act1'")
    assert s.verify_audit_chain()["ok"] is False


def test_password_policy_and_hashing(store):
    with pytest.raises(ValueError):
        store.create_user("shortpw", "short")
    with sqlite3.connect(store.db_path) as c:
        row = c.execute("SELECT pw_hash, pw_iter FROM users WHERE username='analyst1'").fetchone()
    assert b"correct-horse" not in bytes(row[0]) and row[1] >= 200_000


def test_session_expiry_and_logout(store):
    tok = store.login("analyst1", "correct-horse-battery")
    assert store.user_for_token(tok)
    store.logout(tok); assert store.user_for_token(tok) is None
    assert store.user_for_token("not-a-token") is None and store.user_for_token(None) is None


def test_decompression_bomb_rejected(tmp_path):
    p = str(tmp_path / "bomb.png")
    Image.new("L", (20000, 20000)).save(p, optimize=False)        # 400 Mpx, tiny on disk
    assert os.path.getsize(p) < 5_000_000
    r = run_engine(ELAEngine(), p)
    assert r.findings[0].status == Status.UNSUPPORTED


def test_non_image_input_unsupported_not_crash(tmp_path):
    p = tmp_path / "x.png"; p.write_bytes(b"MZ\x90\x00 this is not an image")
    assert run_engine(ELAEngine(), str(p)).findings[0].status == Status.UNSUPPORTED


def test_upload_size_limit_enforced(tmp_path):
    app = create_app(str(tmp_path / "d"), workers=1, max_upload_bytes=50_000)
    c = Client(app)
    c.post("/api/setup", {"username": "admin1", "password": "a-long-password-1"})
    c = Client(app, c.post("/api/login", {"username": "admin1", "password": "a-long-password-1"}).json()["token"])
    inv = c.post("/api/investigations", {"case_number": "L-1", "title": "t"}).json()["id"]
    b = io.BytesIO(); Image.fromarray(np.random.default_rng(0).integers(0, 255, (300, 300, 3), dtype=np.uint8)).save(b, "PNG")
    body, ct = multipart({"investigation_id": inv}, "big.png", b.getvalue())
    assert len(b.getvalue()) > 50_000
    assert c.post("/api/evidence/upload", raw=body, ctype=ct).status == 413
    assert os.listdir(app.state.api.tmp) == []                     # temp upload cleaned up


def test_no_internal_paths_in_api_responses(tmp_path):
    app = create_app(str(tmp_path / "d"), workers=1)
    c = Client(app); c.post("/api/setup", {"username": "admin1", "password": "a-long-password-1"})
    c = Client(app, c.post("/api/login", {"username": "admin1", "password": "a-long-password-1"}).json()["token"])
    inv = c.post("/api/investigations", {"case_number": "P-1", "title": "t"}).json()["id"]
    b = io.BytesIO(); Image.new("RGB", (200, 200), (10, 20, 30)).save(b, "PNG")
    body, ct = multipart({"investigation_id": inv}, "a.png", b.getvalue())
    ev = c.post("/api/evidence/upload", raw=body, ctype=ct)
    root = str(tmp_path)
    assert root not in ev.body.decode() and root not in c.get("/api/evidence").body.decode()
    assert root not in c.get("/api/diagnostics").body.decode()
