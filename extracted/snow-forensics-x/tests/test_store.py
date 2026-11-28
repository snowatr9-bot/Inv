import os
import sqlite3
import pytest

from snowfx.evidence.store import AuthError, Store, hash_file


def _case(store, user):
    return store.create_investigation(user, "CASE-1", "Test case")


def test_ingest_hashes_and_preserves(store, user, png_path):
    iid = _case(store, user)
    before = hash_file(png_path)
    ev = store.ingest(user, iid, png_path, "../../evil name.png")
    assert ev["sha256"] == before[0] and ev["sha512"] == before[1]
    stored = store.evidence_path(ev)
    assert hash_file(stored)[0] == before[0]
    assert ".." not in ev["stored_rel_path"]
    assert not os.access(stored, os.W_OK) or os.geteuid() == 0   # read-only (root bypasses)
    assert store.verify_evidence(user, ev["id"])["ok"]


def test_tamper_detected(store, user, png_path):
    ev = store.ingest(user, _case(store, user), png_path, "a.png")
    p = store.evidence_path(ev)
    os.chmod(p, 0o600)
    with open(p, "ab") as fh:
        fh.write(b"x")
    assert not store.verify_evidence(user, ev["id"])["ok"]
    types = [e["event_type"] for e in store.custody_events(ev["id"])]
    assert "INTEGRITY_FAILURE" in types


def test_evidence_row_immutable(store, user, png_path):
    ev = store.ingest(user, _case(store, user), png_path, "a.png")
    with store.conn() as c:
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("UPDATE evidence SET sha256='x' WHERE id=?", (ev["id"],))
    with store.conn() as c:
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("DELETE FROM evidence WHERE id=?", (ev["id"],))


def test_audit_chain_and_tamper(store, user, png_path):
    store.ingest(user, _case(store, user), png_path, "a.png")
    assert store.verify_audit_chain()["ok"]
    # bypass triggers by editing the file with a raw connection that drops the trigger
    raw = sqlite3.connect(store.db_path)
    raw.execute("DROP TRIGGER audit_no_update")
    raw.execute("UPDATE audit_log SET detail='forged' WHERE seq=2")
    raw.commit(); raw.close()
    res = store.verify_audit_chain()
    assert not res["ok"] and res["first_bad_seq"] == 2


def test_audit_append_only_triggers(store, user):
    with store.conn() as c:
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("DELETE FROM audit_log")


def test_size_limit(tmp_path, user, store, png_path):
    small = Store(str(tmp_path / "d2"), max_upload_bytes=10)
    small.create_user("u1234", "correct-horse-battery")
    u = small.user_for_token(small.login("u1234", "correct-horse-battery"))
    iid = small.create_investigation(u, "C", "t")
    with pytest.raises(ValueError):
        small.ingest(u, iid, png_path, "a.png")


def test_auth(store):
    with pytest.raises(AuthError):
        store.login("analyst1", "wrong-password-x")
    with pytest.raises(AuthError):
        store.login("nobody", "whatever-whatever")
    with pytest.raises(ValueError):
        store.create_user("short", "x")
    t = store.login("analyst1", "correct-horse-battery")
    assert store.user_for_token(t)["username"] == "analyst1"
    store.logout(t)
    assert store.user_for_token(t) is None
    assert store.user_for_token("garbage") is None
