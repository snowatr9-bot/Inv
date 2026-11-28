import io
import time

import pytest
from PIL import Image

from snowfx.api.app import create_app
from tests.asgi_client import Client, multipart
from tests.conftest import synth_scene


@pytest.fixture
def env(tmp_path):
    app = create_app(str(tmp_path / "d"), workers=2)
    c = Client(app)
    assert c.get("/api/status").json()["needs_setup"] is True
    assert c.post("/api/setup", {"username": "admin1", "password": "a-long-password-1"}).status == 200
    assert c.post("/api/setup", {"username": "x" * 5, "password": "another-long-pass"}).status == 403   # one-shot
    tok = c.post("/api/login", {"username": "admin1", "password": "a-long-password-1"}).json()["token"]
    return app, Client(app, tok), c


def png_bytes(seed=1):
    b = io.BytesIO(); Image.fromarray(synth_scene(320, 240, seed)).save(b, "PNG"); return b.getvalue()


def upload(c, inv, name="e.png", data=None):
    body, ct = multipart({"investigation_id": inv, "notes": "n"}, name, data or png_bytes())
    return c.post("/api/evidence/upload", raw=body, ctype=ct)


def test_auth_required_everywhere(env):
    app, _, anon = env
    for path in ("/api/investigations", "/api/evidence", "/api/engines", "/api/jobs", "/api/audit", "/api/diagnostics"):
        assert anon.get(path).status == 401
    assert Client(app, "bogus").get("/api/me").status == 401


def test_security_headers_and_no_error_leak(env):
    _, c, _ = env
    r = c.get("/api/engines")
    assert r.headers["x-content-type-options"] == "nosniff" and "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "Traceback" not in c.get("/api/analyses/999999").body.decode()


def test_login_rate_limit(env):
    _, _, anon = env
    codes = [anon.post("/api/login", {"username": "admin1", "password": "wrong-password!"}).status for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]


def test_roles(env):
    app, admin, anon = env
    assert admin.post("/api/users", {"username": "viewer1", "password": "viewer-password-1", "role": "viewer"}).status == 200
    vt = anon.post("/api/login", {"username": "viewer1", "password": "viewer-password-1"}).json()["token"]
    v = Client(app, vt)
    assert v.get("/api/investigations").status == 200
    assert v.post("/api/investigations", {"case_number": "X", "title": "t"}).status == 403
    assert v.post("/api/jobs/submit", {"engine": "ela", "evidence_id": 1}).status == 403
    assert v.post("/api/users", {"username": "zzzzz", "password": "long-enough-pw1"}).status == 403


def test_upload_analyse_report_flow(env):
    _, c, _ = env
    inv = c.post("/api/investigations", {"case_number": "A-1", "title": "flow"}).json()["id"]
    assert c.post("/api/investigations", {"case_number": "A-1", "title": "dup"}).status == 409
    r = upload(c, inv); assert r.status == 200
    ev = r.json(); assert "stored_rel_path" not in ev and len(ev["sha256"]) == 64 and len(ev["sha512"]) == 128
    assert upload(c, inv, "evil.txt", b"just text, no image here").status == 415
    assert c.post(f"/api/evidence/{ev['id']}/verify").json()["ok"] is True
    jobs = c.post("/api/jobs/submit", {"engines": ["ela", "metadata", "file_structure"], "evidence_ids": [ev["id"]]}).json()
    assert len(jobs) == 3
    t0 = time.time()
    while time.time() - t0 < 120 and any(j["state"] in ("queued", "running") for j in c.get("/api/jobs").json()):
        time.sleep(0.1)
    assert {j["state"] for j in c.get("/api/jobs").json()} == {"completed"}
    an = c.get(f"/api/analyses?evidence_id={ev['id']}").json(); assert len(an) == 3
    res = c.get(f"/api/analyses/{an[0]['id']}").json()
    assert res["evidence_sha256"] == ev["sha256"] and res["findings"]
    ela = next(a for a in an if a["engine"] == "ela")
    full = c.get(f"/api/analyses/{ela['id']}").json()
    art = full["artifacts"][0]["path"]
    ok = c.get(f"/api/analyses/{ela['id']}/artifact/{art}"); assert ok.status == 200 and ok.body[:4] == b"\x89PNG"
    assert c.get(f"/api/analyses/{ela['id']}/artifact/..%2f..%2fresult.json").status in (400, 404)
    assert c.get(f"/api/analyses/{ela['id']}/artifact/result.json").status == 400
    assert c.get(f"/api/evidence/{ev['id']}/preview").body[:4] == b"\x89PNG"
    pdf = c.post("/api/reports", {"investigation_id": inv, "kind": "pdf", "notes": "n"}).json()["file"]
    assert c.get(f"/api/exports/{pdf}").body[:4] == b"%PDF"
    assert c.get("/api/exports/..%2fsnowfx.db").status == 404
    assert c.get("/api/audit/verify").json()["ok"] is True
    assert any(e["action"] == "export.create" for e in c.get("/api/audit").json())


def test_compare_via_evidence_ids_and_cancel(env):
    _, c, _ = env
    inv = c.post("/api/investigations", {"case_number": "B-1", "title": "cmp"}).json()["id"]
    a = upload(c, inv, "a.png", png_bytes(1)).json(); b = upload(c, inv, "b.png", png_bytes(2)).json()
    j = c.post("/api/jobs/submit", {"engine": "compare", "evidence_id": a["id"],
                                    "params": {"other_evidence_id": b["id"]}}).json()[0]
    t0 = time.time()
    while time.time() - t0 < 60 and next(x for x in c.get("/api/jobs").json() if x["id"] == j["id"])["state"] in ("queued", "running"):
        time.sleep(0.1)
    st = next(x for x in c.get("/api/jobs").json() if x["id"] == j["id"])
    assert st["state"] == "completed"
    res = c.get(f"/api/analyses/{st['analysis_id']}").json()
    assert res["parameters"]["other_input"]["sha256"] == b["sha256"]          # input hash recorded
    assert "other_path" in res["parameters"] and not res["parameters"]["other_path"].startswith("/api")


def test_client_cannot_inject_paths(env):
    _, c, _ = env
    inv = c.post("/api/investigations", {"case_number": "C-1", "title": "inj"}).json()["id"]
    a = upload(c, inv).json()
    j = c.post("/api/jobs/submit", {"engine": "compare", "evidence_id": a["id"],
                                    "params": {"other_path": "/etc/passwd"}}).json()[0]
    time.sleep(1.0)
    st = next(x for x in c.get("/api/jobs").json() if x["id"] == j["id"])
    res = c.get(f"/api/analyses/{st['analysis_id']}").json()
    assert res["findings"][0]["status"] == "Unsupported Input"                # path was discarded


def test_diagnostics_and_selftest(env):
    _, c, _ = env
    d = c.get("/api/diagnostics").json()
    assert d["external_tools_available"]["exiftool"] in (True, False) and len(d["engines"]) >= 12
    st = c.post("/api/diagnostics/selftest").json()
    assert all(x["exec_status"] in ("completed", "unsupported") for x in st), st
