import os
"""Plain-Python verification of the new store-layer guarantees (no pytest in this sandbox)."""
import sys, os, sqlite3, tempfile, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import numpy as np
from PIL import Image
from snowfx.evidence.store import Store, SetupDone, Forbidden, Throttled

ok = fail = 0
def check(name, cond):
    global ok, fail
    if cond: ok += 1; print("PASS", name)
    else: fail += 1; print("FAIL", name)

d = tempfile.mkdtemp()
s = Store(d)
# --- first-run setup race: 8 threads, exactly one winner
res = []
def go(i):
    try: s.setup_first_admin(f"admin{i}", "correct-horse-battery"); res.append("ok")
    except SetupDone: res.append("done")
ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
[t.start() for t in ts]; [t.join() for t in ts]
check("setup race: exactly one admin created", res.count("ok") == 1 and res.count("done") == 7)
check("setup race: one user row", s.user_count() == 1)
# DB-level: second setup_state row impossible even with raw SQL
raw = sqlite3.connect(s.db_path)
try: raw.execute("INSERT INTO setup_state VALUES (1, 1, 'x')"); bad = False
except sqlite3.IntegrityError: bad = True
raw.rollback(); raw.close()
check("DB-level: second setup_state row rejected", bad)
check("needs_setup false after setup", not s.needs_setup())

# --- users + investigations + ACL
s.create_user("alice_an", "correct-horse-battery", "analyst")
s.create_user("bob_an", "correct-horse-battery", "analyst")
s.create_user("vic_view", "correct-horse-battery", "viewer")
U = lambda n: s.user_for_token(s.login(n, "correct-horse-battery"))
admin = U([r for r in [f"admin{i}" for i in range(8)] if s.user_count() and any(True for _ in [0])][0]) if False else None
winner = [f"admin{i}" for i in range(8) if sqlite3.connect(s.db_path).execute("select 1 from users where username=?", (f"admin{i}",)).fetchone()][0]
admin, alice, bob, vic = U(winner), U("alice_an"), U("bob_an"), U("vic_view")
i1 = s.create_investigation(alice, "CASE-A", "alice case")
p = os.path.join(d, "x.png"); Image.fromarray((np.random.default_rng(1).random((64,64,3))*255).astype("uint8")).save(p)
ev = s.ingest(alice, i1, p, "x.png")
check("owner can ingest", ev["id"] == 1)
def forb(fn):
    try: fn(); return False
    except Forbidden: return True
check("bob cannot ingest into alice's case", forb(lambda: s.ingest(bob, i1, p, "y.png")))
check("bob cannot load alice's evidence", forb(lambda: s.require_evidence_access(bob, ev["id"])))
check("missing evidence indistinguishable from forbidden", forb(lambda: s.require_evidence_access(bob, 9999)))
check("bob sees no investigations", s.list_investigations(bob) == [])
check("bob sees no evidence", s.list_evidence(bob) == [])
check("admin sees investigation", len(s.list_investigations(admin)) == 1)
s.grant_access(alice, i1, "vic_view", "write")
check("viewer role stays read-only even with write grant", forb(lambda: s.ingest(vic, i1, p, "z.png")))
check("viewer can read granted case", len(s.list_evidence(vic)) == 1)
s.grant_access(alice, i1, "bob_an", "read")
check("bob (read) can read", s.require_evidence_access(bob, ev["id"])["id"] == 1)
check("bob (read) cannot write", forb(lambda: s.ingest(bob, i1, p, "y.png")))
check("non-owner cannot grant", forb(lambda: s.grant_access(bob, i1, "vic_view", "owner")))
try: s.revoke_access(alice, i1, "alice_an"); lastowner = False
except ValueError: lastowner = True
check("last owner cannot be removed", lastowner)
s.revoke_access(alice, i1, "bob_an")
check("revoked user loses access", forb(lambda: s.require_evidence_access(bob, ev["id"])))
a = s.audit_entries(500)
check("denials are audited", sum(1 for e in a if e["action"] == "authz.denied") >= 4)
check("audit chain intact", s.verify_audit_chain()["ok"])

# --- evidence immutability on every column
for col, val in [("notes","'x'"),("evidence_no","'EV-x'"),("investigation_id","1"),("acquired_by","1"),("original_name","'q'"),("sha256","'q'")]:
    try:
        with s.conn() as c: c.execute(f"UPDATE evidence SET {col}={val} WHERE id=1")
        check(f"evidence.{col} immutable", False)
    except sqlite3.IntegrityError: check(f"evidence.{col} immutable", True)
seed = {
 "analyses": "INSERT INTO analyses(evidence_id,engine,engine_version,status,params_json,evidence_sha256,output_sha256,result_rel_path,analyst_id,started_utc,finished_utc,seconds) VALUES (1,'e','1','ok','{}','a','b','r',1,'t','t',0)",
 "exports": "INSERT INTO exports(investigation_id,kind,rel_path,sha256,actor_id,ts_utc) VALUES (1,'k','r','h',1,'t')",
 "notes": "INSERT INTO notes(evidence_id,author_id,body,ts_utc) VALUES (1,1,'b','t')"}
for tbl, ins in seed.items():
    with s.conn() as c: c.execute(ins)
    for verb, sql in (("delete", f"DELETE FROM {tbl}"), ("update", f"UPDATE {tbl} SET id=id+100")):
        try:
            with s.conn() as c: c.execute(sql)
            check(f"{tbl} {verb} blocked", False)
        except sqlite3.IntegrityError: check(f"{tbl} {verb} blocked", True)

# --- throttling persists across Store instances (restart) and blocks IP rotation
for ip in ("1.1.1.1","2.2.2.2","3.3.3.3"):
    for _ in range(5): s.throttle_fail("target_u", ip)
s2 = Store(d)
try: s2.throttle_check("target_u", "9.9.9.9"); blocked = False
except Throttled: blocked = True
check("per-username throttle survives restart & IP rotation", blocked)
try: s2.throttle_check("other_user", "1.1.1.1"); unaffected = True
except Throttled: unaffected = False
check("other usernames unaffected", unaffected)

# --- session idle expiry / disabled
t = s.login("alice_an", "correct-horse-battery")
with s.conn() as c: c.execute("UPDATE sessions SET last_seen_utc='2000-01-01T00:00:00+00:00'")
check("idle session expired", s.user_for_token(t) is None)
t = s.login("alice_an", "correct-horse-battery")
with s.conn() as c: c.execute("UPDATE users SET disabled=1 WHERE username='alice_an'")
check("disabled user session rejected", s.user_for_token(t) is None)
try: s.login("alice_an", "correct-horse-battery"); dis = False
except Exception: dis = True
check("disabled user cannot log in", dis)
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
