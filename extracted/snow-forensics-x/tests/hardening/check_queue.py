import os
import sys, os, time, tempfile, sqlite3, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import numpy as np
from PIL import Image
from snowfx.evidence.store import Store, Forbidden
from snowfx.jobs.queue import JobManager, QueueFull
ok=fail=0
def check(n,c):
    global ok,fail
    print(("PASS" if c else "FAIL"), n); ok+=c; fail+=(not c)
d=tempfile.mkdtemp(); s=Store(d)
s.setup_first_admin("admin_root","correct-horse-battery")
for n in ("alice_an","bob_an"): s.create_user(n,"correct-horse-battery","analyst")
U=lambda n: s.user_for_token(s.login(n,"correct-horse-battery"))
alice,bob,admin=U("alice_an"),U("bob_an"),U("admin_root")
iid=s.create_investigation(alice,"C1","t")
p=os.path.join(d,"x.jpg"); rng=np.random.default_rng(3)
Image.fromarray(rng.integers(0,255,(96,96,3),dtype="uint8")).save(p,quality=88)
ev=s.ingest(alice,iid,p,"x.jpg")
jm=JobManager(s,workers=2)
def forb(fn):
    try: fn(); return False
    except Forbidden: return True
check("bob cannot submit on alice's evidence", forb(lambda: jm.submit(bob,"file_structure",ev["id"])))
j=jm.submit(alice,"file_structure",ev["id"])
j2=jm.submit(alice,"file_structure",ev["id"])
check("identical live job is deduplicated", j2.id==j.id or j2 is j)
for _ in range(100):
    st=[r for r in jm.list(alice) if r["id"]==j.id][0]["state"]
    if st in ("completed","failed","unsupported","cancelled"): break
    time.sleep(0.2)
check(f"job reached terminal state in DB ({st})", st=="completed")
check("bob's job list is empty", jm.list(bob)==[])
check("admin sees the job", len(jm.list(admin))==1)
check("bob cannot cancel alice's job", forb(lambda: jm.cancel(j.id,bob)))
# restart recovery: simulate a crash mid-run
with s.conn() as c:
    c.execute("INSERT INTO jobs(id,evidence_id,investigation_id,engine,params_json,dedupe_key,state,submitted_by,created_utc,updated_utc) VALUES ('crashjob00001',?,?,'ela','{}','k1','running',?,'t','t')",(ev["id"],iid,alice["id"]))
jm2=JobManager(s,workers=1)
row=[r for r in jm2.list(alice) if r["id"]=="crashjob00001"][0]
check("running job at crash -> interrupted on restart", row["state"]=="interrupted" and jm2.recovered==1)
check("interrupted job not silently re-run", row["analysis_id"] is None)
# bounded queue
small=JobManager(s,workers=1,max_queued=1)
with s.conn() as c:
    c.execute("INSERT INTO jobs(id,evidence_id,investigation_id,engine,params_json,dedupe_key,state,submitted_by,created_utc,updated_utc) VALUES ('fill000000001',?,?,'ela','{}','k2','queued',?,'t','t')",(ev["id"],iid,alice["id"]))
try: small.submit(alice,"pixel_stats",ev["id"]); full=False
except QueueFull: full=True
check("bounded queue rejects when full", full)
# DB-level duplicate protection (cross-process)
try:
    with s.conn() as c:
        c.execute("INSERT INTO jobs(id,evidence_id,investigation_id,engine,params_json,dedupe_key,state,submitted_by,created_utc,updated_utc) VALUES ('dup0000000001',?,?,'ela','{}','k2','running',?,'t','t')",(ev["id"],iid,alice["id"]))
    dbdup=False
except sqlite3.IntegrityError: dbdup=True
check("DB unique index blocks duplicate live job", dbdup)
check("audit chain intact", s.verify_audit_chain()["ok"])
print(ok,"passed",fail,"failed"); sys.exit(1 if fail else 0)
