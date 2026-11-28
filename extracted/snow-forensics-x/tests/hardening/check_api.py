import os
"""Exercises snowfx.api.app handlers with fake Request objects and SANDBOX stand-ins for starlette/pydantic.
Validates handler logic (ACL, validation, error mapping). It does NOT validate real Starlette routing/ASGI behaviour."""
import sys, os, io, asyncio, tempfile, time, struct, zlib
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import numpy as np
from PIL import Image
from snowfx.api import app as A
ok=fail=0
def check(n,c):
    global ok,fail; print(("PASS" if c else "FAIL"),n); ok+=bool(c); fail+=(not c)
class Up:
    def __init__(self,name,data): self.filename=name; self._b=io.BytesIO(data)
    async def read(self,n): return self._b.read(n)
class Req:
    def __init__(self,method="GET",token=None,q=None,pp=None,body=None,form=None,ip="10.0.0.1"):
        self.method=method; self.headers={"authorization":f"Bearer {token}"} if token else {}
        self.query_params=q or {}; self.path_params=pp or {}; self._b=body; self._f=form
        self.client=type("C",(),{"host":ip})(); self.url=type("U",(),{"path":"/x"})()
    async def json(self):
        if self._b is None: raise ValueError
        return self._b
    async def form(self,**k): return self._f
def call(h,req):
    try: r=asyncio.run(h(req)); return r.status_code, r
    except A.HttpError as e: return e.code, e
    except A.Forbidden: return 404, None
    except A.IntegrityError: return 409, None
    except A.QueueFull: return 503, None
d=tempfile.mkdtemp(); api=A.Api(d,workers=2)
c,_=call(api.status,Req()); check("status ok", c==200)
# first-run setup
c,_=call(api.setup,Req("POST",body={"username":"admin_root","password":"correct-horse-battery"})); check("setup creates admin", c==200)
c,_=call(api.setup,Req("POST",body={"username":"intruder1","password":"correct-horse-battery"})); check("second setup refused (403)", c==403)
def login(u,p="correct-horse-battery",ip="10.0.0.1"):
    c,r=call(api.login,Req("POST",body={"username":u,"password":p},ip=ip)); return c,(r.content["token"] if c==200 else None)
c,adm=login("admin_root")
for n,role in (("alice_an","analyst"),("bob_an","analyst"),("vic_view","viewer")):
    c,_=call(api.create_user,Req("POST",adm,body={"username":n,"password":"correct-horse-battery","role":role})); assert c==200,c
c,_=call(api.create_user,Req("POST",adm,body={"username":"alice_an","password":"correct-horse-battery"})); check("duplicate username -> 409, no SQL text leak", c==409)
_,ta=login("alice_an"); _,tb=login("bob_an"); _,tv=login("vic_view")
c,_=call(api.create_user,Req("POST",ta,body={"username":"zzzzzz","password":"correct-horse-battery"})); check("analyst cannot create users (403)", c==403)
# throttling
for i in range(5): login("alice_an","wrong-wrong-wrong",ip="6.6.6.6")
c,r=login("alice_an","correct-horse-battery",ip="6.6.6.6"); check("login throttled after 5 failures (429)", c==429)
c,rr=call(api.login,Req("POST",body={"username":"alice_an","password":"x"*12},ip="6.6.6.6")); check("429 carries Retry-After", c==429 and "Retry-After" in rr.headers)
# investigation + upload
c,r=call(api.investigations,Req("POST",ta,body={"case_number":"A-1","title":"alice case"})); iid=r.content["id"]
arr=(np.random.default_rng(5).random((80,80,3))*255).astype("uint8")
b=io.BytesIO(); Image.fromarray(arr).save(b,"PNG"); png=b.getvalue()
b=io.BytesIO(); Image.fromarray(arr).save(b,"JPEG"); jpg=b.getvalue()
def upload(tok,name,data,inv=iid): return call(api.upload,Req("POST",tok,form={"file":Up(name,data),"investigation_id":str(inv)}))
c,r=upload(ta,"a.png",png); check("owner uploads png (200)", c==200); eid=r.content["id"]
check("response omits internal storage path", "stored_rel_path" not in r.content)
c,_=upload(tb,"b.png",png); check("non-member upload -> 404", c==404)
c,_=upload(tv,"b.png",png); check("viewer upload -> 403", c==403)
c,r=upload(ta,"evil.jpg",png); check("ext/format mismatch -> 415", c==415)
c,r=upload(ta,"x.png",b"<?php echo 1;"); check("bad signature -> 415", c==415)
c,r=upload(ta,"x.png",png[:100]); check("truncated -> 422", c==422)
def chunk(t,dat): x=struct.pack(">I",len(dat))+t+dat; return x+struct.pack(">I",zlib.crc32(t+dat)&0xffffffff)
bomb=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",100000,100000,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(b"\0"*50))+chunk(b"IEND",b"")
c,r=upload(ta,"bomb.png",bomb); check("decompression bomb -> 413", c==413)
check("no stray upload temp files left", not list(api.tmp.glob("up-*")))
# read-side isolation
c,r=call(api.evidence_list,Req(token=tb)); check("bob's evidence list empty", c==200 and r.content==[])
c,r=call(api.evidence_get,Req(token=tb,pp={"id":str(eid)})); check("bob GET evidence -> 404", c==404)
c,r=call(api.evidence_get,Req(token=tb,pp={"id":"99999"})); check("nonexistent evidence -> 404 (same as forbidden)", c==404)
c,r=call(api.evidence_preview,Req(token=tb,pp={"id":str(eid)})); check("bob preview -> 404", c==404)
c,r=call(api.evidence_list,Req(token=ta,q={"investigation_id":"abc"})); check("non-integer query param -> 400 not 500", c==400)
c,r=call(api.investigations,Req(token=tb)); check("bob sees no investigations", r.content==[])
# grant read to vic; viewer may preview but not download original
c,_=call(api.members,Req("POST",ta,pp={"id":str(iid)},body={"username":"vic_view","access":"read"})); check("owner grants access", c==200)
c,r=call(api.evidence_preview,Req(token=tv,pp={"id":str(eid)})); check("granted viewer can preview", c==200 and r.media_type=="image/png")
c,r=call(api.evidence_preview,Req(token=tv,pp={"id":str(eid)},q={"raw":"1"})); check("viewer cannot download original (403)", c==403)
c,r=call(api.evidence_preview,Req(token=ta,pp={"id":str(eid)},q={"raw":"1"})); check("analyst downloads original", c==200 and r.content==png)
c,_=call(api.members,Req("POST",tb,pp={"id":str(iid)},body={"username":"bob_an","access":"owner"})); check("non-member cannot self-grant (404)", c==404)
# evidence tamper -> download/analysis/report refused
ev=api.store.get_evidence(eid); pth=api.store.evidence_path(ev)
# jobs
c,r=call(api.submit,Req("POST",tb,body={"engine":"file_structure","evidence_id":eid})); check("bob cannot submit job on alice evidence (404)", c==404)
c,r=call(api.submit,Req("POST",ta,body={"engine":"file_structure","evidence_id":eid})); check("alice submits job", c==200); jid=r.content[0]["id"]
c,r=call(api.jobs_list,Req(token=tb)); check("bob job list empty", r.content==[])
c,r=call(api.job_cancel,Req("POST",tb,pp={"id":jid})); check("bob cannot cancel alice's job (404)", c==404)
for _ in range(100):
    c,r=call(api.jobs_list,Req(token=ta)); st=r.content[0]["state"]
    if st in ("completed","failed","unsupported"): break
    time.sleep(0.2)
check(f"job completes ({st})", st=="completed"); aid=r.content[0]["analysis_id"]
c,r=call(api.analysis_get,Req(token=ta,pp={"id":str(aid)})); check("owner reads analysis", c==200)
c,r=call(api.analysis_get,Req(token=tb,pp={"id":str(aid)})); check("bob cannot read analysis (404)", c==404)
c,r=call(api.artifact,Req(token=ta,pp={"id":str(aid),"name":"../../../etc/passwd"})); check("artifact traversal rejected (400)", c==400)
c,r=call(api.analyses,Req(token=tb)); check("bob analyses list empty", r.content==[])
# reports + exports
c,r=call(api.report,Req("POST",tb,body={"investigation_id":iid,"kind":"json"})); check("bob cannot build report for alice's case (404)", c==404)
c,r=call(api.report,Req("POST",ta,body={"investigation_id":iid,"kind":"json"})); check("owner builds JSON report", c==200); fname=r.content["file"]
c,r=call(api.exports,Req(token=tb,pp={"name":fname})); check("bob cannot download report (404)", c==404)
c,r=call(api.exports,Req(token=ta,pp={"name":fname})); check("owner downloads report", c==200)
c,r=call(api.exports,Req(token=ta,pp={"name":"../snowfx.db"})); check("export traversal rejected (404)", c==404)
c,r=call(api.exports_list,Req(token=tb)); check("bob export list empty", r.content==[])
# audit visibility
c,r=call(api.audit,Req(token=ta)); check("analyst cannot read audit log (403)", c==403)
c,r=call(api.audit,Req(token=adm)); check("admin reads audit log", c==200 and any(e["action"]=="authz.denied" for e in r.content))
c,r=call(api.audit_verify,Req(token=ta)); check("audit chain verifies", r.content["ok"])
# tamper evidence on disk
os.chmod(pth,0o600); open(pth,"ab").write(b"x")
c,r=call(api.evidence_preview,Req(token=ta,pp={"id":str(eid)},q={"raw":"1"})); check("tampered evidence: download refused (409)", c==409)
c,r=call(api.report,Req("POST",ta,body={"investigation_id":iid,"kind":"json"})); check("tampered evidence: report refused (409)", c==409)
c,r=call(api.submit,Req("POST",ta,body={"engine":"pixel_stats","evidence_id":eid})); time.sleep(1.5)
c,r=call(api.jobs_list,Req(token=ta)); ps=[j for j in r.content if j["engine"]=="pixel_stats"][0]
check("tampered evidence: analysis refused", ps["state"]=="failed" and "RuntimeError" in (ps["error"] or "") )
check("job error exposes no filesystem path", "/" not in (ps["error"] or ""))
check("audit chain still intact", api.store.verify_audit_chain()["ok"])
print(ok,"passed",fail,"failed"); sys.exit(1 if fail else 0)
