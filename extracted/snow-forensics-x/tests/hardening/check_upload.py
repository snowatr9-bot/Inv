import os
import sys, os, io, tempfile, struct, zlib
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import numpy as np
from PIL import Image
from snowfx.security.upload import validate_upload, UploadRejected
ok=fail=0
def check(n,c):
    global ok,fail; print(("PASS" if c else "FAIL"),n); ok+=c; fail+=(not c)
d=tempfile.mkdtemp()
def w(name,data): p=os.path.join(d,name); open(p,"wb").write(data); return p
arr=(np.random.default_rng(0).random((64,64,3))*255).astype("uint8")
def enc(fmt):
    b=io.BytesIO(); Image.fromarray(arr).save(b,fmt); return b.getvalue()
def rej(path,name,status=None):
    try: validate_upload(path,name); return False
    except UploadRejected as e: return status is None or e.status==status
png,jpg=enc("PNG"),enc("JPEG")
check("valid png accepted", validate_upload(w("a.png",png),"a.png").format=="png")
check("valid jpeg accepted", validate_upload(w("a.jpg",jpg),"a.jpg").format=="jpeg")
check("valid bmp/gif/tiff/webp accepted", all(validate_upload(w("x."+e,enc(f)),"x."+e).format==k for e,f,k in [("bmp","BMP","bmp"),("gif","GIF","gif"),("tif","TIFF","tiff"),("webp","WEBP","webp")]))
check("png bytes named .jpg rejected (mismatch)", rej(w("b.jpg",png),"b.jpg",415))
check("no extension rejected", rej(w("noext",png),"noext",415))
check("random bytes rejected", rej(w("r.png",os.urandom(500)),"r.png",415))
check("text '<?php' named .png rejected", rej(w("s.png",b"<?php system($_GET[1]);"),"s.png",415))
check("'BM' text file not mistaken for bmp", rej(w("t.bmp",b"BM is not an image at all, just text"),"t.bmp",415))
check("truncated png rejected", rej(w("c.png",png[:len(png)//2]),"c.png",422))
check("truncated jpeg rejected", rej(w("c.jpg",jpg[:len(jpg)//2]),"c.jpg",422))
# decompression bomb: valid PNG header claiming 100000x100000
def chunk(t,dat): c=struct.pack(">I",len(dat))+t+dat; return c+struct.pack(">I",zlib.crc32(t+dat)&0xffffffff)
bomb=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",100000,100000,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(b"\x00"*100))+chunk(b"IEND",b"")
check("decompression bomb (10 Gpx header) rejected before decode", rej(w("bomb.png",bomb),"bomb.png",413))
# heic ftyp
heic=b"\x00\x00\x00\x18ftypheic"+b"\x00"*40
check("HEIC refused explicitly", rej(w("h.heic",heic),"h.heic",415))
# polyglot: jpeg followed by zip-ish trailer is still a valid jpeg (flagged by file_structure engine, not here)
check("jpeg with trailing data still accepted for analysis", validate_upload(w("p.jpg",jpg+b"PK\x03\x04junk"),"p.jpg").format=="jpeg")
print(ok,"passed",fail,"failed"); sys.exit(1 if fail else 0)
