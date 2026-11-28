"""Deterministic benchmark dataset with documented ground truth.

IMPORTANT: every image here is SYNTHETIC (generated from seeded smooth gradients + multi-scale
texture + Gaussian noise, see tests/conftest.synth_scene). Results therefore measure whether each
detector responds to the specific, controlled manipulation, NOT how it performs on real photographs.
Real-world validation requires public datasets (see docs/validation.md for acquisition instructions).
"""
from __future__ import annotations

import io
import json
import os
import sys

import cv2
import numpy as np
from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.conftest import synth_scene  # noqa: E402

N = 12   # positives and negatives per detector


def _png(arr, path):
    Image.fromarray(arr).save(path)


def _jpg(arr, path, q=90):
    Image.fromarray(arr).save(path, quality=q, subsampling=0)


def _bayer(rgb):
    h, w, _ = rgb.shape
    m = np.zeros((h, w), np.uint8)
    m[0::2, 0::2] = rgb[0::2, 0::2, 0]; m[0::2, 1::2] = rgb[0::2, 1::2, 1]
    m[1::2, 0::2] = rgb[1::2, 0::2, 1]; m[1::2, 1::2] = rgb[1::2, 1::2, 2]
    return cv2.cvtColor(m, cv2.COLOR_BAYER_BG2RGB)


def _noisy(seed, sigma, w=640, h=480):
    base = synth_scene(w, h, seed).astype(np.float32)
    return np.clip(base + np.random.default_rng(seed + 9000).normal(0, sigma, base.shape), 0, 255).astype(np.uint8)


def build(root: str) -> dict:
    os.makedirs(root, exist_ok=True)
    gt: list[dict] = []

    def add(det, label, path, kind, extra=None):
        gt.append({"detector": det, "label": label, "file": os.path.relpath(path, root), "kind": kind, **(extra or {})})

    def P(det, name):
        d = os.path.join(root, det); os.makedirs(d, exist_ok=True); return os.path.join(d, name)

    for i in range(N):
        s = 100 + i
        # ---- copy-move
        base = synth_scene(640, 480, s)
        _png(base, P("copy_move", f"neg{i}.png")); add("copy_move", 0, P("copy_move", f"neg{i}.png"), "clean")
        a = base.copy(); sz = 80 + 4 * i; sx, sy = 40 + 5 * i, 50 + 3 * i
        patch = a[sy:sy + sz, sx:sx + sz].copy(); kind = "plain-copy"
        if i % 3 == 1:
            patch = cv2.resize(patch, None, fx=1.2, fy=1.2, interpolation=cv2.INTER_CUBIC); kind = "copy+scale1.2"
        elif i % 3 == 2:
            M = cv2.getRotationMatrix2D((sz / 2, sz / 2), 15, 1.0); patch = cv2.warpAffine(patch, M, (sz, sz), borderMode=cv2.BORDER_REFLECT); kind = "copy+rotate15"
        ph, pw = patch.shape[:2]; dx, dy = 380 + 3 * i, 240 + 2 * i
        a[dy:dy + ph, dx:dx + pw] = patch
        _png(a, P("copy_move", f"pos{i}.png")); add("copy_move", 1, P("copy_move", f"pos{i}.png"), kind)
        # ---- splicing (donor with different noise level = different 'camera ISO')
        host = _noisy(s, 1.5); donor = _noisy(s + 500, 7.0)
        _png(host, P("splicing", f"neg{i}.png")); add("splicing", 0, P("splicing", f"neg{i}.png"), "clean")
        sp = host.copy(); y, x = 120 + 5 * i, 150 + 7 * i; sp[y:y + 128, x:x + 128] = donor[y:y + 128, x:x + 128]
        _png(sp, P("splicing", f"pos{i}.png")); add("splicing", 1, P("splicing", f"pos{i}.png"), "paste-from-noisier-source")
        # ---- noise residual (local added noise) and pixel_stats (local blur)
        c = synth_scene(512, 384, s)
        for det in ("noise_residual", "pixel_stats"):
            _png(c, P(det, f"neg{i}.png")); add(det, 0, P(det, f"neg{i}.png"), "clean")
        n = c.copy(); y, x = 100 + 4 * i, 120 + 6 * i
        n[y:y + 128, x:x + 128] = np.clip(n[y:y + 128, x:x + 128].astype(np.float32) + np.random.default_rng(s).normal(0, 8, (128, 128, 3)), 0, 255).astype(np.uint8)
        _png(n, P("noise_residual", f"pos{i}.png")); add("noise_residual", 1, P("noise_residual", f"pos{i}.png"), "local-gaussian-noise-sigma8")
        b = c.copy(); b[y:y + 128, x:x + 128] = cv2.GaussianBlur(b[y:y + 128, x:x + 128], (0, 0), 2.0)
        _png(b, P("pixel_stats", f"pos{i}.png")); add("pixel_stats", 1, P("pixel_stats", f"pos{i}.png"), "local-blur-sigma2")
        # ---- ELA: region from a different compression history pasted into a q75 base, saved at q90
        lo = io.BytesIO(); Image.fromarray(synth_scene(512, 384, s)).save(lo, "JPEG", quality=75, subsampling=0)
        lo_arr = np.array(Image.open(io.BytesIO(lo.getvalue())))
        _jpg(c, P("ela", f"neg{i}.jpg"), 90); add("ela", 0, P("ela", f"neg{i}.jpg"), "single-save-q90")
        hi = synth_scene(512, 384, s + 700); e = lo_arr.copy(); e[y:y + 128, x:x + 128] = hi[y:y + 128, x:x + 128]
        _jpg(e, P("ela", f"pos{i}.jpg"), 90); add("ela", 1, P("ela", f"pos{i}.jpg"), "q75-base-with-pasted-uncompressed-region")
        # ---- double JPEG
        _jpg(c, P("double_jpeg", f"neg{i}.jpg"), 90); add("double_jpeg", 0, P("double_jpeg", f"neg{i}.jpg"), "single-q90")
        t = io.BytesIO(); Image.fromarray(c).save(t, "JPEG", quality=[70, 75, 80][i % 3], subsampling=0); t.seek(0)
        _jpg(np.array(Image.open(t)), P("double_jpeg", f"pos{i}.jpg"), 90); add("double_jpeg", 1, P("double_jpeg", f"pos{i}.jpg"), f"double-q{[70,75,80][i%3]}-then-q90")
        # ---- resampling
        _png(synth_scene(512, 384, s), P("resampling", f"neg{i}.png")); add("resampling", 0, P("resampling", f"neg{i}.png"), "native-size")
        big = synth_scene(410, 307, s); rs = cv2.resize(big, (512, 384), interpolation=cv2.INTER_CUBIC if i % 2 else cv2.INTER_LINEAR)
        _png(rs, P("resampling", f"pos{i}.png")); add("resampling", 1, P("resampling", f"pos{i}.png"), "upscaled-x1.25")
        # ---- CFA (anomaly = resized patch pasted into demosaiced image)
        cf = _bayer(synth_scene(640, 480, s))
        _png(cf, P("cfa", f"neg{i}.png")); add("cfa", 0, P("cfa", f"neg{i}.png"), "clean-bayer")
        sp = cf.copy(); yy, xx = 220 + 4 * i, 280 + 5 * i
        sp[yy:yy + 160, xx:xx + 160] = cv2.resize(cf[60:160, 60:160], (160, 160), interpolation=cv2.INTER_CUBIC)
        _png(sp, P("cfa", f"pos{i}.png")); add("cfa", 1, P("cfa", f"pos{i}.png"), "resized-patch-in-bayer")
        # ---- steganography (LSB replacement, rate 100% / 50%)
        cover = _noisy(s, 2.0, 512, 384)
        _png(cover, P("steganography", f"neg{i}.png")); add("steganography", 0, P("steganography", f"neg{i}.png"), "cover")
        rng = np.random.default_rng(s); st = cover.copy(); rate = 1.0 if i % 2 == 0 else 0.5
        m = rng.random(st.shape) < rate; bits = rng.integers(0, 2, st.shape).astype(np.uint8)
        st = np.where(m, (st & 0xFE) | bits, st).astype(np.uint8)
        _png(st, P("steganography", f"pos{i}.png")); add("steganography", 1, P("steganography", f"pos{i}.png"), f"lsb-replacement-rate{rate}")
        # ---- file structure
        ok = P("file_structure", f"neg{i}.jpg"); _jpg(c, ok, 90); add("file_structure", 0, ok, "valid-jpeg", {"name": f"neg{i}.jpg"})
        raw = open(ok, "rb").read(); badp = P("file_structure", f"pos{i}.jpg")
        mode = i % 3
        if mode == 0:
            open(badp, "wb").write(raw[: int(len(raw) * 0.7)]); kind = "truncated-70pct"; name = f"pos{i}.jpg"
        elif mode == 1:
            open(badp, "wb").write(raw + b"PK\x03\x04hidden-trailer-data" * 4); kind = "trailing-data-after-EOI"; name = f"pos{i}.jpg"
        else:
            pp = io.BytesIO(); Image.fromarray(c).save(pp, "PNG"); open(badp, "wb").write(pp.getvalue()); kind = "png-bytes-with-jpg-extension"; name = f"pos{i}.jpg"
        add("file_structure", 1, badp, kind, {"name": name})
        # ---- metadata
        from PIL.ExifTags import Base
        for lab, sw, dt in ((0, None, ("2024:05:01 10:00:00", "2024:05:01 10:00:00")), (1, "Adobe Photoshop 25.0", ("2024:05:01 10:00:00", "2024:07:09 18:30:00"))):
            ex = Image.Exif(); ex[Base.Make] = "TestCam"; ex[Base.Model] = "T1"
            if sw:
                ex[Base.Software] = sw
            ex[Base.DateTime] = dt[1]
            pth = P("metadata", f"{'pos' if lab else 'neg'}{i}.jpg"); Image.fromarray(c).save(pth, quality=90, exif=ex)
            add("metadata", lab, pth, "editing-software-tag+modified-after-capture" if lab else "plain-camera-exif")
    # ---- PRNU: 6 refs from sensor A; tests: same sensor (pos) vs other sensor (neg)
    rng = np.random.default_rng(5)
    KA = rng.normal(0, 0.03, (384, 512)).astype(np.float32); KB = rng.normal(0, 0.03, (384, 512)).astype(np.float32)

    def cam(seed, K):
        sc = synth_scene(512, 384, seed).astype(np.float32)
        return np.clip(sc * (1 + K[..., None]) + np.random.default_rng(seed + 100).normal(0, 1.5, sc.shape), 0, 255).astype(np.uint8)
    refs = []
    for i in range(6):
        pth = P("prnu", f"ref{i}.png"); _png(cam(10 + i, KA), pth); refs.append(os.path.relpath(pth, root))
    for i in range(N):
        _png(cam(200 + i, KA), P("prnu", f"pos{i}.png")); add("prnu", 1, P("prnu", f"pos{i}.png"), "same-sensor", {"refs": refs})
        _png(cam(300 + i, KB), P("prnu", f"neg{i}.png")); add("prnu", 0, P("prnu", f"neg{i}.png"), "different-sensor", {"refs": refs})
    with open(os.path.join(root, "ground_truth.json"), "w") as fh:
        json.dump({"generator": "bench/datasets.py", "synthetic": True, "n_per_class": N, "items": gt}, fh, indent=1)
    return {"items": len(gt)}


if __name__ == "__main__":
    print(build(sys.argv[1] if len(sys.argv) > 1 else "bench/data"))
