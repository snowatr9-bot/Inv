"""A1: Error Level Analysis.

ELA recompresses the image at a known JPEG quality and visualises |original - recompressed|.
Regions whose error level differs sharply from their surroundings *may* have a different
compression history. ELA is a heuristic: high-contrast edges, saturated areas and texture all
raise error level independent of editing. Brightness alone is never treated as proof.
"""
from __future__ import annotations

import io

import cv2
import numpy as np
from PIL import Image
from scipy import ndimage

from ..core.engine import BaseEngine, RunContext, register
from ..core.models import Region, Status
from .imgutil import is_jpeg, load_rgb, sniff_format
from .jpegcoef import decode_coefficients, estimate_quality


def jet(v: np.ndarray) -> np.ndarray:
    """Map [0,1] float to an RGB heatmap (OpenCV JET)."""
    g = (np.clip(v, 0, 1) * 255).astype(np.uint8)
    return cv2.cvtColor(cv2.applyColorMap(g, cv2.COLORMAP_JET), cv2.COLOR_BGR2RGB)


class ELAEngine(BaseEngine):
    name = "ela"
    version = "1.0.0"
    input_requirements = "Decodable raster image. Most meaningful for JPEG sources."
    default_params = {"quality": 90, "block": 16, "z_threshold": 4.0, "min_region_blocks": 6, "scale": "auto"}
    limitations = [
        "ELA is heuristic: edges, texture, saturation and prior recompression all change error level.",
        "Images saved at or below the recompression quality, or resaved many times, can show uniform low error "
        "regardless of editing.",
        "Lossless sources (PNG/BMP/TIFF) have no JPEG history, so ELA contrast is not interpretable.",
        "Error level brightness alone is not proof of manipulation.",
    ]

    def _run(self, ctx: RunContext, p):
        rgb = load_rgb(ctx.path)
        h, w = rgb.shape[:2]
        fmt = sniff_format(ctx.path)[0]
        ctx.progress(0.1, "recompressing")
        buf = io.BytesIO()
        Image.fromarray(rgb).save(buf, "JPEG", quality=int(p["quality"]), subsampling=0)
        re = np.array(Image.open(io.BytesIO(buf.getvalue())).convert("RGB"))
        ctx.progress(0.4, "difference map")
        diff = np.abs(rgb.astype(np.int16) - re.astype(np.int16)).astype(np.float32)
        err = diff.max(axis=2)                                   # per-pixel max channel error (0..255)
        mx = float(err.max()) or 1.0
        scale_max = mx if p["scale"] == "auto" else float(p["scale"])
        vis = jet(err / scale_max)
        art_map = ctx.save_png("ela_heatmap", vis, legend="JET colormap: blue=0 error, red=scale max.",
                               scale=f"0 .. {scale_max:.1f} grey levels (max abs channel difference)",
                               parameters={"recompress_quality": p["quality"]},
                               explanation="Absolute difference between the image and its JPEG recompression.")
        ctx.progress(0.6, "region statistics")
        B = int(p["block"])
        hb, wb = h // B, w // B
        trim = err[:hb * B, :wb * B].reshape(hb, B, wb, B)
        bm = trim.mean(axis=(1, 3))
        med = float(np.median(bm)); mad = float(np.median(np.abs(bm - med))) * 1.4826 or 1e-6
        z = (bm - med) / mad
        mask = z > float(p["z_threshold"])
        lab, n = ndimage.label(mask)
        regions, rinfo = [], []
        for i in range(1, n + 1):
            ys, xs = np.where(lab == i)
            if len(ys) < int(p["min_region_blocks"]):
                continue
            r = Region(x=int(xs.min() * B), y=int(ys.min() * B), w=int((xs.max() - xs.min() + 1) * B),
                       h=int((ys.max() - ys.min() + 1) * B), label=f"ELA-high-{i}")
            regions.append(r)
            rinfo.append({"blocks": int(len(ys)), "mean_error": float(bm[lab == i].mean()),
                          "max_z": float(z[lab == i].max()), "region": r.model_dump()})
        overlay = rgb.copy()
        for r in regions:
            cv2.rectangle(overlay, (r.x, r.y), (r.x + r.w, r.y + r.h), (255, 0, 0), 2)
        art_ov = ctx.save_png("ela_regions", overlay, legend="Red rectangles: block clusters with robust z-score above threshold.",
                              scale=f"z > {p['z_threshold']} (median/MAD over {B}px block means)",
                              parameters={"block": B, "z_threshold": p["z_threshold"]})
        raw = {"image_size": [w, h], "format": fmt, "mean_error": float(err.mean()), "max_error": mx,
               "block_mean_median": med, "block_mean_mad": mad, "block_count": int(hb * wb),
               "regions": rinfo, "histogram_of_error": np.bincount(err.astype(np.uint8).ravel(), minlength=256)[:64].tolist()}
        src_q = None
        if is_jpeg(ctx.path):
            try:
                jd = decode_coefficients(ctx.path)
                src_q = estimate_quality(jd.qtables[jd.components[0].tq])["quality"]
            except Exception:                                    # noqa: BLE001 - quality is informational only
                src_q = None
        raw["source_jpeg_quality_estimate"] = src_q
        M = (f"Recompress at JPEG quality {p['quality']} (4:4:4), take max-channel absolute difference, "
             f"aggregate to {B}px blocks, flag clusters with robust z-score > {p['z_threshold']}.")
        ctx.progress(0.9, "findings")
        meas = {"recompress_quality": p["quality"], "source_quality_estimate": src_q, "flagged_regions": len(regions)}
        findings = []
        if fmt != "jpeg":
            findings.append(self.finding(ctx, Status.INCONCLUSIVE,
                f"Source is {fmt.upper()} (lossless or non-JPEG); ELA contrast has no defined compression-history meaning.",
                methodology=M, measurements=meas, artifacts=[art_map.name], params=p))
        elif src_q is not None and src_q <= int(p["quality"]) - 15 and not regions:
            findings.append(self.finding(ctx, Status.INCONCLUSIVE,
                f"Source quality (~{src_q}) is far below the recompression quality; ELA sensitivity is reduced.",
                methodology=M, measurements=meas, artifacts=[art_map.name], params=p))
        elif regions:
            findings.append(self.finding(ctx, Status.ANOMALY,
                f"{len(regions)} compact region(s) have error level >{p['z_threshold']} robust SDs above the image median.",
                interpretation="Consistent with a differing compression history in those regions, but also with high-contrast "
                               "content. Corroborate with double-JPEG, noise and copy-move engines.",
                methodology=M, measurements={**meas, "regions": rinfo}, regions=regions,
                artifacts=[art_map.name, art_ov.name], params=p))
        else:
            findings.append(self.finding(ctx, Status.NO_ANOMALY,
                "No compact region departs strongly from the median error level.", methodology=M,
                measurements=meas, artifacts=[art_map.name], params=p))
        ctx.progress(1.0, "done")
        return raw, findings


register(ELAEngine())
