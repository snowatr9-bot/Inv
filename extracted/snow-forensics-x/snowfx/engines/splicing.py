"""A3: Image splicing detection through local statistical inconsistency.

Independent tile-level measurements, each reported as its own finding (no combined score):
  * sharpness/blur level (variance of Laplacian, content-corrected),
  * colour & illumination continuity (CIE Lab a*, b*, L* tile means),
  * JPEG blocking-artifact strength on the 8x8 grid (JPEG sources),
  * edge-boundary artifacts: strength of step changes in the above feature maps along the borders of flagged clusters.
The noise-level cue lives in the `noise_residual` engine and compression-history cues in `double_jpeg`/`ela`.
"""
from __future__ import annotations

import cv2
import numpy as np

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Status
from .imgutil import is_jpeg, load_rgb
from .tileutil import compact_outliers, render_z, robust_z, tile_view


def blockiness_map(gray: np.ndarray, T: int) -> np.ndarray:
    """Per-tile ratio of mean gradient across 8x8 block boundaries to the mean gradient inside blocks (x and y)."""
    dx = np.abs(np.diff(gray, axis=1)); dy = np.abs(np.diff(gray, axis=0))
    h, w = gray.shape
    ny, nx = h // T, w // T
    out = np.zeros((ny, nx))
    for ty in range(ny):
        for tx in range(nx):
            sx = dx[ty * T:(ty + 1) * T, tx * T:(tx + 1) * T - 1]; sy = dy[ty * T:(ty + 1) * T - 1, tx * T:(tx + 1) * T]
            bx = sx[:, 7::8].mean() if sx[:, 7::8].size else 0; ix = np.delete(sx, np.arange(7, sx.shape[1], 8), axis=1).mean()
            by = sy[7::8, :].mean() if sy[7::8, :].size else 0; iy = np.delete(sy, np.arange(7, sy.shape[0], 8), axis=0).mean()
            out[ty, tx] = 0.5 * (bx / (ix + 1e-6) + by / (iy + 1e-6))
    return out


class SplicingEngine(BaseEngine):
    name = "splicing"
    version = "1.0.0"
    input_requirements = "Decodable raster image at least 128x128."
    default_params = {"tile": 32, "z_threshold": 4.0, "min_region_tiles": 4}
    limitations = [
        "Natural scenes legitimately contain regions with different sharpness, colour and lighting (depth of field, shadows, sky vs ground).",
        "Each cue is a statistical outlier test on tiles; it cannot establish that content came from another image.",
        "Splices matched in blur, colour and compression, or processed after pasting, may show no inconsistency.",
        "Blockiness analysis applies only to JPEG sources whose 8x8 grid has not been displaced or resampled.",
        "Outlier detection is suppressed when more than 35% of tiles are outliers (globally heterogeneous image).",
    ]

    def _run(self, ctx: RunContext, p):
        rgb = load_rgb(ctx.path)
        h, w = rgb.shape[:2]
        T = int(p["tile"])
        if min(h, w) < 128:
            raise UnsupportedInput("Image smaller than 128x128.")
        gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)
        lab = cv2.cvtColor(rgb, cv2.COLOR_RGB2LAB).astype(np.float32)
        ctx.progress(0.1, "tile features")
        lap = cv2.Laplacian(gray, cv2.CV_32F, ksize=3)
        lt = tile_view(lap, T)
        gt = tile_view(gray, T)
        ny, nx = lt.shape[:2]
        sharp = np.log(lt.var(axis=(1, 3)) + 1e-3)
        gmean = gt.mean(axis=(1, 3))
        feats = {"sharpness": (sharp, gmean, "Laplacian variance (log), intensity-corrected"),
                 "lightness": (tile_view(lab[..., 0], T).mean(axis=(1, 3)), None, "CIE L* tile mean"),
                 "chroma_a": (tile_view(lab[..., 1], T).mean(axis=(1, 3)), None, "CIE a* tile mean"),
                 "chroma_b": (tile_view(lab[..., 2], T).mean(axis=(1, 3)), None, "CIE b* tile mean")}
        jpeg = is_jpeg(ctx.path)
        if jpeg:
            feats["blockiness"] = (blockiness_map(gray, T), None, "8x8 boundary/interior gradient ratio")
        M = (f"{T}px tile features, robust z-score (median/MAD); compact clusters with |z|>{p['z_threshold']} and >= "
             f"{p['min_region_tiles']} tiles; suppressed when >35% of tiles are outliers.")
        findings, raw = [], {"tiles": [ny, nx], "features": {}}
        step = 0
        for name, (m, reg, desc) in feats.items():
            step += 1
            ctx.progress(0.2 + 0.7 * step / len(feats), name)
            z = robust_z(m, regress_on=reg)
            regs, info, het = compact_outliers(z, float(p["z_threshold"]), int(p["min_region_tiles"]), T, f"splice-{name}")
            art = render_z(ctx, f"splicing_{name}_z", z, T, f"Robust z of {desc}.", {"tile": T})
            # boundary step strength: mean |dz| on the perimeter of each cluster vs elsewhere
            bstep = []
            for r in regs:
                tx0, ty0, tx1, ty1 = r.x // T, r.y // T, (r.x + r.w) // T, (r.y + r.h) // T
                inside = z[ty0:ty1, tx0:tx1].mean()
                ring = np.concatenate([z[max(ty0 - 1, 0), tx0:tx1], z[min(ty1, ny - 1), tx0:tx1],
                                       z[ty0:ty1, max(tx0 - 1, 0)], z[ty0:ty1, min(tx1, nx - 1)]])
                bstep.append(float(abs(inside - ring.mean())))
            raw["features"][name] = {"heterogeneous": het, "clusters": info, "boundary_steps": bstep,
                                     "z_min": float(z.min()), "z_max": float(z.max())}
            meas = {"feature": desc, "clusters": info, "boundary_step_z": [round(b, 2) for b in bstep]}
            if het:
                findings.append(self.finding(ctx, Status.INCONCLUSIVE,
                    f"{name}: more than 35% of tiles are outliers; the image is globally heterogeneous for this cue.",
                    methodology=M, measurements=meas, artifacts=[art.name], params=p))
            elif regs:
                findings.append(self.finding(ctx, Status.ANOMALY,
                    f"{name}: {len(regs)} compact region(s) are inconsistent with the rest of the image "
                    f"(boundary step up to {max(bstep):.1f} robust SD).",
                    interpretation="A region with different sharpness/colour/compression statistics may have different origin or "
                                   "processing; natural scene structure can also produce this.",
                    methodology=M, measurements=meas, regions=regs, artifacts=[art.name], params=p))
            else:
                findings.append(self.finding(ctx, Status.NO_ANOMALY, f"{name}: no compact inconsistent region.", methodology=M,
                                             measurements=meas, artifacts=[art.name], params=p))
        ctx.progress(1.0, "done")
        return raw, findings


register(SplicingEngine())
