"""A6: Noise residual analysis (local noise estimation, residual maps, region comparison).

Local noise sigma is estimated with Immerkaer's Laplacian-based estimator on each tile, after
discarding strong-edge pixels. Because sensor noise depends on intensity, log(sigma) is regressed
on tile mean intensity and the *regression residual* is tested for compact outlying regions.
"""
from __future__ import annotations

import cv2
import numpy as np
from scipy import ndimage

from ..core.engine import BaseEngine, RunContext, register
from ..core.models import Region, Status
from .ela import jet
from .imgutil import load_gray

LAP = np.array([[1, -2, 1], [-2, 4, -2], [1, -2, 1]], np.float32)


def immerkaer_sigma(tile: np.ndarray, edge_pct: float = 85.0) -> float:
    r = cv2.filter2D(tile, cv2.CV_32F, LAP, borderType=cv2.BORDER_REFLECT)[1:-1, 1:-1]
    gx = cv2.Sobel(tile, cv2.CV_32F, 1, 0)[1:-1, 1:-1]; gy = cv2.Sobel(tile, cv2.CV_32F, 0, 1)[1:-1, 1:-1]
    g = np.hypot(gx, gy)
    keep = g <= np.percentile(g, edge_pct)
    if keep.sum() < 64:
        return float("nan")
    # robust (MAD) form of the Immerkaer estimator; normalisation constant 6 for this kernel
    return float(1.4826 * np.median(np.abs(r[keep] - np.median(r[keep]))) / 6.0)


class NoiseResidualEngine(BaseEngine):
    name = "noise_residual"
    version = "1.0.0"
    input_requirements = "Decodable raster image at least 128x128."
    default_params = {"tile": 32, "z_threshold": 3.5, "min_region_tiles": 4}
    limitations = [
        "Noise level varies with content, exposure and in-camera processing; JPEG quantization suppresses noise unevenly.",
        "Denoising, resizing or heavy compression applied uniformly can hide local inconsistencies.",
        "A region with different noise statistics can be authentic (e.g. different exposure, shadow vs highlight, "
        "or out-of-focus areas); it is evidence of inconsistency, not of editing.",
    ]

    def _run(self, ctx: RunContext, p):
        g = load_gray(ctx.path).astype(np.float32)
        h, w = g.shape
        T = int(p["tile"])
        if h < 128 or w < 128:
            from ..core.engine import UnsupportedInput
            raise UnsupportedInput("Image smaller than 128x128.")
        ctx.progress(0.1, "residual extraction")
        resid = g - cv2.GaussianBlur(g, (0, 0), 1.0)
        rv = np.clip(np.abs(resid) * 12.0, 0, 255).astype(np.uint8)
        a_res = ctx.save_png("noise_residual", rv, legend="Greyscale |image - Gaussian(σ=1) image| × 12 (clipped).",
                             scale="0 .. 21.2 grey levels (255/12)", parameters={"sigma": 1.0})
        ny, nx = h // T, w // T
        sig = np.full((ny, nx), np.nan); mean = np.zeros((ny, nx))
        for ty in range(ny):
            ctx.progress(0.1 + 0.6 * ty / ny, "local noise estimation")
            for tx in range(nx):
                t = g[ty * T:(ty + 1) * T, tx * T:(tx + 1) * T]
                sig[ty, tx] = immerkaer_sigma(t); mean[ty, tx] = t.mean()
        ok = np.isfinite(sig) & (sig > 0)
        ls = np.where(ok, np.log(np.where(ok, sig, 1.0)), np.nan)
        if ok.sum() < 12:
            return {"tiles_valid": int(ok.sum())}, [self.finding(
                ctx, Status.INCONCLUSIVE, "Too few valid (non-flat, non-saturated) tiles to compare noise.",
                methodology="Immerkaer local sigma.", params=p)]
        A = np.vstack([mean[ok], np.ones(ok.sum())]).T
        coef, *_ = np.linalg.lstsq(A, ls[ok], rcond=None)
        res = np.where(ok, ls - (coef[0] * mean + coef[1]), np.nan)
        med = np.nanmedian(res); mad = np.nanmedian(np.abs(res - med)) * 1.4826 or 1e-6
        z = (res - med) / mad
        mask = np.nan_to_num(np.abs(z), nan=0) > float(p["z_threshold"])
        lab, n = ndimage.label(mask)
        regions, info = [], []
        for i in range(1, n + 1):
            ys, xs = np.where(lab == i)
            if len(ys) < int(p["min_region_tiles"]):
                continue
            r = Region(x=int(xs.min() * T), y=int(ys.min() * T), w=int((xs.max() - xs.min() + 1) * T),
                       h=int((ys.max() - ys.min() + 1) * T), label=f"noise-outlier-{i}")
            regions.append(r)
            info.append({"tiles": int(len(ys)), "mean_sigma": float(np.nanmean(sig[lab == i])),
                         "mean_z": float(np.nanmean(z[lab == i])), "region": r.model_dump()})
        zz = np.nan_to_num(z, nan=0.0)
        zc = float(max(6.0, np.abs(zz).max()))
        vis = np.where(np.isfinite(z)[..., None], jet((zz + zc) / (2 * zc)), 0).astype(np.uint8)
        vis = cv2.resize(vis, (nx * 12, ny * 12), interpolation=cv2.INTER_NEAREST)
        a_map = ctx.save_png("noise_inconsistency_map", vis,
                             legend="Diverging JET: robust z-score of log noise σ after removing dependence on mean intensity.",
                             scale=f"{-zc:.1f} (blue) .. +{zc:.1f} (red); 0 = typical", parameters={"tile": T})
        sv = np.nan_to_num(sig, nan=0.0); sv = cv2.resize(jet(sv / max(float(sv.max()), 1e-6)), (nx * 12, ny * 12),
                                                          interpolation=cv2.INTER_NEAREST)
        a_var = ctx.save_png("noise_sigma_map", sv, legend="JET of local noise σ per tile.",
                             scale=f"0 .. {float(np.nanmax(sig)):.2f} grey levels")
        raw = {"tiles": [int(ny), int(nx)], "tiles_valid": int(ok.sum()), "sigma_median": float(np.nanmedian(sig)),
               "sigma_min": float(np.nanmin(sig)), "sigma_max": float(np.nanmax(sig)),
               "intensity_regression": {"slope": float(coef[0]), "intercept": float(coef[1])},
               "robust_scale_of_residual": float(mad), "regions": info}
        M = (f"Immerkaer MAD Laplacian σ per {T}px tile (top 15% gradient pixels excluded); log σ regressed on tile mean; "
             f"compact clusters of |robust z| > {p['z_threshold']} reported.")
        meas = {"valid_tiles": int(ok.sum()), "flagged_regions": len(regions), "median_sigma": float(np.nanmedian(sig))}
        if regions:
            f = [self.finding(ctx, Status.ANOMALY,
                 f"{len(regions)} compact region(s) have noise level inconsistent with the rest of the image (|z|>{p['z_threshold']}).",
                 interpretation="May indicate content of different origin or different processing, or natural variation (focus, exposure).",
                 methodology=M, measurements={**meas, "regions": info}, regions=regions,
                 artifacts=[a_map.name, a_var.name, a_res.name], params=p)]
        else:
            f = [self.finding(ctx, Status.NO_ANOMALY, "Noise level is statistically consistent across tiles.",
                              methodology=M, measurements=meas, artifacts=[a_map.name, a_var.name], params=p)]
        ctx.progress(1.0, "done")
        return raw, f


register(NoiseResidualEngine())
