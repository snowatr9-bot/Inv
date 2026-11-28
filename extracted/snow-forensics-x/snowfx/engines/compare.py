"""Engine F: Image comparison lab (server side measurements).

Compares the evidence image against a second image (params.other_path). Everything is computed on
in-memory working copies; neither file is modified. Optional registration (ORB + RANSAC, similarity
or homography) is applied to a working copy and its transform is recorded.

Findings use the shared status vocabulary: 'No Anomaly Detected' = pixel-identical after the stated
processing; 'Anomaly Detected' = measurable differences (this is a *difference*, not an accusation).
"""
from __future__ import annotations

import cv2
import numpy as np
from skimage.metrics import structural_similarity

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Region, Status
from .ela import jet
from .imgutil import load_rgb


def register_images(a: np.ndarray, b: np.ndarray, model: str = "similarity"):
    """Estimate transform mapping b onto a. Returns (warped_b, 3x3 matrix, inliers, n_matches) or None."""
    ga = cv2.cvtColor(a, cv2.COLOR_RGB2GRAY); gb = cv2.cvtColor(b, cv2.COLOR_RGB2GRAY)
    orb = cv2.ORB_create(5000)
    ka, da = orb.detectAndCompute(ga, None); kb, db = orb.detectAndCompute(gb, None)
    if da is None or db is None or len(ka) < 12 or len(kb) < 12:
        return None
    m = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True).match(db, da)
    if len(m) < 12:
        return None
    src = np.float32([kb[x.queryIdx].pt for x in m]); dst = np.float32([ka[x.trainIdx].pt for x in m])
    if model == "homography":
        H, inl = cv2.findHomography(src, dst, cv2.RANSAC, 3.0)
    else:
        A, inl = cv2.estimateAffinePartial2D(src, dst, method=cv2.RANSAC, ransacReprojThreshold=3.0)
        H = None if A is None else np.vstack([A, [0, 0, 1]])
    if H is None or inl is None or int(inl.sum()) < 10:
        return None
    warped = cv2.warpPerspective(b, H, (a.shape[1], a.shape[0]), flags=cv2.INTER_LINEAR)
    return warped, H, int(inl.sum()), len(m)


class CompareEngine(BaseEngine):
    name = "compare"
    version = "1.0.0"
    input_requirements = "params.other_path: a second decodable image."
    default_params = {"other_path": "", "register": "none", "diff_threshold": 0, "min_region_px": 16}
    limitations = [
        "Different dimensions without registration are compared on the common top-left overlap only.",
        "SSIM is computed on luminance with a 7x7 uniform window; it is a similarity measure, not a "
        "forensic verdict.",
        "Registration (ORB+RANSAC) can fail on low-texture images and resamples the working copy, which "
        "itself alters pixel values; registered-diff numbers reflect that interpolation.",
    ]

    def _run(self, ctx: RunContext, p):
        other = p.get("other_path")
        if not other:
            raise UnsupportedInput("compare requires params.other_path.")
        a = load_rgb(ctx.path); b = load_rgb(other)
        raw = {"size_a": list(a.shape[1::-1]), "size_b": list(b.shape[1::-1]), "registration": None}
        mode = p["register"]
        if mode in ("similarity", "homography"):
            ctx.progress(0.1, "registration")
            res = register_images(a, b, mode)
            if res is None:
                raw["registration"] = {"model": mode, "success": False}
            else:
                b, H, inl, nm = res
                raw["registration"] = {"model": mode, "success": True, "matrix": H.tolist(),
                                       "inliers": inl, "matches": nm}
        h = min(a.shape[0], b.shape[0]); w = min(a.shape[1], b.shape[1])
        a, b = a[:h, :w], b[:h, :w]
        raw["compared_size"] = [w, h]
        ctx.progress(0.3, "difference")
        d = np.abs(a.astype(np.int16) - b.astype(np.int16))
        dmax = d.max(axis=2)
        thr = int(p["diff_threshold"])
        mask = dmax > thr
        frac = float(mask.mean())
        mae = float(d.mean())
        mse = float((d.astype(np.float64) ** 2).mean())
        psnr = float("inf") if mse == 0 else float(10 * np.log10(255.0 ** 2 / mse))
        ctx.progress(0.5, "SSIM")
        ga = cv2.cvtColor(a, cv2.COLOR_RGB2GRAY); gb = cv2.cvtColor(b, cv2.COLOR_RGB2GRAY)
        ssim, ssim_map = structural_similarity(ga, gb, data_range=255, full=True)
        ctx.progress(0.7, "histograms")
        hist = {}
        for i, ch in enumerate("RGB"):
            ha = cv2.calcHist([a], [i], None, [256], [0, 256]).ravel(); hb = cv2.calcHist([b], [i], None, [256], [0, 256]).ravel()
            ha /= ha.sum(); hb /= hb.sum()
            hist[ch] = {"correlation": float(np.corrcoef(ha, hb)[0, 1]) if ha.std() and hb.std() else None,
                        "bhattacharyya": float(cv2.compareHist(ha.astype(np.float32), hb.astype(np.float32),
                                                               cv2.HISTCMP_BHATTACHARYYA)),
                        "mean_a": float(a[..., i].mean()), "mean_b": float(b[..., i].mean())}
        raw.update({"mae": mae, "mse": mse, "psnr_db": None if np.isinf(psnr) else psnr,
                    "ssim": float(ssim), "differing_pixel_fraction": frac, "diff_threshold": thr,
                    "max_abs_diff": int(dmax.max()), "histograms": hist})
        scale = max(int(dmax.max()), 1)
        a_diff = ctx.save_png("compare_difference", jet(dmax / scale),
                              legend="JET of per-pixel max |A-B| over RGB.", scale=f"0 .. {scale} grey levels",
                              parameters={"threshold": thr})
        a_ssim = ctx.save_png("compare_ssim_map", jet(1 - np.clip(ssim_map, 0, 1)),
                              legend="JET of 1-SSIM (red = dissimilar).", scale="0 (identical) .. 1")
        lab_n, lab, stats, _ = cv2.connectedComponentsWithStats(mask.astype(np.uint8), connectivity=8)
        regions = [Region(x=int(s[0]), y=int(s[1]), w=int(s[2]), h=int(s[3]), label=f"diff-{i}")
                   for i, s in enumerate(stats[1:], 1) if s[4] >= int(p["min_region_px"])]
        regions = sorted(regions, key=lambda r: -r.w * r.h)[:50]
        M = ("Per-pixel absolute difference, MSE/PSNR, SSIM (skimage, luminance), per-channel histogram "
             "correlation/Bhattacharyya; optional ORB+RANSAC registration on a working copy.")
        meas = {"ssim": float(ssim), "mae": mae, "differing_pixel_fraction": frac,
                "psnr_db": raw["psnr_db"], "regions_reported": len(regions)}
        ctx.progress(1.0, "done")
        if frac == 0.0:
            return raw, [self.finding(ctx, Status.NO_ANOMALY,
                                      "Images are pixel-identical over the compared area.",
                                      methodology=M, measurements=meas, artifacts=[a_diff.name], params=p)]
        return raw, [self.finding(
            ctx, Status.ANOMALY, f"{frac * 100:.3f}% of pixels differ (max |diff| {raw['max_abs_diff']}); "
                                 f"SSIM {ssim:.4f}.",
            interpretation="Reports measured differences only; cause is not determined.",
            methodology=M, measurements=meas, regions=regions, artifacts=[a_diff.name, a_ssim.name], params=p)]


register(CompareEngine())
