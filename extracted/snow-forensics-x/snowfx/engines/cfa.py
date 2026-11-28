"""A7: CFA / demosaicing periodicity analysis.

Principle (after Popescu & Farid 2005, Gallagher & Chen 2008): a Bayer sensor measures one colour per
pixel; the other two are interpolated. In the green channel the interpolated positions form a
checkerboard, so the *magnitude of the high-pass residual* alternates in a (-1)^(x+y) pattern.

Per tile we compute the normalised checkerboard modulation of |Laplacian(G)|:
    m = sum(|L| * (-1)^(x+y)) / sum(|L|)
Its sign is fixed by the Bayer phase. An empirical null is obtained from the *same* data using a
non-CFA modulation (-1)^x, so thresholds are data-driven, not invented.

Unreliable conditions (reported as Inconclusive, never guessed):
  * no global periodicity (resized, heavily compressed, non-camera, or CFA-less source),
  * image < 128 px on a side.
"""
from __future__ import annotations

import cv2
import numpy as np
from scipy import ndimage

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Region, Status
from .ela import jet
from .imgutil import load_rgb, sniff_format

LAPL = np.array([[0, 1, 0], [1, -4, 1], [0, 1, 0]], np.float32)


def modulation_maps(green: np.ndarray, T: int):
    h, w = green.shape
    ab = np.abs(cv2.filter2D(green, cv2.CV_32F, LAPL, borderType=cv2.BORDER_REFLECT))
    yy, xx = np.mgrid[0:h, 0:w]
    chk = (1 - 2 * ((xx + yy) & 1)).astype(np.float32)
    col = (1 - 2 * (xx & 1)).astype(np.float32)
    ny, nx = h // T, w // T

    def tiles(a):
        return a[:ny * T, :nx * T].reshape(ny, T, nx, T).sum(axis=(1, 3))
    den = tiles(ab)
    den = np.where(den > 1e-6, den, np.nan)
    return tiles(ab * chk) / den, tiles(ab * col) / den, ny, nx


class CFAEngine(BaseEngine):
    name = "cfa"
    version = "1.0.0"
    input_requirements = "Decodable image >= 128x128; meaningful only for unresized, lightly compressed camera output."
    default_params = {"tile": 32, "global_snr": 6.0, "z_threshold": 4.0, "min_region_tiles": 3}
    limitations = [
        "Requires an intact Bayer-style interpolation trace; resizing, rotation, strong JPEG compression, "
        "denoising and non-Bayer sensors remove it. Absence of the trace is therefore uninformative.",
        "Only checkerboard (Bayer-like) periodicity in the green channel is tested; X-Trans and Foveon "
        "sensors are not modelled.",
        "Local absence of the trace can also arise from saturated or flat regions, local sharpening or "
        "local resampling, not only from compositing.",
        "Tile-level statistic with data-derived null; no probability of forgery is computed.",
    ]

    def _run(self, ctx: RunContext, p):
        rgb = load_rgb(ctx.path)
        h, w = rgb.shape[:2]
        if min(h, w) < 128:
            raise UnsupportedInput("Image smaller than 128x128.")
        fmt = sniff_format(ctx.path)[0]
        T = int(p["tile"])
        ctx.progress(0.1, "modulation per tile")
        m, null, ny, nx = modulation_maps(rgb[..., 1].astype(np.float32), T)
        ok = np.isfinite(m) & np.isfinite(null)
        if ok.sum() < 16:
            return {"tiles_valid": int(ok.sum())}, [self.finding(
                ctx, Status.INCONCLUSIVE, "Too few usable tiles.", methodology="CFA tile modulation.", params=p)]
        gm = float(np.median(m[ok]))
        null_scale = float(1.4826 * np.median(np.abs(null[ok] - np.median(null[ok]))) or 1e-9)
        snr = abs(gm) / null_scale
        raw = {"format": fmt, "tiles": [ny, nx], "global_median_modulation": gm,
               "null_robust_scale": null_scale, "global_snr": snr, "tile": T}
        M = (f"Tile ({T}px) modulation m of |Laplacian(G)| by (-1)^(x+y); global median phase; null from (-1)^x "
             f"modulation of the same tiles; tiles flagged when sign-flipped or |m-median|/null > {p['z_threshold']}.")
        if snr < float(p["global_snr"]):
            ctx.progress(1.0, "done")
            return raw, [self.finding(
                ctx, Status.INCONCLUSIVE,
                f"No global CFA periodicity found (SNR {snr:.1f} < {p['global_snr']}).",
                interpretation="Uninformative: consistent with resizing, strong compression, a non-Bayer or "
                               "non-camera source, or CFA traces removed by processing.",
                methodology=M, measurements={"global_snr": snr, "global_median_modulation": gm}, params=p)]
        ctx.progress(0.6, "inconsistency map")
        dev = np.where(ok, (m - gm) / null_scale, np.nan)
        flag = np.nan_to_num(np.abs(dev), nan=0.0) > float(p["z_threshold"])
        lab, n = ndimage.label(flag)
        regions, info = [], []
        for i in range(1, n + 1):
            ys, xs = np.where(lab == i)
            if len(ys) < int(p["min_region_tiles"]):
                continue
            r = Region(x=int(xs.min() * T), y=int(ys.min() * T), w=int((xs.max() - xs.min() + 1) * T),
                       h=int((ys.max() - ys.min() + 1) * T), label=f"cfa-outlier-{i}")
            regions.append(r)
            info.append({"tiles": int(len(ys)), "mean_modulation": float(np.nanmean(m[lab == i])),
                         "sign_flipped": bool(np.sign(np.nanmean(m[lab == i])) != np.sign(gm)),
                         "region": r.model_dump()})
        zc = float(max(8.0, np.nanmax(np.abs(dev))))
        vis = np.where(np.isfinite(dev)[..., None], jet((np.nan_to_num(dev) + zc) / (2 * zc)), 0).astype(np.uint8)
        vis = cv2.resize(vis, (nx * 12, ny * 12), interpolation=cv2.INTER_NEAREST)
        art = ctx.save_png("cfa_deviation_map", vis,
                           legend="Diverging JET: (tile modulation - global median) / robust null scale.",
                           scale=f"{-zc:.1f} (blue) .. +{zc:.1f} (red); 0 = matches global CFA phase/strength",
                           parameters={"tile": T})
        meas = {"global_snr": snr, "global_median_modulation": gm, "flagged_regions": len(regions)}
        ctx.progress(1.0, "done")
        if regions:
            return raw | {"regions": info}, [self.finding(
                ctx, Status.ANOMALY,
                f"{len(regions)} compact region(s) deviate from the image's global CFA interpolation pattern.",
                interpretation="Possible content with a different demosaicing/resampling history; also possible "
                               "from flat/saturated areas or local processing.",
                methodology=M, measurements={**meas, "regions": info}, regions=regions,
                artifacts=[art.name], params=p)]
        return raw, [self.finding(
            ctx, Status.NO_ANOMALY, "CFA pattern is present and spatially consistent across tiles.",
            methodology=M, measurements=meas, artifacts=[art.name], params=p)]


register(CFAEngine())
