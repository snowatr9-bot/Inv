"""A8: additional pixel-level analyses: local entropy, edge density, blur (focus) maps, colour-channel correlation,
texture statistics. Chromatic-aberration analysis is NOT implemented (it needs lens-specific calibration to be meaningful)."""
from __future__ import annotations

import cv2
import numpy as np
from skimage.feature import graycomatrix, graycoprops
from skimage.filters.rank import entropy as rank_entropy
from skimage.morphology import disk

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Status
from .ela import jet
from .imgutil import load_rgb
from .tileutil import compact_outliers, render_z, robust_z, tile_view


class PixelStatsEngine(BaseEngine):
    name = "pixel_stats"
    version = "1.0.0"
    input_requirements = "Decodable raster image at least 128x128."
    default_params = {"tile": 32, "z_threshold": 4.0, "min_region_tiles": 4, "entropy_radius": 5}
    limitations = [
        "Descriptive statistics: outliers reflect scene content (texture, focus, exposure) as much as editing.",
        "Chromatic-aberration inconsistency analysis is not implemented (requires per-lens calibration); this is not silently skipped.",
        "GLCM statistics use 64 grey levels and a single offset, so are coarse.",
    ]

    def _run(self, ctx: RunContext, p):
        rgb = load_rgb(ctx.path)
        h, w = rgb.shape[:2]
        T = int(p["tile"])
        if min(h, w) < 128:
            raise UnsupportedInput("Image smaller than 128x128.")
        g8 = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
        ctx.progress(0.1, "local entropy")
        ent = rank_entropy(g8, disk(int(p["entropy_radius"]))).astype(np.float32)
        ent_vis = jet(ent / 8.0)
        a_ent = ctx.save_png("entropy_map", ent_vis, legend=f"Shannon entropy in a radius-{p['entropy_radius']} disk (JET).",
                             scale="0 .. 8 bits (blue..red)", parameters={"radius": p["entropy_radius"]})
        ctx.progress(0.3, "edges and focus")
        edges = cv2.Canny(g8, 60, 150) > 0
        edens = tile_view(edges.astype(np.float32), T).mean(axis=(1, 3))
        focus = np.log(tile_view(cv2.Laplacian(g8, cv2.CV_32F), T).var(axis=(1, 3)) + 1e-3)
        ctx.progress(0.5, "channel correlation")
        rc = tile_view(rgb[..., 0].astype(np.float32), T); gc = tile_view(rgb[..., 1].astype(np.float32), T)
        bc = tile_view(rgb[..., 2].astype(np.float32), T)
        def corr(a, b):
            a = a.reshape(a.shape[0], a.shape[2], -1) if False else a
            am = a - a.mean(axis=(1, 3), keepdims=True); bm = b - b.mean(axis=(1, 3), keepdims=True)
            return (am * bm).sum(axis=(1, 3)) / (np.sqrt((am ** 2).sum(axis=(1, 3)) * (bm ** 2).sum(axis=(1, 3))) + 1e-6)
        c_rg, c_gb = corr(rc, gc), corr(gc, bc)
        ctx.progress(0.7, "texture")
        q = (g8 // 4).astype(np.uint8)
        ny, nx = edens.shape
        contrast = np.zeros((ny, nx)); homog = np.zeros((ny, nx))
        for ty in range(ny):
            for tx in range(nx):
                m = graycomatrix(q[ty * T:(ty + 1) * T, tx * T:(tx + 1) * T], [1], [0], levels=64, symmetric=True, normed=True)
                contrast[ty, tx] = graycoprops(m, "contrast")[0, 0]; homog[ty, tx] = graycoprops(m, "homogeneity")[0, 0]
        maps = {"edge_density": edens, "focus": focus, "rg_correlation": c_rg, "gb_correlation": c_gb,
                "glcm_contrast": np.log1p(contrast), "glcm_homogeneity": homog}
        M = f"{T}px tile statistics; robust z-score outlier clusters (|z|>{p['z_threshold']}), no combined score."
        findings, raw = [], {"tiles": [ny, nx], "entropy_mean": float(ent.mean()), "maps": {}}
        for k, (name, m) in enumerate(maps.items()):
            z = robust_z(m)
            regs, info, het = compact_outliers(z, float(p["z_threshold"]), int(p["min_region_tiles"]), T, f"stat-{name}")
            art = render_z(ctx, f"stat_{name}_z", z, T, f"Robust z of tile {name}.", {"tile": T})
            raw["maps"][name] = {"clusters": info, "heterogeneous": het, "median": float(np.median(m)),
                                 "z_min": float(z.min()), "z_max": float(z.max())}
            meas = {"statistic": name, "clusters": info}
            if het:
                findings.append(self.finding(ctx, Status.INCONCLUSIVE, f"{name}: image is globally heterogeneous (>35% outlier tiles).",
                                             methodology=M, measurements=meas, artifacts=[art.name], params=p))
            elif regs:
                findings.append(self.finding(ctx, Status.ANOMALY, f"{name}: {len(regs)} compact outlier region(s).",
                    interpretation="Statistical outlier relative to the image; reflects scene content or editing, undetermined.",
                    methodology=M, measurements=meas, regions=regs, artifacts=[art.name, a_ent.name], params=p))
            else:
                findings.append(self.finding(ctx, Status.NO_ANOMALY, f"{name}: no compact outlier region.", methodology=M,
                                             measurements=meas, artifacts=[art.name], params=p))
            ctx.progress(0.7 + 0.28 * (k + 1) / len(maps), name)
        ctx.progress(1.0, "done")
        return raw, findings


register(PixelStatsEngine())
