"""Shared tile-feature helpers: robust z-scores, compact-outlier clustering, map rendering."""
from __future__ import annotations

import cv2
import numpy as np
from scipy import ndimage

from ..core.models import Region
from .ela import jet


def tile_view(a: np.ndarray, T: int) -> np.ndarray:
    h, w = a.shape[:2]
    ny, nx = h // T, w // T
    return a[: ny * T, : nx * T].reshape(ny, T, nx, T, *a.shape[2:])


def robust_z(m: np.ndarray, regress_on: np.ndarray | None = None) -> np.ndarray:
    """Robust z of a tile map. Optionally remove a linear dependence on another tile map first."""
    v = m.astype(np.float64).copy()
    ok = np.isfinite(v)
    if regress_on is not None and ok.sum() > 8:
        A = np.vstack([regress_on[ok], np.ones(ok.sum())]).T
        c, *_ = np.linalg.lstsq(A, v[ok], rcond=None)
        v = v - (c[0] * regress_on + c[1])
    med = np.nanmedian(v[ok]); mad = np.nanmedian(np.abs(v[ok] - med)) * 1.4826
    mad = max(mad, 1e-9)
    z = (v - med) / mad
    z[~ok] = 0.0
    return z


def compact_outliers(z: np.ndarray, thr: float, min_tiles: int, T: int, label: str, max_frac: float = 0.35):
    """Connected clusters of |z|>thr with at least min_tiles tiles. Returns (regions, info).
    If outliers cover more than max_frac of the image the map is treated as globally heterogeneous (no clusters)."""
    mask = np.abs(z) > thr
    if mask.mean() > max_frac:
        return [], [], True
    lab, n = ndimage.label(mask)
    regs, info = [], []
    for i in range(1, n + 1):
        ys, xs = np.where(lab == i)
        if len(ys) < min_tiles:
            continue
        r = Region(x=int(xs.min() * T), y=int(ys.min() * T), w=int((xs.max() - xs.min() + 1) * T),
                   h=int((ys.max() - ys.min() + 1) * T), label=f"{label}-{i}")
        regs.append(r)
        info.append({"tiles": int(len(ys)), "mean_z": float(z[lab == i].mean()), "region": r.model_dump()})
    return regs, info, False


def render_z(ctx, name: str, z: np.ndarray, T: int, legend: str, params: dict):
    zc = float(max(6.0, np.abs(z).max()))
    vis = jet((z + zc) / (2 * zc))
    vis = cv2.resize(vis, (z.shape[1] * 12, z.shape[0] * 12), interpolation=cv2.INTER_NEAREST)
    return ctx.save_png(name, vis, legend=legend, scale=f"{-zc:.1f} (blue) .. +{zc:.1f} (red); 0 = image median", parameters=params)
