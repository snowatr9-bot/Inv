"""A4: Resampling detection via periodicity of the second-difference magnitude (Gallagher 2005).

Interpolation makes the mean |second difference| periodic along each axis. The spectrum of that
profile, with DC, very-low frequencies and JPEG's 1/8-cycle harmonics masked, shows sharp peaks for
non-integer scale factors. Integer up-scaling by 2 and tiny scale changes produce weak or no peaks.
"""
from __future__ import annotations

import cv2
import numpy as np

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Region, Status
from .ela import jet
from .imgutil import load_gray


def profile_stat(g: np.ndarray, axis: int, mask_jpeg: bool = True) -> tuple[float, float]:
    d2 = np.abs(np.diff(g, 2, axis=axis))
    prof = d2.mean(axis=1 - axis)
    prof = prof - np.convolve(prof, np.ones(9) / 9, "same")
    prof = prof[8:-8]
    n = len(prof)
    if n < 48:
        return 0.0, 0.0
    spec = np.abs(np.fft.rfft(prof * np.hanning(n)))
    freqs = np.arange(len(spec)) / n
    m = np.ones_like(spec, bool); m[:3] = False
    if mask_jpeg:
        for k in range(1, 5):
            m &= np.abs(freqs - k / 8) > 0.012
    s = spec * m
    i = int(np.argmax(s))
    return float(s[i] / (np.median(spec[m]) + 1e-9)), float(freqs[i])


class ResamplingEngine(BaseEngine):
    name = "resampling"
    version = "1.0.0"
    input_requirements = "Decodable raster image at least 128x128."
    default_params = {"global_threshold": 20.0, "tile": 192, "tile_threshold": 12.0}
    limitations = [
        "Integer scale factors (e.g. exactly 2x) and very small factor changes leave weak or no periodic trace.",
        "Strong JPEG compression, blur, noise addition or sharpening after resampling can erase the trace.",
        "Nearest-neighbour resampling is not covered by this second-difference method.",
        "The peak frequency does not uniquely identify the scale factor; no factor is reported.",
        "Tile statistics use few samples and are only a coarse localisation aid.",
    ]

    def _run(self, ctx: RunContext, p):
        g = load_gray(ctx.path).astype(np.float32)
        h, w = g.shape
        if min(h, w) < 128:
            raise UnsupportedInput("Image smaller than 128x128.")
        ctx.progress(0.1, "global spectra")
        sx, fx = profile_stat(g, 1); sy, fy = profile_stat(g, 0)
        ctx.progress(0.4, "tile statistics")
        T = int(p["tile"]); ny, nx = max(1, h // T), max(1, w // T)
        tm = np.zeros((ny, nx))
        for ty in range(ny):
            for tx in range(nx):
                t = g[ty * T:(ty + 1) * T, tx * T:(tx + 1) * T]
                tm[ty, tx] = max(profile_stat(t, 1)[0], profile_stat(t, 0)[0])
            ctx.progress(0.4 + 0.5 * (ty + 1) / ny, "tile statistics")
        vis = cv2.resize(jet(np.clip(tm / max(float(tm.max()), 1e-6), 0, 1)), (nx * 24, ny * 24), interpolation=cv2.INTER_NEAREST)
        art = ctx.save_png("resampling_tile_map", vis, legend="JET of per-tile max(x,y) spectral peak/median ratio.",
                           scale=f"0 .. {float(tm.max()):.1f}; tile = {T}px", parameters={"tile": T})
        gs = max(sx, sy)
        flagged = np.argwhere(tm >= float(p["tile_threshold"]))
        regions = [Region(x=int(tx * T), y=int(ty * T), w=T, h=T, label="resampling-tile") for ty, tx in flagged]
        raw = {"global_x": {"ratio": sx, "peak_freq": fx}, "global_y": {"ratio": sy, "peak_freq": fy},
               "tile_stat_max": float(tm.max()), "tile_stat_median": float(np.median(tm)), "tiles": [ny, nx],
               "flagged_tiles": int(len(flagged))}
        M = ("Mean |second difference| profile along each axis, high-pass detrended, Hann-windowed FFT; peak/median ratio with "
             "DC and JPEG 1/8-cycle harmonics masked.")
        meas = {"global_ratio_x": round(sx, 2), "global_ratio_y": round(sy, 2), "peak_freq_x": round(fx, 4),
                "peak_freq_y": round(fy, 4), "global_threshold": p["global_threshold"]}
        if gs >= float(p["global_threshold"]):
            f = self.finding(ctx, Status.ANOMALY,
                f"Strong periodic correlation in interpolation residue (peak/median = {gs:.1f}; threshold {p['global_threshold']}).",
                interpretation="Typical of an image (or most of it) that was rescaled by a non-integer factor or rotated with interpolation.",
                methodology=M, measurements=meas, artifacts=[art.name], params=p)
        elif len(flagged) and len(flagged) < 0.5 * tm.size:
            f = self.finding(ctx, Status.ANOMALY,
                f"{len(flagged)} tile(s) show interpolation periodicity while the global spectrum does not.",
                interpretation="Locally resampled content, e.g. a pasted element that was scaled, is one possible cause; tile statistics are noisy.",
                methodology=M, measurements={**meas, "flagged_tiles": int(len(flagged))}, regions=regions,
                artifacts=[art.name], params=p)
        else:
            f = self.finding(ctx, Status.NO_ANOMALY, "No interpolation periodicity detected above thresholds.",
                             methodology=M, measurements=meas, artifacts=[art.name], params=p)
        ctx.progress(1.0, "done")
        return raw, [f]


register(ResamplingEngine())
