"""A5: Double JPEG compression analysis from real quantized DCT coefficients.

Indicators computed:
  1. Quantization-table inspection (estimated libjpeg quality, exact-match flag).
  2. DCT-coefficient histogram periodicity for low-frequency AC terms (double quantization leaves
     periodic peaks/gaps in the histogram; Popescu & Farid 2004, Lukas & Fridrich 2003).
  3. 8x8 block-grid alignment: a dominant blocking grid not at offset (0,0) means pixels were shifted
     (cropped) after a previous compression.
Everything here is measured from the file; thresholds are documented in the benchmark and are
calibrated on synthetic data only.
"""
from __future__ import annotations

import numpy as np

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Status
from .imgutil import is_jpeg, load_gray
from .jpegcoef import (JpegCorrupt, JpegUnsupported, decode_coefficients, estimate_quality)

FREQS = [(0, 1), (1, 0), (1, 1), (0, 2), (2, 0), (1, 2), (2, 1), (0, 3), (3, 0)]


def hist_periodicity(vals: np.ndarray, span: int = 40) -> tuple[float, int | None, int]:
    """Periodicity strength of a coefficient histogram.

    Detrend the histogram (remove a smooth envelope), take the magnitude spectrum and return
    (peak/median spectral ratio, dominant period in bins, number of coefficients used)."""
    v = vals[(vals != 0) & (np.abs(vals) <= span)]
    if v.size < 400:
        return 0.0, None, int(v.size)
    h = np.bincount(v + span, minlength=2 * span + 1).astype(np.float64)
    h[span] = 0
    # drop the zero bin and detrend with a 5-bin moving average
    k = np.ones(5) / 5
    env = np.convolve(h, k, mode="same")
    d = (h - env)[2:-2]
    d = d * np.hanning(len(d))
    spec = np.abs(np.fft.rfft(d))[2:]
    if spec.size < 4 or np.median(spec) <= 0:
        return 0.0, None, int(v.size)
    idx = int(np.argmax(spec))
    period = len(d) / (idx + 2)
    return float(spec[idx] / (np.median(spec) + 1e-9)), int(round(period)), int(v.size)


def offset_periodicity(gray: np.ndarray, freqs=((0, 1), (1, 0), (1, 1))) -> np.ndarray:
    """8x8 map: mean coefficient-histogram periodicity of the decoded pixels' block DCT computed with the
    block grid shifted by (dy, dx). A strong response at a non-zero offset reveals an earlier JPEG grid
    (non-aligned double compression). Offset (0,0) always shows the last save and is excluded from decisions."""
    from scipy.fft import dctn
    g = gray.astype(np.float64) - 128.0
    H, W = g.shape
    out = np.zeros((8, 8))
    for dy in range(8):
        for dx in range(8):
            h = (H - dy) // 8 * 8; w = (W - dx) // 8 * 8
            sub = g[dy:dy + h, dx:dx + w]
            blocks = sub.reshape(h // 8, 8, w // 8, 8).transpose(0, 2, 1, 3)
            c = dctn(blocks, axes=(2, 3), norm="ortho")
            out[dy, dx] = float(np.mean([hist_periodicity(np.round(c[:, :, u, v]).ravel().astype(np.int64))[0]
                                         for u, v in freqs]))
    return out


class DoubleJPEGEngine(BaseEngine):
    name = "double_jpeg"
    version = "1.0.0"
    input_requirements = "Baseline/extended-sequential Huffman JPEG. Progressive JPEG and non-JPEG are unsupported."
    default_params = {"periodicity_threshold": 4.0, "min_freqs_flagged": 3,
                      "offset_abs_threshold": 3.8, "offset_ratio_threshold": 1.7}
    limitations = [
        "Histogram periodicity is weakened when the second quality is much higher than the first, or after further processing.",
        "Single compression of an image that was previously smoothed/scaled can leave histogram artefacts (false positives).",
        "Thresholds were calibrated on synthetic data only; see benchmark report for measured error rates.",
        "Cannot say WHICH region was edited from global statistics; tile map is a coarse aid only.",
        "Shifted-grid test is blind to shifts that are exact multiples of 8 pixels and weakens when the second quality is low.",
    ]

    def _run(self, ctx: RunContext, p):
        if not is_jpeg(ctx.path):
            raise UnsupportedInput("Double-JPEG analysis requires a JPEG file.")
        ctx.progress(0.05, "decoding DCT coefficients")
        try:
            jd = decode_coefficients(ctx.path)
        except JpegUnsupported as e:
            raise UnsupportedInput(str(e))
        except JpegCorrupt as e:
            raise RuntimeError(f"JPEG entropy data could not be decoded: {e}")
        Y = jd.components[0]
        qt = jd.qtables[Y.tq]
        ql = estimate_quality(qt)
        qc = estimate_quality(jd.qtables[jd.components[1].tq], True) if len(jd.components) > 1 and jd.components[1].tq in jd.qtables else None
        ctx.progress(0.3, "coefficient histograms")
        coefs = Y.coefs
        flagged, per_freq = [], {}
        for (u, v) in FREQS:
            vals = coefs[:, :, u * 8 + v].ravel().astype(np.int64)
            s, per, n = hist_periodicity(vals)
            per_freq[f"{u},{v}"] = {"periodicity_ratio": round(s, 3), "dominant_period_bins": per,
                                    "coefficients_used": n, "q_step": int(qt[u, v])}
            if s >= float(p["periodicity_threshold"]):
                flagged.append((u, v))
        ctx.progress(0.55, "shifted-grid analysis")
        gray = load_gray(ctx.path)
        om = offset_periodicity(gray)
        other = om.copy(); other[0, 0] = np.nan
        bo = np.unravel_index(int(np.nanargmax(other)), other.shape)
        best_abs = float(other[bo]); med_other = float(np.nanmedian(other))
        best_ratio = best_abs / (med_other + 1e-9)
        shifted = best_abs >= float(p["offset_abs_threshold"]) and best_ratio >= float(p["offset_ratio_threshold"])
        implied_shift = ((8 - bo[1]) % 8, (8 - bo[0]) % 8)      # (x, y) crop/shift that would produce it
        g = {"offset_map_dy_dx": om.round(3).tolist(), "best_offset_dy_dx": [int(bo[0]), int(bo[1])],
             "best_abs": best_abs, "median_other": med_other, "best_ratio": best_ratio,
             "implied_shift_xy": [int(implied_shift[0]), int(implied_shift[1])]}
        ctx.progress(0.75, "tile map")
        T = 16                                   # tile in 8x8 blocks => 128 px
        by, bx, _ = coefs.shape
        tiles = np.zeros((max(1, by // T), max(1, bx // T)), np.float32)
        for ty in range(tiles.shape[0]):
            for tx in range(tiles.shape[1]):
                sub = coefs[ty * T:(ty + 1) * T, tx * T:(tx + 1) * T]
                ss = [hist_periodicity(sub[:, :, u * 8 + v].ravel().astype(np.int64), 40)[0] for (u, v) in FREQS[:3]]
                tiles[ty, tx] = float(np.mean(ss))
        from .ela import jet
        import cv2
        vis = jet(tiles / max(float(tiles.max()), 1e-6))
        vis = cv2.resize(vis, (tiles.shape[1] * 24, tiles.shape[0] * 24), interpolation=cv2.INTER_NEAREST)
        art = ctx.save_png("double_jpeg_tile_map", vis,
            legend="Per-128px-tile mean periodicity ratio of the first 3 AC histograms (blue low, red high).",
            scale=f"0 .. {float(tiles.max()):.2f} (periodicity ratio; each tile uses only 256 blocks, so values are noisy)",
            parameters={"tile_px": T * 8, "freqs": FREQS[:3]},
            explanation="Coarse localisation aid. Not used for the finding decision.")
        # DCT magnitude visualisation (mean |coef| per frequency, log scale)
        mag = np.log1p(np.abs(coefs.reshape(-1, 64)).mean(axis=0)).reshape(8, 8)
        mv = cv2.resize(jet(mag / max(float(mag.max()), 1e-6)), (256, 256), interpolation=cv2.INTER_NEAREST)
        art2 = ctx.save_png("dct_mean_magnitude", mv, legend="log(1+mean |quantized DCT coeff|) for each of the 64 frequencies (DC top-left).",
                            scale=f"0 .. {float(mag.max()):.2f}")
        raw = {"luma_quality_estimate": ql, "chroma_quality_estimate": qc,
               "luma_qtable": qt.tolist(), "block_count": int(by * bx), "per_frequency": per_freq,
               "shifted_grid": g, "subsampling": [(c.h, c.v) for c in jd.components], "tile_periodicity_max": float(tiles.max())}
        M = ("Quantized luma DCT coefficients decoded directly from the Huffman stream; histogram periodicity of 9 low-frequency AC terms "
             "via detrended FFT peak/median ratio; all-offset (64 grid) block-DCT histogram periodicity for non-aligned double compression.")
        meas = {"luma_quality_estimate": ql["quality"], "exact_libjpeg_table": ql["exact_libjpeg_match"],
                "frequencies_flagged": [f"{u},{v}" for u, v in flagged],
                "best_nonzero_grid_offset_dy_dx": g["best_offset_dy_dx"], "offset_periodicity": round(best_abs, 3),
                "offset_ratio_to_median": round(best_ratio, 3)}
        findings = []
        n_need = int(p["min_freqs_flagged"])
        if len(flagged) >= n_need:
            findings.append(self.finding(ctx, Status.ANOMALY,
                f"Histograms of {len(flagged)} of {len(FREQS)} AC frequencies show periodic structure above threshold {p['periodicity_threshold']}.",
                interpretation="Pattern is characteristic of the coefficients having been quantized twice with different steps.",
                methodology=M, measurements=meas, artifacts=[art.name, art2.name], params=p))
        elif by * bx < 1200:
            findings.append(self.finding(ctx, Status.INCONCLUSIVE,
                f"Only {by * bx} luma blocks: too few coefficients for stable histograms.", methodology=M,
                measurements=meas, artifacts=[art2.name], params=p))
        else:
            findings.append(self.finding(ctx, Status.NO_ANOMALY,
                f"Only {len(flagged)} of {len(FREQS)} frequencies exceed the periodicity threshold (need {n_need}).",
                methodology=M, measurements=meas, artifacts=[art2.name], params=p))
        if shifted:
            findings.append(self.finding(ctx, Status.ANOMALY,
                f"Coefficient histograms computed on a block grid shifted by (dy,dx)={g['best_offset_dy_dx']} show periodic structure "
                f"({best_abs:.2f}, {best_ratio:.2f}x the median offset).",
                interpretation=f"Consistent with an earlier JPEG compression whose grid was displaced by about {g['implied_shift_xy']} px "
                               "(x,y) before the final save, e.g. after a crop or paste. Not proof by itself.",
                methodology=M, measurements=meas, params=p))
        if not ql["exact_libjpeg_match"]:
            findings.append(self.finding(ctx, Status.INCONCLUSIVE,
                "Luma quantization table is not an exact libjpeg-scaled standard table.",
                interpretation="Custom tables are normal for many cameras and editors; this is a provenance clue, not an indicator of editing.",
                methodology="Quantization-table inspection against libjpeg quality scaling.",
                measurements={"nearest_quality": ql["quality"], "abs_table_error": ql["abs_table_error"]}, params=p))
        ctx.progress(1.0, "done")
        return raw, findings


register(DoubleJPEGEngine())
