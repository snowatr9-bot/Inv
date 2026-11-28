"""Engine B: Camera / sensor forensics (PRNU).

Method (Lukas, Fridrich, Goljan 2006; PCE statistic from Goljan et al. 2009):
  * Noise residual  W = I - F(I), F = adaptive Wiener denoiser (SciPy only), on luminance.
  * Reference fingerprint  K = sum(W_i * I_i) / sum(I_i^2)  over N reference images of the SAME
    resolution, row/column zero-meaned to remove periodic non-unique artefacts.
  * Test statistic: Peak-to-Correlation Energy (PCE) of the circular cross-correlation between the
    test residual W_t and I_t * K, evaluated over the whole shift space.

Hard rules enforced in code:
  * No reference set  -> NO fingerprint is invented. The engine reports residual statistics only and
    the status is Inconclusive.
  * Fewer than ``min_references`` references -> Inconclusive.
  * Geometry mismatch (resolution differs) -> Inconclusive. Scaling/cropping search is NOT implemented.
  * A PCE above threshold is reported as "sensor-consistent with the supplied reference", never as
    identification of a physical camera. The threshold (60, from the published literature) has NOT
    been validated on this implementation's own corpus; see docs/validation.
"""
from __future__ import annotations

import hashlib
import os

import numpy as np
from scipy import fft as sfft
from scipy.ndimage import uniform_filter

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Status
from .imgutil import load_gray, sniff_format

PCE_PEAK_EXCLUDE = 5            # half-width of neighbourhood excluded from the energy estimate


def noise_residual(gray: np.ndarray) -> np.ndarray:
    """Residual W = I - F(I) with F an adaptive Wiener denoiser (Mihcak et al. 1999 style):
    local signal variance is the minimum over 3/5/7/9 windows of max(local_var - sigma0^2, 0);
    sigma0^2 is a global robust noise-variance estimate. (A DWT denoiser is the literature default,
    but PyWavelets is unavailable in this build; this substitution is documented.)"""
    g = gray.astype(np.float64)
    hp = g - uniform_filter(g, 3)
    sigma2 = (1.4826 * np.median(np.abs(hp - np.median(hp)))) ** 2 * (9.0 / 8.0)
    sigma2 = max(sigma2, 1e-6)
    sig_var = None
    for k in (3, 5, 7, 9):
        mu = uniform_filter(g, k)
        v = np.maximum(uniform_filter(g * g, k) - mu * mu - sigma2, 0.0)
        sig_var = v if sig_var is None else np.minimum(sig_var, v)
    mu3 = uniform_filter(g, 3)
    den = mu3 + sig_var / (sig_var + sigma2) * (g - mu3)
    return (g - den).astype(np.float32)


def zero_mean_total(w: np.ndarray) -> np.ndarray:
    w = w - w.mean()
    w = w - w.mean(axis=0, keepdims=True)
    w = w - w.mean(axis=1, keepdims=True)
    return w


def extract_fingerprint(grays: list[np.ndarray]) -> np.ndarray:
    num = np.zeros_like(grays[0], np.float64)
    den = np.zeros_like(grays[0], np.float64)
    for g in grays:
        w = noise_residual(g)
        num += w * g
        den += g.astype(np.float64) ** 2
    k = num / np.maximum(den, 1e-6)
    return zero_mean_total(k.astype(np.float32))


def pce(w: np.ndarray, x: np.ndarray) -> tuple[float, tuple[int, int], float]:
    """PCE of circular cross-correlation of w and x. Returns (pce, (dy, dx) peak shift, peak value)."""
    w = w - w.mean(); x = x - x.mean()
    fw = sfft.rfft2(w); fx = sfft.rfft2(x)
    c = sfft.irfft2(fw * np.conj(fx), s=w.shape)
    c = c / (np.linalg.norm(w) * np.linalg.norm(x) + 1e-12)
    idx = np.unravel_index(np.argmax(c), c.shape)
    peak = float(c[idx])
    mask = np.ones_like(c, bool)
    ys = (np.arange(idx[0] - PCE_PEAK_EXCLUDE, idx[0] + PCE_PEAK_EXCLUDE + 1)) % c.shape[0]
    xs = (np.arange(idx[1] - PCE_PEAK_EXCLUDE, idx[1] + PCE_PEAK_EXCLUDE + 1)) % c.shape[1]
    mask[np.ix_(ys, xs)] = False
    energy = float(np.mean(c[mask] ** 2))
    dy = int(idx[0] if idx[0] <= c.shape[0] // 2 else idx[0] - c.shape[0])
    dx = int(idx[1] if idx[1] <= c.shape[1] // 2 else idx[1] - c.shape[1])
    return (peak ** 2 / energy if energy > 0 else float("inf")), (dy, dx), peak


class PRNUEngine(BaseEngine):
    name = "prnu"
    version = "1.0.0"
    input_requirements = ("Test image plus (for any camera comparison) >= min_references reference images "
                          "of identical resolution from the candidate camera, passed as params.reference_paths.")
    default_params = {"reference_paths": [], "min_references": 5, "pce_threshold": 60.0}
    limitations = [
        "Without suitable reference images from the candidate device, no camera statement of any kind is made.",
        "Result means 'sensor-consistent with the supplied references' - it does not identify a physical "
        "camera by itself and does not establish who took the image.",
        "Cropping, scaling, rotation, strong denoising and heavy JPEG compression reduce or destroy the "
        "fingerprint; only identical-geometry comparison is implemented (no scale/crop search).",
        "Camera MODEL classification is not implemented; it requires a validated multi-camera database.",
        "The PCE threshold comes from published literature and has not been validated on a local corpus.",
        "Reference images must be flat-ish, well exposed and uncompressed-ish; scenes with strong texture "
        "contaminate the fingerprint.",
    ]

    def _run(self, ctx: RunContext, p):
        fmt = sniff_format(ctx.path)[0]
        test = load_gray(ctx.path)
        h, w = test.shape
        if h < 256 or w < 256:
            raise UnsupportedInput("Image smaller than 256x256; PRNU comparison is not reliable.")
        ctx.progress(0.05, "test residual")
        wt = noise_residual(test)
        raw = {"format": fmt, "size": [w, h], "residual_std": float(wt.std()),
               "residual_mean_abs": float(np.abs(wt).mean())}
        refs = [r for r in (p.get("reference_paths") or []) if r]
        M = ("Adaptive-Wiener (min-variance over 3/5/7/9 windows) noise residual; fingerprint K = sum(W*I)/sum(I^2) over references, "
             "row/column zero-meaned; PCE of cross-correlation of test residual with I*K.")
        if not refs:
            return raw, [self.finding(
                ctx, Status.INCONCLUSIVE,
                "No reference images supplied. No sensor fingerprint was created and no camera comparison "
                "was performed; only test-image residual statistics were measured.",
                interpretation="Camera identification, model classification and sensor consistency are all "
                               "undetermined.",
                methodology=M, measurements={"result_class": "no_reference", **raw}, params={
                    "reference_count": 0})]
        if len(refs) < int(p["min_references"]):
            return raw, [self.finding(
                ctx, Status.INCONCLUSIVE,
                f"Only {len(refs)} reference image(s) supplied; at least {p['min_references']} required.",
                methodology=M, measurements={"result_class": "insufficient_references",
                                             "reference_count": len(refs), **raw},
                params={"reference_count": len(refs)})]
        grays, used, skipped = [], [], []
        for i, r in enumerate(refs):
            ctx.progress(0.1 + 0.4 * i / len(refs), "reference residuals")
            try:
                g = load_gray(r)
            except UnsupportedInput as e:
                skipped.append({"file": os.path.basename(r), "reason": str(e)}); continue
            if g.shape != test.shape:
                skipped.append({"file": os.path.basename(r),
                                "reason": f"resolution {g.shape[::-1]} != test {test.shape[::-1]}"}); continue
            grays.append(g)
            with open(r, "rb") as fh:
                used.append({"file": os.path.basename(r), "sha256": hashlib.sha256(fh.read()).hexdigest()})
        raw["references_used"] = used
        raw["references_skipped"] = skipped
        if len(grays) < int(p["min_references"]):
            return raw, [self.finding(
                ctx, Status.INCONCLUSIVE,
                f"Only {len(grays)} usable reference(s) (same resolution, decodable); "
                f"{len(skipped)} skipped. At least {p['min_references']} required.",
                interpretation="Resolution mismatch can itself indicate a different device, a crop or a rescale; "
                               "this implementation cannot distinguish these.",
                methodology=M, measurements={"result_class": "insufficient_references", **raw},
                params={"reference_count": len(grays)})]
        ctx.progress(0.55, "fingerprint")
        k = extract_fingerprint(grays)
        raw["fingerprint_sha256"] = hashlib.sha256(k.tobytes()).hexdigest()
        ctx.progress(0.8, "PCE")
        stat, shift, peak = pce(zero_mean_total(wt), k * test)
        thr = float(p["pce_threshold"])
        raw.update({"pce": float(stat), "peak_correlation": peak, "peak_shift_yx": list(shift)})
        meas = {"pce": float(stat), "peak_correlation": peak, "peak_shift_yx": list(shift),
                "pce_threshold": thr, "reference_count": len(grays), "fingerprint_sha256": raw["fingerprint_sha256"]}
        art = self._plot(ctx, wt, k)
        ctx.progress(1.0, "done")
        if stat >= thr and shift == (0, 0):
            return raw, [self.finding(
                ctx, Status.NO_ANOMALY,
                f"Test residual correlates with the reference fingerprint (PCE={stat:.1f} >= {thr}, "
                f"peak at zero shift).",
                interpretation="Sensor-consistent with the supplied references. This is not an identification "
                               "of a physical camera and not evidence of authenticity.",
                methodology=M, measurements={"result_class": "sensor_consistent", **meas},
                artifacts=[art.name], params=p)]
        if stat >= thr:
            return raw, [self.finding(
                ctx, Status.ANOMALY,
                f"Strong correlation (PCE={stat:.1f}) but peak is displaced by (dy,dx)={shift}.",
                interpretation="A displaced peak is consistent with a crop/shift relative to the reference "
                               "geometry. Alternatively a spurious peak; verify manually.",
                methodology=M, measurements={"result_class": "shifted_match", **meas},
                artifacts=[art.name], params=p)]
        return raw, [self.finding(
            ctx, Status.INCONCLUSIVE,
            f"No significant correlation (PCE={stat:.1f} < {thr}).",
            interpretation="Does NOT show the image came from a different camera: scaling, cropping, "
                           "compression, denoising or weak references all produce the same outcome.",
            methodology=M, measurements={"result_class": "no_significant_correlation", **meas},
            artifacts=[art.name], params=p)]

    def _plot(self, ctx, wt, k):
        import cv2
        def norm(a):
            lo, hi = np.percentile(a, [1, 99]); return np.clip((a - lo) / max(hi - lo, 1e-9), 0, 1)
        side = np.hstack([norm(wt), norm(k)])
        img = (side * 255).astype(np.uint8)
        scale = min(1.0, 1600 / img.shape[1])
        if scale < 1:
            img = cv2.resize(img, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)
        return ctx.save_png("prnu_residual_vs_fingerprint", img,
                            legend="Left: test noise residual. Right: reference fingerprint K. Greyscale, "
                                   "each stretched to its own 1st..99th percentile.",
                            scale="per-panel percentile stretch (no common numeric scale)",
                            parameters={"denoiser": "adaptive-wiener-min-variance-3-5-7-9"})


register(PRNUEngine())
