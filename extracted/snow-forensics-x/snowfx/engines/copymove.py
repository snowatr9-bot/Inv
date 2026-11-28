"""A2: Copy-move forgery detection: SIFT keypoints + RANSAC similarity verification, and
block-based overlapping-DCT matching with shift-vector voting.

Trivial self-matches are removed (minimum displacement), a transformation is estimated with RANSAC
(similarity: rotation, uniform scale, translation) and must be supported by enough geometrically
consistent inliers. Repetitive natural textures (grids, foliage, fabric) can still cause false positives;
that limitation is reported with every finding.
"""
from __future__ import annotations

import cv2
import numpy as np
from scipy import ndimage
from scipy.fft import dctn

from ..core.engine import BaseEngine, RunContext, UnsupportedInput, register
from ..core.models import Region, Status
from .imgutil import load_gray, load_rgb


def sift_matches(gray8: np.ndarray, ratio: float, min_dist: float, max_kp: int):
    sift = cv2.SIFT_create(nfeatures=max_kp, contrastThreshold=0.02)
    kps, des = sift.detectAndCompute(gray8, None)
    if des is None or len(kps) < 8:
        return kps, [], 0
    bf = cv2.BFMatcher(cv2.NORM_L2)
    knn = bf.knnMatch(des, des, k=3)                       # first neighbour is the keypoint itself
    pairs = []
    for m in knn:
        if len(m) < 3:
            continue
        a, b = m[1], m[2]                                  # skip self-match m[0]
        if a.distance < ratio * b.distance:
            p1, p2 = np.array(kps[a.queryIdx].pt), np.array(kps[a.trainIdx].pt)
            if np.linalg.norm(p1 - p2) >= min_dist:
                pairs.append((a.queryIdx, a.trainIdx))
    # symmetric duplicates (A->B and B->A) are folded to a single undirected pair
    seen, uniq = set(), []
    for i, j in pairs:
        k = (min(i, j), max(i, j))
        if k not in seen:
            seen.add(k); uniq.append((i, j))
    return kps, uniq, len(pairs)


def verify_clusters(kps, pairs, min_inliers: int, thresh_px: float, max_clusters: int = 4):
    """Iteratively RANSAC similarity transforms; remove inliers; repeat."""
    remaining = list(pairs)
    clusters = []
    for _ in range(max_clusters):
        if len(remaining) < min_inliers:
            break
        src = np.float32([kps[i].pt for i, _ in remaining]); dst = np.float32([kps[j].pt for _, j in remaining])
        M, inl = cv2.estimateAffinePartial2D(src, dst, method=cv2.RANSAC, ransacReprojThreshold=thresh_px, maxIters=3000,
                                              confidence=0.995)
        if M is None or inl is None or int(inl.sum()) < min_inliers:
            break
        inl = inl.ravel().astype(bool)
        a, b = float(M[0, 0]), float(M[1, 0])
        scale = float(np.hypot(a, b)); rot = float(np.degrees(np.arctan2(b, a)))
        sel_src, sel_dst = src[inl], dst[inl]
        # discard near-identity transforms (self-similarity, not copying)
        disp = np.linalg.norm(sel_dst - sel_src, axis=1).mean()
        if not (abs(scale - 1) < 0.02 and abs(rot) < 1.0 and disp < 20):
            clusters.append({"inliers": int(inl.sum()), "scale": scale, "rotation_deg": rot,
                             "translation": [float(M[0, 2]), float(M[1, 2])], "src_pts": sel_src, "dst_pts": sel_dst})
        remaining = [pr for pr, keep in zip(remaining, inl) if not keep]
    return clusters


def hull_region(pts: np.ndarray, pad: int, W: int, H: int, label: str) -> Region:
    x0, y0 = pts.min(0); x1, y1 = pts.max(0)
    x0, y0 = max(0, int(x0) - pad), max(0, int(y0) - pad)
    return Region(x=x0, y=y0, w=min(W, int(x1) + pad) - x0, h=min(H, int(y1) + pad) - y0, label=label)


def dct_response_maps(gray: np.ndarray, B: int, n: int = 4) -> np.ndarray:
    """Low-frequency (n x n, DC dropped) DCT coefficients of the BxB block whose top-left corner is at every
    valid pixel (stride 1), computed as 2-D correlations. Returns (h-B+1, w-B+1, n*n-1)."""
    h, w = gray.shape
    x = np.arange(B)
    maps = []
    for u in range(n):
        for v in range(n):
            if u == 0 and v == 0:
                continue
            cu = np.sqrt((1 if u == 0 else 2) / B); cv_ = np.sqrt((1 if v == 0 else 2) / B)
            ky = cu * np.cos((2 * x + 1) * u * np.pi / (2 * B)); kx = cv_ * np.cos((2 * x + 1) * v * np.pi / (2 * B))
            ker = np.outer(ky, kx).astype(np.float32)
            r = cv2.filter2D(gray, cv2.CV_32F, ker, anchor=(0, 0), borderType=cv2.BORDER_REFLECT)
            maps.append(r[:h - B + 1, :w - B + 1])
    return np.stack(maps, -1)


def block_matches(gray: np.ndarray, B: int, divisor: float, sim_thr: float, min_dist: float, vote_thr: int,
                  max_px: int, K: int = 10):
    """Stride-1 overlapping block matching. Large images are area-downscaled to <= max_px pixels first."""
    h0, w0 = gray.shape
    f = 1.0
    if h0 * w0 > max_px:
        f = float(np.sqrt(max_px / (h0 * w0)))
        gray = cv2.resize(gray, (int(w0 * f), int(h0 * f)), interpolation=cv2.INTER_AREA)
    h, w = gray.shape
    maps = dct_response_maps(gray, B)
    gh, gw = maps.shape[:2]
    feat = np.round(maps.reshape(-1, maps.shape[-1]) / divisor).astype(np.int16)
    order = np.lexsort(feat.T[::-1])
    fs = feat[order].astype(np.float32)
    ys, xs = np.divmod(order, gw)                          # block top-left of each sorted entry
    pos = np.stack([xs, ys], 1).astype(np.int32)
    md = min_dist * f
    all_sh, all_i, all_k = [], [], []
    for k in range(1, K):
        d = np.linalg.norm(fs[:-k] - fs[k:], axis=1)
        ok = np.where(d <= sim_thr)[0]
        if not len(ok):
            continue
        sh = pos[ok + k] - pos[ok]
        flip = (sh[:, 0] < 0) | ((sh[:, 0] == 0) & (sh[:, 1] < 0))
        sh = np.where(flip[:, None], -sh, sh)
        keep = np.hypot(sh[:, 0], sh[:, 1]) >= md
        all_sh.append(sh[keep]); all_i.append(ok[keep]); all_k.append(np.full(keep.sum(), k))
    if not all_sh:
        return [], pos, f, (gh, gw), 0
    sh = np.concatenate(all_sh); idx = np.concatenate(all_i); kk = np.concatenate(all_k)
    code = (sh[:, 0].astype(np.int64) + 100000) * 200000 + (sh[:, 1] + 100000)
    uniq, inv, cnt = np.unique(code, return_inverse=True, return_counts=True)
    thr = max(vote_thr * f * f, 8)
    result = []
    for u in np.argsort(-cnt)[:6]:
        if cnt[u] < thr:
            break
        sel = np.where(inv == u)[0]
        result.append({"shift": (int(sh[sel[0], 0] / f), int(sh[sel[0], 1] / f)), "votes": int(cnt[u]),
                       "src": pos[idx[sel]] / f, "dst": pos[idx[sel] + kk[sel]] / f})
    return result, pos, f, (gh, gw), int(cnt.sum())


def is_lattice(shifts: list[tuple[int, int]], tol: float = 3.0) -> bool:
    """True when one detected shift vector is (close to) an integer multiple of another, which is the
    signature of a regularly repeating texture rather than a single pasted region."""
    for i, a in enumerate(shifts):
        for b in shifts[i + 1:]:
            for x, y in ((a, b), (b, a)):
                nx = np.hypot(*x)
                if nx < 1:
                    continue
                for m in (2, 3, 4):
                    if np.hypot(y[0] - m * x[0], y[1] - m * x[1]) <= tol * m:
                        return True
    return False


class CopyMoveEngine(BaseEngine):
    name = "copy_move"
    version = "1.0.0"
    input_requirements = "Decodable raster image at least 96x96."
    default_params = {"ratio": 0.6, "min_dist_px": 40, "min_inliers": 8, "ransac_px": 4.0, "max_keypoints": 8000,
                      "block": 16, "block_divisor": 4.0, "block_sim": 2.0, "block_votes": 40,
                      "block_max_px": 400000, "repetitive_area_frac": 0.25, "use_block": True, "use_sift": True}
    limitations = [
        "Repetitive textures (brick, tiles, foliage, fences) and symmetric objects can create matches that are not forgeries.",
        "Heavy post-processing of the pasted region (strong blur, noise, non-uniform scaling, perspective) defeats both methods.",
        "Block matching handles pure translation only; keypoint matching handles rotation and uniform scaling but needs textured regions.",
        "Flat or low-texture duplicated regions produce few keypoints and may be missed by the keypoint method.",
        "A match shows two similar regions exist; it does not show which is the source, or that either was edited.",
    ]

    def _run(self, ctx: RunContext, p):
        rgb = load_rgb(ctx.path)
        h, w = rgb.shape[:2]
        if min(h, w) < 96:
            raise UnsupportedInput("Image smaller than 96x96.")
        gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
        raw: dict = {"image_size": [w, h]}
        regions, details, art_names = [], [], []
        overlay = rgb.copy()
        palette = [(255, 0, 0), (0, 200, 255), (255, 160, 0), (180, 0, 255)]
        if p["use_sift"]:
            ctx.progress(0.1, "SIFT keypoints")
            kps, pairs, raw_pairs = sift_matches(gray, float(p["ratio"]), float(p["min_dist_px"]), int(p["max_keypoints"]))
            ctx.progress(0.35, "RANSAC verification")
            clusters = verify_clusters(kps, pairs, int(p["min_inliers"]), float(p["ransac_px"]))
            raw["sift"] = {"keypoints": len(kps), "candidate_pairs": len(pairs), "directed_matches": raw_pairs,
                           "verified_clusters": [{k: v for k, v in c.items() if not k.endswith("_pts")} for c in clusters]}
            for ci, c in enumerate(clusters):
                col = palette[ci % len(palette)]
                ra = hull_region(c["src_pts"], 12, w, h, f"copy-move-{ci + 1}-A")
                rb = hull_region(c["dst_pts"], 12, w, h, f"copy-move-{ci + 1}-B")
                regions += [ra, rb]
                for s, d in zip(c["src_pts"], c["dst_pts"]):
                    cv2.line(overlay, tuple(int(v) for v in s), tuple(int(v) for v in d), col, 1)
                    cv2.circle(overlay, tuple(int(v) for v in s), 3, col, -1); cv2.circle(overlay, tuple(int(v) for v in d), 3, col, -1)
                for r in (ra, rb):
                    cv2.rectangle(overlay, (r.x, r.y), (r.x + r.w, r.y + r.h), col, 2)
                details.append({"method": "SIFT+RANSAC", "inliers": c["inliers"], "scale": round(c["scale"], 4),
                                "rotation_deg": round(c["rotation_deg"], 2), "translation_px": [round(t, 1) for t in c["translation"]],
                                "region_a": ra.model_dump(), "region_b": rb.model_dump()})
        repetitive = False
        if p["use_block"]:
            ctx.progress(0.55, "block DCT matching")
            res, pos, f, grid, total_votes = block_matches(
                gray.astype(np.float32), int(p["block"]), float(p["block_divisor"]), float(p["block_sim"]),
                float(p["min_dist_px"]), int(p["block_votes"]), int(p["block_max_px"]))
            ctx.progress(0.85, "shift-vector clustering")
            B = int(p["block"])
            nblocks = grid[0] * grid[1]
            covered = np.zeros((h, w), np.uint8)
            cands = []
            for si, r in enumerate(res[:3]):
                m = np.zeros((h, w), np.uint8)
                for x, y in r["src"].astype(int):
                    m[y:y + B, x:x + B] = 1
                covered |= m
                lab, n = ndimage.label(ndimage.binary_closing(m, iterations=3))
                if n == 0:
                    continue
                sizes = ndimage.sum(m, lab, range(1, n + 1)); top = int(np.argmax(sizes)) + 1
                if sizes[top - 1] < 4 * B * B:
                    continue
                ys, xs = np.where(lab == top)
                ra = Region(x=int(xs.min()), y=int(ys.min()), w=int(xs.max() - xs.min() + B), h=int(ys.max() - ys.min() + B),
                            label=f"block-copy-{si + 1}-A")
                sx, sy = r["shift"]
                rb = Region(x=min(w - 1, ra.x + sx), y=min(h - 1, ra.y + sy), w=ra.w, h=ra.h, label=f"block-copy-{si + 1}-B")
                cands.append((r, ra, rb))
            frac = float(covered.sum()) / (h * w)
            lattice = is_lattice([c[0]["shift"] for c in cands])
            repetitive = bool(cands) and (frac > float(p["repetitive_area_frac"]) or lattice)
            raw["block"] = {"scale_used": f, "blocks": int(nblocks), "candidate_shifts": [
                {"shift_xy": list(r["shift"]), "votes": r["votes"]} for r in res[:3]],
                "covered_area_fraction": frac, "lattice_like": lattice, "repetitive_texture_suspected": repetitive}
            if not repetitive:
                for r, ra, rb in cands:
                    regions += [ra, rb]
                    for rr, col in ((ra, (0, 255, 0)), (rb, (255, 255, 0))):
                        cv2.rectangle(overlay, (rr.x, rr.y), (min(w - 1, rr.x + rr.w), min(h - 1, rr.y + rr.h)), col, 2)
                    details.append({"method": "block-DCT", "shift_xy": list(r["shift"]), "votes": r["votes"],
                                    "region_a": ra.model_dump(), "region_b": rb.model_dump()})
        art = ctx.save_png("copy_move_matches", overlay, legend="Lines/circles: verified keypoint matches (SIFT, per-cluster colours). "
                           "Green/yellow boxes: block-DCT source/duplicate.", scale="pixel coordinates of original image",
                           parameters={k: p[k] for k in ("ratio", "min_inliers", "block_votes")})
        M = ("SIFT self-matching with ratio test and minimum displacement, RANSAC similarity-transform verification; "
             "and 16px overlapping-block low-frequency DCT features, lexicographic sort, shift-vector voting.")
        meas = {"verified_detections": len(details), "details": details}
        ctx.progress(1.0, "done")
        if details:
            return raw, [self.finding(ctx, Status.ANOMALY,
                f"{len(details)} duplicated-region candidate(s) verified by geometric consistency.",
                interpretation="Two image areas are near-identical up to the estimated transform. Consistent with copy-move editing, "
                               "but repetitive scene content cannot be excluded.", methodology=M, measurements=meas, regions=regions,
                artifacts=[art.name], params=p)]
        if repetitive:
            return raw, [self.finding(ctx, Status.INCONCLUSIVE,
                "Many near-identical blocks were found, but their displacement vectors form a regular lattice or cover a very large "
                "fraction of the image, which indicates a repeating texture or pattern rather than a single duplicated region.",
                interpretation="Copy-move matching cannot separate natural repetition from editing in this image.",
                methodology=M, measurements={**meas, "block": raw.get("block")}, artifacts=[art.name], params=p)]
        n_kp = raw.get("sift", {}).get("keypoints", 0)
        if p["use_sift"] and n_kp < 50 and not p["use_block"]:
            return raw, [self.finding(ctx, Status.INCONCLUSIVE, f"Only {n_kp} keypoints found; too little texture for keypoint matching.",
                                      methodology=M, measurements=meas, artifacts=[art.name], params=p)]
        return raw, [self.finding(ctx, Status.NO_ANOMALY, "No geometrically verified duplicated regions found.", methodology=M,
                                  measurements=meas, artifacts=[art.name], params=p)]


register(CopyMoveEngine())
