"""Engine D: steganography and hidden-data forensics.

Spatial domain (lossless sources):  LSB chi-square on value pairs, Weighted-Stego (WS) payload estimate, bit-plane
visualisation, LSB-stream extraction probe.
DCT domain (baseline JPEG):          chi-square on quantized AC coefficient pairs (JSteg-style).
Container level:                      trailing data, appended signatures, metadata/segment payload inspection.
External tools (zsteg, binwalk, foremost) are run if installed; otherwise their absence is recorded.

Nothing extracted is ever executed. Carved bytes are written to a quarantine folder (mode 0600, .bin) with hashes.
Statistical indicators never prove steganography.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import subprocess
import zipfile
import io

import cv2
import numpy as np
from scipy.stats import chi2

from ..core.engine import BaseEngine, RunContext, register
from ..core.models import Status
from .file_structure import identify_signature, parse_jpeg, parse_png
from .imgutil import load_rgb, sniff_format
from .jpegcoef import JpegCorrupt, JpegUnsupported, decode_coefficients


def chi_pairs_p(values: np.ndarray, min_expected: float = 5.0) -> tuple[float | None, int]:
    """p-value that the histogram's value pairs (2k,2k+1) are equalised. p ~ 1 => equalised (LSB-replacement-like)."""
    h = np.bincount(values.astype(np.int64).ravel(), minlength=256).astype(np.float64)
    a, b = h[0::2], h[1::2]
    e = (a + b) / 2
    m = e >= min_expected
    if m.sum() < 3:
        return None, int(m.sum())
    x = (((a - e) ** 2) / np.where(e > 0, e, 1))[m].sum()
    return float(chi2.sf(x, m.sum() - 1)), int(m.sum())


def weighted_stego(ch: np.ndarray) -> float:
    """Fridrich/Ker Weighted-Stego estimate of the fraction of LSBs replaced (0..~1)."""
    x = ch.astype(np.float64)
    k = np.array([[0, 1, 0], [1, 0, 1], [0, 1, 0]], np.float64) / 4
    pred = cv2.filter2D(x, -1, k, borderType=cv2.BORDER_REFLECT)
    xt = np.where(x.astype(np.int64) % 2 == 0, x + 1, x - 1)
    m = cv2.blur(x, (3, 3)); v = cv2.blur(x * x, (3, 3)) - m * m
    w = 1.0 / (5.0 + v)
    return float(2 * (w * (x - pred) * (x - xt))[1:-1, 1:-1].sum() / w[1:-1, 1:-1].sum())


def jsteg_chi(coefs: np.ndarray) -> tuple[float | None, int]:
    """Chi-square over AC coefficient pairs (2k,2k+1), excluding 0 and 1 (JSteg skips them)."""
    ac = coefs.reshape(-1, 64)[:, 1:].ravel().astype(np.int64)
    ac = ac[(np.abs(ac) <= 127)]
    h = np.bincount(ac + 128, minlength=257).astype(np.float64)
    pairs_a, pairs_b = [], []
    for k in range(-63, 64):
        v0, v1 = 2 * k, 2 * k + 1
        if v0 == 0:                                         # JSteg skips the (0,1) pair
            continue
        if v0 + 128 < 0 or v1 + 128 > 256:
            continue
        pairs_a.append(h[v0 + 128]); pairs_b.append(h[v1 + 128])
    a, b = np.array(pairs_a), np.array(pairs_b)
    e = (a + b) / 2
    m = e >= 5
    if m.sum() < 3:
        return None, int(m.sum())
    x = (((a - e) ** 2) / np.where(e > 0, e, 1))[m].sum()
    return float(chi2.sf(x, m.sum() - 1)), int(m.sum())


STRONG_SIGS = [(b"PK\x03\x04", "ZIP archive"), (b"Rar!\x1a\x07", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
               (b"%PDF-", "PDF document"), (b"\x7fELF", "ELF executable"), (b"\x1f\x8b\x08", "gzip stream"),
               (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff\xe0", "JPEG image"), (b"SQLite format 3\x00", "SQLite database")]


def find_signature(body: bytes) -> tuple[str, int] | None:
    """First strong multi-byte file signature at ANY offset (used only inside small metadata containers)."""
    best = None
    for sig, name in STRONG_SIGS:
        i = body.find(sig)
        if i >= 0 and (best is None or i < best[1]):
            best = (name, i)
    return best


def shannon(b: bytes) -> float:
    if not b:
        return 0.0
    c = np.bincount(np.frombuffer(b, np.uint8), minlength=256).astype(np.float64)
    p = c[c > 0] / len(b)
    return float(-(p * np.log2(p)).sum())


def bits_to_bytes(bits: np.ndarray) -> bytes:
    n = len(bits) // 8 * 8
    return np.packbits(bits[:n]).tobytes()


def lsb_probe(rgb: np.ndarray, max_bytes: int = 4096):
    """Try common LSB read orders; report a stream only if it decodes to text or a known file signature."""
    h, w, _ = rgb.shape
    results = []
    orders = {"RGB-interleaved": rgb.reshape(-1), "R": rgb[..., 0].reshape(-1), "G": rgb[..., 1].reshape(-1),
              "B": rgb[..., 2].reshape(-1)}
    for name, flat in orders.items():
        for msb_first in (True, False):
            bits = (flat[: max_bytes * 8] & 1).astype(np.uint8)
            if not msb_first:
                bits = bits.reshape(-1, 8)[:, ::-1].reshape(-1)
            data = bits_to_bytes(bits)
            sig = identify_signature(data)
            run = re.match(rb"[\x20-\x7e\r\n\t]{12,}", data)
            if sig and not sig.startswith("script") and sig not in ("DOS/PE executable",) or (run and len(run.group()) >= 12):
                results.append({"order": name, "bit_order": "msb-first" if msb_first else "lsb-first",
                                "signature": sig, "text_prefix": (run.group()[:80].decode("ascii", "replace") if run else None),
                                "bytes_examined": len(data)})
    return results


def run_tool(name: str, args: list[str], timeout: int = 60):
    exe = shutil.which(name)
    if not exe:
        return {"available": False}
    try:
        r = subprocess.run([exe, *args], capture_output=True, timeout=timeout, shell=False, stdin=subprocess.DEVNULL)
        return {"available": True, "returncode": r.returncode, "stdout_head": r.stdout[:4000].decode("utf-8", "replace"),
                "stderr_head": r.stderr[:500].decode("utf-8", "replace")}
    except Exception as e:                                  # noqa: BLE001
        return {"available": True, "error": f"{type(e).__name__}: {e}"}


class StegoEngine(BaseEngine):
    name = "steganography"
    version = "1.0.0"
    input_requirements = "Any image. Pixel statistics need lossless sources; DCT statistics need baseline JPEG."
    default_params = {"chi_p_threshold": 0.95, "ws_threshold": 0.15, "min_channels": 2, "jsteg_p_threshold": 0.95}
    limitations = [
        "Statistical indicators can arise from non-steganographic causes (smooth synthetic content, saturation, prior processing).",
        "No indicator proves hidden data. Only carved/extracted bytes are direct evidence, and extraction is attempted only for "
        "appended data and simple LSB layouts.",
        "Adaptive/content-aware embedding (e.g. HUGO, S-UNIWARD), encrypted payloads, and payloads spread by a key are not detected.",
        "WS and chi-square target LSB *replacement*; LSB *matching* (+/-1) and DCT methods other than JSteg-like are not covered.",
        "zsteg, binwalk and foremost are used only when installed; their absence is recorded in the raw output.",
    ]

    def _run(self, ctx: RunContext, p):
        path = ctx.path
        fmt = sniff_format(path)[0]
        data = open(path, "rb").read()
        M = ("Container inspection (trailing bytes, segment/chunk payloads, signatures); pixel LSB chi-square + Weighted-Stego; "
             "JPEG DCT-pair chi-square; LSB-stream extraction probe.")
        findings, raw = [], {"format": fmt, "external_tools": {}}
        ctx.progress(0.05, "container inspection")
        trailing, payload_segments = b"", []
        if fmt == "jpeg":
            info = parse_jpeg(data); trailing = info["trailing"]
            for s in info["segments"]:
                if s["marker"] == "COM" or (s["marker"].startswith("APP") and "identifies_as" not in s):
                    off = s["offset"] + 4; body = data[off:off + s["length"] - 2]
                    payload_segments.append((s["marker"], s["offset"], body))
        elif fmt == "png":
            info = parse_png(data); trailing = info["trailing"]
            for c in info["chunks"]:
                if c["type"] in ("tEXt", "zTXt", "iTXt") or (c["type"][0].islower() and c["type"] not in ("pHYs", "gAMA", "tIME", "sRGB", "cHRM")):
                    off = c["offset"] + 8
                    payload_segments.append((c["type"], c["offset"], data[off:off + c["length"]]))
        elif fmt in ("gif", "bmp", "webp"):
            from .file_structure import FileStructureEngine  # noqa: F401  (trailing logic is in that engine)
            if fmt == "gif" and data.rstrip(b"\x00").endswith(b"\x3b"):
                trailing = data[data.rfind(b"\x3b") + 1:]
        raw["trailing_bytes"] = len(trailing)
        # ---- appended data
        qdir = os.path.join(ctx.out_dir, "quarantine")
        carved = []
        nz = trailing.strip(b"\x00\r\n ")
        if nz:
            os.makedirs(qdir, exist_ok=True)
            sha = hashlib.sha256(trailing).hexdigest()
            fp = os.path.join(qdir, f"trailing_{sha[:16]}.bin")
            with open(fp, "wb") as fh:
                fh.write(trailing)
            os.chmod(fp, 0o600)
            sig = identify_signature(trailing)
            entry = {"kind": "trailing_data", "bytes": len(trailing), "sha256": sha, "signature": sig,
                     "entropy_bits_per_byte": round(shannon(trailing), 3), "head_hex": trailing[:32].hex(),
                     "quarantine_file": os.path.relpath(fp, ctx.out_dir), "executed": False}
            if sig == "ZIP archive":
                try:
                    with zipfile.ZipFile(io.BytesIO(trailing)) as zf:           # listing only: nothing is extracted
                        entry["zip_entries"] = [{"name": i.filename[:120], "size": i.file_size, "compressed": i.compress_size,
                                                 "encrypted": bool(i.flag_bits & 1)} for i in zf.infolist()[:50]]
                except zipfile.BadZipFile:
                    entry["zip_entries"] = "not a valid/complete ZIP central directory"
            printable = re.match(rb"[\x20-\x7e\r\n\t]{16,}", trailing)
            if printable:
                entry["text_preview"] = printable.group()[:200].decode("ascii", "replace")
            carved.append(entry)
            findings.append(self.finding(ctx, Status.ANOMALY,
                f"{len(trailing)} bytes follow the image end marker" + (f" and start with a {sig} signature" if sig else "") + ".",
                interpretation="Appended data is a standard concealment/packaging method, but also arises benignly. "
                               "The bytes were copied to quarantine (never executed) for examination.",
                methodology=M, measurements=entry, params=p))
        # ---- metadata/segment payloads
        for kind, off, body in payload_segments:
            if len(body) < 24:
                continue
            e = shannon(body)
            fs = find_signature(body)
            sig = f"{fs[0]} at +{fs[1]}" if fs else None
            b64 = re.fullmatch(rb"[A-Za-z0-9+/=\s]{64,}", body) is not None
            if sig or b64 or (len(body) > 256 and e > 7.2):
                carved.append({"kind": "segment_payload", "segment": kind, "offset": off, "bytes": len(body),
                               "signature": sig, "base64_like": b64, "entropy": round(e, 3)})
                findings.append(self.finding(ctx, Status.ANOMALY,
                    f"{kind} segment at offset {off} ({len(body)} bytes) looks like a payload: "
                    + ("known signature " + sig if sig else "base64-like text" if b64 else f"entropy {e:.2f} bits/byte") + ".",
                    interpretation="Unusual content in a metadata container; may be an embedded file or opaque data.",
                    methodology=M, measurements=carved[-1], params=p))
        raw["carved"] = carved
        # ---- spatial analysis
        ctx.progress(0.3, "pixel statistics")
        lossless = fmt in ("png", "bmp", "tiff", "gif")
        if fmt == "jpeg":
            try:
                jd = decode_coefficients(path)
                pj, npairs = jsteg_chi(jd.components[0].coefs)
                raw["jpeg_dct_chi"] = {"p": pj, "pairs_used": npairs}
                if pj is None:
                    findings.append(self.finding(ctx, Status.INCONCLUSIVE, "Too few DCT coefficient pairs for a chi-square test.",
                                                 methodology=M, params=p))
                elif pj >= float(p["jsteg_p_threshold"]):
                    findings.append(self.finding(ctx, Status.ANOMALY,
                        f"AC coefficient value pairs are statistically equalised (chi-square p={pj:.3f}).",
                        interpretation="Equalised pairs are expected after JSteg-style LSB replacement in DCT coefficients, but can also arise "
                                       "from very low JPEG quality or unusual content.", methodology=M,
                        measurements={"p": pj, "pairs_used": npairs}, params=p))
                else:
                    findings.append(self.finding(ctx, Status.NO_ANOMALY, f"No DCT-pair equalisation (p={pj:.3g}).",
                                                 methodology=M, measurements={"p": pj, "pairs_used": npairs}, params=p))
            except (JpegUnsupported, JpegCorrupt) as e:
                findings.append(self.finding(ctx, Status.INCONCLUSIVE, f"DCT-domain test not run: {e}", methodology=M, params=p))
        rgb = None
        if fmt != "jpeg":
            try:
                rgb = load_rgb(path)
            except Exception as e:                           # noqa: BLE001
                findings.append(self.finding(ctx, Status.UNSUPPORTED, f"Pixel analysis not possible: {e}", methodology=M, params=p))
        if rgb is not None and lossless:
            chans = []
            for c in range(3):
                full, _ = chi_pairs_p(rgb[..., c])
                pre, _ = chi_pairs_p(rgb[..., c].reshape(-1)[: rgb[..., c].size // 4])
                wsv = weighted_stego(rgb[..., c])
                lsb = (rgb[..., c] & 1)
                ent = shannon(np.packbits(lsb.reshape(-1)).tobytes())
                chans.append({"channel": "RGB"[c], "chi_p_full": full, "chi_p_first_quarter": pre, "ws_estimate": wsv,
                              "lsb_plane_entropy_bits_per_byte": round(ent, 4), "lsb_ones_fraction": float(lsb.mean())})
            raw["lsb_channels"] = chans
            n_chi = sum(1 for c in chans if max(c["chi_p_full"] or 0, c["chi_p_first_quarter"] or 0) >= float(p["chi_p_threshold"]))
            ws_mean = float(np.mean([c["ws_estimate"] for c in chans]))
            n_ws = sum(1 for c in chans if c["ws_estimate"] >= float(p["ws_threshold"]))
            ctx.progress(0.6, "visualisations")
            gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
            tiles = [((gray >> b) & 1) * 255 for b in range(8)]
            grid = np.vstack([np.hstack(tiles[:4]), np.hstack(tiles[4:])]).astype(np.uint8)
            s = max(1, 1600 // grid.shape[1]) if grid.shape[1] < 1600 else 1
            a_bp = ctx.save_png("bit_planes_luma", np.kron(grid, np.ones((1, 1), np.uint8)) if s == 1 else grid,
                                legend="Luma bit planes. Top row left-to-right: bit 0 (LSB), 1, 2, 3. Bottom row: bits 4..7. White = bit set.",
                                scale="binary", explanation="Structure visible in low planes of natural images is normal; random-looking "
                                                           "low planes are not by themselves proof of embedding.")
            lsb_rgb = np.stack([(rgb[..., c] & 1) * 255 for c in range(3)], -1).astype(np.uint8)
            a_lsb = ctx.save_png("lsb_plane_rgb", lsb_rgb, legend="LSB of each colour channel mapped to its own colour (R,G,B).", scale="binary")
            probe = lsb_probe(rgb)
            raw["lsb_extraction_probe"] = probe
            if probe:
                findings.append(self.finding(ctx, Status.ANOMALY,
                    f"LSB stream read in {probe[0]['order']} / {probe[0]['bit_order']} order decodes to "
                    + (f"a {probe[0]['signature']} signature" if probe[0]["signature"] else f"readable text: {probe[0]['text_prefix']!r}") + ".",
                    interpretation="Direct evidence of structured data in the low bits; text shown is exactly what was extracted.",
                    methodology=M, measurements={"probe": probe[:4]}, artifacts=[a_lsb.name], params=p))
            if n_chi >= int(p["min_channels"]) and n_ws >= int(p["min_channels"]):
                findings.append(self.finding(ctx, Status.ANOMALY,
                    f"LSB statistics indicate possible replacement embedding: chi-square pair equalisation in {n_chi}/3 channels and "
                    f"WS payload estimate {ws_mean:.2f} (mean).",
                    interpretation="Consistent with LSB replacement steganography. Could also be produced by noise-free synthetic content.",
                    methodology=M, measurements={"channels": chans, "ws_mean": ws_mean}, artifacts=[a_bp.name, a_lsb.name], params=p))
            elif n_chi >= 1 or n_ws >= 1:
                findings.append(self.finding(ctx, Status.INCONCLUSIVE,
                    f"Mixed LSB indicators (chi-square in {n_chi}/3 channels, WS in {n_ws}/3; WS mean {ws_mean:.2f}).",
                    interpretation="Not enough agreement across channels to call it.", methodology=M,
                    measurements={"channels": chans}, artifacts=[a_bp.name], params=p))
            else:
                findings.append(self.finding(ctx, Status.NO_ANOMALY, f"No LSB-replacement indicators (WS mean {ws_mean:.2f}).",
                                             methodology=M, measurements={"channels": chans, "ws_mean": ws_mean},
                                             artifacts=[a_bp.name], params=p))
        elif rgb is not None:
            findings.append(self.finding(ctx, Status.UNSUPPORTED,
                f"Spatial LSB analysis is not defined for {fmt.upper()} (lossy/unsupported container).", methodology=M, params=p))
        # ---- external tools
        ctx.progress(0.85, "external tools")
        ext = raw["external_tools"]
        ext["zsteg"] = run_tool("zsteg", ["-a", path]) if fmt in ("png", "bmp") else {"available": bool(shutil.which("zsteg")), "skipped": "PNG/BMP only"}
        ext["binwalk"] = run_tool("binwalk", [path])
        ext["foremost"] = {"available": bool(shutil.which("foremost")), "note": "not run automatically: writes files; use quarantine workflow manually"}
        missing = [k for k, v in ext.items() if not v.get("available")]
        raw["external_tools_missing"] = missing
        if not findings:
            findings.append(self.finding(ctx, Status.NO_ANOMALY, "No hidden-data indicators found by implemented checks.", methodology=M, params=p))
        ctx.progress(1.0, "done")
        return raw, findings


register(StegoEngine())
