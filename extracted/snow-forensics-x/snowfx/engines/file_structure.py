"""Engine E: image structure and file forensics (signature, segments/chunks, corruption)."""
from __future__ import annotations

import os
import struct
import zlib

from ..core.engine import BaseEngine, RunContext, register
from ..core.models import Region, Status
from .imgutil import ext_format, sniff_format

SIGS = [(b"PK\x03\x04", "ZIP archive"), (b"Rar!\x1a\x07", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (b"%PDF-", "PDF document"), (b"\x7fELF", "ELF executable"), (b"MZ", "DOS/PE executable"),
        (b"\x1f\x8b\x08", "gzip stream"), (b"\xff\xd8\xff", "JPEG image"), (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"GIF8", "GIF image"), (b"BZh", "bzip2 stream"), (b"SQLite format 3", "SQLite database"),
        (b"#!", "script shebang"), (b"<?php", "PHP source"), (b"<script", "HTML script")]

APP_IDS = [(b"JFIF\x00", "JFIF"), (b"Exif\x00\x00", "Exif"), (b"http://ns.adobe.com/xap/1.0/\x00", "XMP"),
           (b"http://ns.adobe.com/xmp/extension/\x00", "XMP-extension"), (b"ICC_PROFILE\x00", "ICC profile"),
           (b"Photoshop 3.0\x00", "Photoshop/IPTC"), (b"MPF\x00", "Multi-Picture Format"),
           (b"Adobe", "Adobe"), (b"FPXR", "FlashPix")]


def identify_signature(blob: bytes) -> str | None:
    for sig, name in SIGS:
        if blob.startswith(sig):
            return name
    return None


def parse_jpeg(data: bytes) -> dict:
    segs, anomalies = [], []
    pos, n = 2, len(data)
    eoi_end = None
    sos_seen = False
    soi_count = data.count(b"\xff\xd8\xff")
    thumbs = []
    while pos < n:
        if data[pos] != 0xFF:
            anomalies.append(f"non-marker byte 0x{data[pos]:02x} at offset {pos}")
            pos += 1; continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        m = data[pos]; start = pos - 1; pos += 1
        if m == 0xD9:
            segs.append({"marker": "EOI", "offset": start, "length": 2}); eoi_end = pos
            break
        if m in (0x01,) or 0xD0 <= m <= 0xD7 or m == 0xD8:
            continue
        if pos + 2 > n:
            anomalies.append("file truncated inside segment header"); break
        (ln,) = struct.unpack(">H", data[pos:pos + 2])
        if ln < 2 or pos + ln > n:
            anomalies.append(f"segment 0x{m:02X} at {start} declares length {ln} beyond file end")
            segs.append({"marker": f"0x{m:02X}", "offset": start, "length": ln, "truncated": True}); break
        body = data[pos + 2:pos + ln]
        info = {"marker": {0xE0 + i: f"APP{i}" for i in range(16)}.get(m, {
            0xDB: "DQT", 0xC0: "SOF0", 0xC1: "SOF1", 0xC2: "SOF2", 0xC4: "DHT", 0xDA: "SOS", 0xDD: "DRI",
            0xFE: "COM"}.get(m, f"0x{m:02X}")), "offset": start, "length": ln + 2}
        if 0xE0 <= m <= 0xEF:
            for ident, name in APP_IDS:
                if body.startswith(ident):
                    info["identifies_as"] = name
                    if name == "Exif" and b"\xff\xd8\xff" in body[6:]:
                        thumbs.append({"offset": start, "note": "JPEG data embedded in Exif segment (thumbnail)"})
                    break
        if m == 0xFE:
            info["comment_preview"] = body[:80].decode("latin-1", "replace")
        segs.append(info)
        pos += ln
        if m == 0xDA:
            sos_seen = True
            # skip entropy-coded data
            while pos < n - 1:
                if data[pos] == 0xFF and data[pos + 1] not in (0x00,) and not (0xD0 <= data[pos + 1] <= 0xD7):
                    break
                pos += 1
            if pos >= n - 1 and not data.endswith(b"\xff\xd9"):
                anomalies.append("entropy-coded data runs to end of file without EOI (truncated)")
                break
    if not sos_seen:
        anomalies.append("no Start-Of-Scan segment found")
    if eoi_end is None:
        anomalies.append("EOI marker not found: file is truncated or unterminated")
    trailing = b""
    if eoi_end is not None and eoi_end < n:
        trailing = data[eoi_end:]
    return {"segments": segs, "anomalies": anomalies, "eoi_end": eoi_end, "trailing": trailing,
            "soi_count": soi_count, "embedded_thumbnails": thumbs}


def parse_png(data: bytes) -> dict:
    pos, chunks, anomalies = 8, [], []
    ihdr = None
    idat = bytearray()
    iend_end = None
    seen_order = []
    while pos + 8 <= len(data):
        (ln,) = struct.unpack(">I", data[pos:pos + 4]); typ = data[pos + 4:pos + 8]
        end = pos + 12 + ln
        if end > len(data):
            anomalies.append(f"chunk {typ!r} at {pos} extends beyond end of file (truncated)")
            chunks.append({"type": typ.decode("latin-1"), "offset": pos, "length": ln, "truncated": True}); break
        body = data[pos + 8:pos + 8 + ln]
        (crc,) = struct.unpack(">I", data[pos + 8 + ln:end])
        ok = zlib.crc32(typ + body) & 0xFFFFFFFF == crc
        if not ok:
            anomalies.append(f"CRC mismatch in chunk {typ.decode('latin-1')} at offset {pos}")
        c = {"type": typ.decode("latin-1"), "offset": pos, "length": ln, "crc_ok": ok}
        if typ == b"IHDR" and ln == 13:
            ihdr = struct.unpack(">IIBBBBB", body); c["ihdr"] = ihdr
        if typ == b"IDAT":
            idat += body
        if typ in (b"tEXt", b"zTXt", b"iTXt"):
            c["keyword"] = body.split(b"\x00", 1)[0].decode("latin-1", "replace")[:80]
        chunks.append(c); seen_order.append(typ)
        pos = end
        if typ == b"IEND":
            iend_end = pos; break
    if not chunks or chunks[0]["type"] != "IHDR":
        anomalies.append("first chunk is not IHDR")
    if iend_end is None:
        anomalies.append("IEND chunk missing: file is truncated or unterminated")
    if b"IDAT" not in seen_order:
        anomalies.append("no IDAT chunk")
    stream_info = {}
    if ihdr and idat:
        w, h, depth, ctype, _, _, interlace = ihdr
        ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype, 0)
        d = zlib.decompressobj()
        try:
            raw = d.decompress(bytes(idat)); eof = d.eof
            stream_info = {"decompressed_bytes": len(raw), "zlib_stream_complete": eof}
            if interlace == 0 and ch:
                expect = h * (1 + (w * ch * depth + 7) // 8)
                stream_info["expected_bytes"] = expect
                if len(raw) < expect:
                    anomalies.append(f"pixel data short: {len(raw)} of {expect} bytes (truncated/corrupt)")
                elif len(raw) > expect:
                    anomalies.append(f"pixel stream longer than expected ({len(raw)} > {expect})")
            if not eof:
                anomalies.append("IDAT zlib stream incomplete")
        except zlib.error as e:
            anomalies.append(f"IDAT zlib error: {e}")
    trailing = data[iend_end:] if iend_end is not None and iend_end < len(data) else b""
    return {"chunks": chunks, "anomalies": anomalies, "trailing": trailing, "ihdr": ihdr, "stream": stream_info,
            "eoi_end": iend_end}


class FileStructureEngine(BaseEngine):
    name = "file_structure"
    version = "1.0.0"
    input_requirements = "Any file. Deep parsing for JPEG/PNG; header checks for GIF/BMP/TIFF/WebP."
    limitations = ["Parsers are conservative structural checks, not full format validators.",
                   "A structurally clean file can still have been edited.",
                   "HEIC/RAW container parsing is not implemented; such files are reported as unsupported for deep parsing."]

    def _run(self, ctx: RunContext, params):
        path = ctx.path
        data = open(path, "rb").read()
        fmt, mime = sniff_format(path)
        ctx.progress(0.1, "signature")
        raw: dict = {"size_bytes": len(data), "detected_format": fmt, "detected_mime": mime,
                     "first_16_bytes_hex": data[:16].hex()}
        findings = []
        M = "Byte-level parsing of container structure against the format specification."
        original_name = params.get("original_name") or os.path.basename(path)
        ef = ext_format(original_name)
        raw["extension_format"] = ef
        if fmt == "unknown":
            findings.append(self.finding(ctx, Status.ANOMALY,
                f"File signature (first bytes {data[:8].hex()}) matches no supported image format.",
                methodology=M, measurements={"first_bytes_hex": data[:16].hex()},
                interpretation="File may not be an image, may be damaged at the header, or is an unsupported format."))
            return raw, findings
        if ef and ef != fmt:
            findings.append(self.finding(ctx, Status.ANOMALY,
                f"Extension suggests '{ef}' but content signature is '{fmt}'.", methodology=M,
                measurements={"extension_format": ef, "content_format": fmt},
                interpretation="Mismatched extension is common after renaming or conversion; it can also be used to disguise a file."))
        parsed = None
        ctx.progress(0.3, "parsing structure")
        if fmt == "jpeg":
            parsed = parse_jpeg(data)
            raw["segments"] = parsed["segments"]; raw["soi_marker_count"] = parsed["soi_count"]
            raw["embedded_thumbnails"] = parsed["embedded_thumbnails"]
            q = [s for s in parsed["segments"] if s["marker"] == "DQT"]
            raw["dqt_segments"] = len(q)
            sof = [s["marker"] for s in parsed["segments"] if s["marker"].startswith("SOF")]
            raw["sof"] = sof
            if "SOF2" in sof:
                raw["jpeg_mode"] = "progressive"
            elif sof:
                raw["jpeg_mode"] = "baseline/extended sequential"
        elif fmt == "png":
            parsed = parse_png(data)
            raw["chunks"] = parsed["chunks"]; raw["png_stream"] = parsed["stream"]
            if parsed["ihdr"]:
                raw["ihdr"] = dict(zip(["width", "height", "bit_depth", "color_type", "compression", "filter",
                                        "interlace"], parsed["ihdr"]))
            unk = [c["type"] for c in parsed["chunks"] if c["type"][0].islower() and c["type"] not in
                   ("tEXt", "zTXt", "iTXt", "tIME", "pHYs", "gAMA", "cHRM", "sRGB", "iCCP", "bKGD", "tRNS",
                    "sBIT", "hIST", "sPLT", "eXIf", "acTL", "fcTL", "fdAT", "oFFs", "sCAL")]
            raw["unknown_ancillary_chunks"] = unk
            if unk:
                findings.append(self.finding(ctx, Status.ANOMALY,
                    f"Non-standard ancillary chunks present: {sorted(set(unk))}.", methodology=M,
                    measurements={"chunks": unk},
                    interpretation="Private chunks may carry editor data or hidden content; inspect with the steganography engine."))
        elif fmt == "gif":
            raw["gif_trailer_present"] = data.rstrip(b"\x00").endswith(b"\x3b")
            parsed = {"anomalies": [] if raw["gif_trailer_present"] else ["GIF trailer (0x3B) missing"],
                      "trailing": b"", "eoi_end": None}
            if raw["gif_trailer_present"]:
                last = data.rfind(b"\x3b")
                parsed["trailing"] = data[last + 1:]
        elif fmt == "bmp" and len(data) >= 14:
            declared = struct.unpack("<I", data[2:6])[0]
            raw["bmp_declared_size"] = declared
            parsed = {"anomalies": [], "trailing": b"", "eoi_end": None}
            if declared > len(data):
                parsed["anomalies"].append(f"BMP header declares {declared} bytes but file has {len(data)} (truncated)")
            elif declared < len(data):
                parsed["trailing"] = data[declared:]
        elif fmt == "webp" and len(data) >= 12:
            declared = struct.unpack("<I", data[4:8])[0] + 8
            raw["webp_declared_size"] = declared
            parsed = {"anomalies": [], "trailing": b"", "eoi_end": None}
            if declared > len(data):
                parsed["anomalies"].append(f"RIFF declares {declared} bytes but file has {len(data)} (truncated)")
            elif declared < len(data):
                parsed["trailing"] = data[declared:]
        elif fmt == "tiff":
            bo = "<" if data[:2] == b"II" else ">"
            off = struct.unpack(bo + "I", data[4:8])[0]
            raw["tiff_ifd0_offset"] = off
            parsed = {"anomalies": [] if off < len(data) else ["IFD0 offset points beyond end of file"],
                      "trailing": b"", "eoi_end": None}
        else:
            parsed = {"anomalies": [], "trailing": b"", "eoi_end": None}
            raw["note"] = f"Deep structure parsing not implemented for '{fmt}'."
        ctx.progress(0.7, "evaluating anomalies")
        for a in parsed["anomalies"]:
            kind = "corruption" if any(k in a for k in ("CRC", "zlib", "short", "length")) else "truncation/structure"
            findings.append(self.finding(ctx, Status.ANOMALY, a, methodology=M,
                measurements={"kind": kind},
                interpretation="Indicates damage, incomplete transfer, or deliberate structural modification."))
        trailing = parsed.get("trailing", b"")
        raw["trailing_bytes"] = len(trailing)
        if trailing:
            nz = trailing.strip(b"\x00\r\n ")
            sig = identify_signature(trailing)
            raw["trailing_signature"] = sig; raw["trailing_head_hex"] = trailing[:32].hex()
            if nz:
                findings.append(self.finding(ctx, Status.ANOMALY,
                    f"{len(trailing)} bytes of data follow the end-of-image marker"
                    + (f"; begins with a {sig} signature." if sig else "."),
                    methodology=M, regions=[],
                    measurements={"trailing_bytes": len(trailing), "offset": parsed["eoi_end"],
                                  "signature": sig, "head_hex": trailing[:32].hex()},
                    interpretation="Appended data is a recognised concealment and packaging technique but also arises "
                                   "legitimately (e.g. camera maker notes, MPF). Content must be inspected; nothing is executed."))
        if not any(f.status == Status.ANOMALY for f in findings):
            findings.append(self.finding(ctx, Status.NO_ANOMALY,
                f"No structural anomalies found in {fmt.upper()} container checks.", methodology=M,
                measurements={"size_bytes": len(data)}))
        ctx.progress(1.0, "done")
        return raw, findings


register(FileStructureEngine())
