"""Engine C: metadata forensics.

Parser strategy: ExifTool is used when present on PATH (run with a timeout, no shell). In this build
ExifTool is NOT installed, so a native parser (Pillow's EXIF reader + our own XMP/IPTC/ICC parsing) is used and
the output states which backend produced it. The native parser covers far fewer tags than ExifTool,
and MakerNotes are not decoded.

Hard rules: filesystem times of the stored evidence copy are never treated as capture times; the mere presence
of metadata is never treated as trustworthy.
"""
from __future__ import annotations

import base64
import io
import json
import os
import re
import shutil
import struct
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from fractions import Fraction

import numpy as np
from PIL import ExifTags, Image

from ..core.engine import BaseEngine, RunContext, register
from ..core.models import Status
from .imgutil import sniff_format

TAGS, GPSTAGS = ExifTags.TAGS, ExifTags.GPSTAGS
EDITORS = re.compile(r"photoshop|lightroom|gimp|paint\.net|pixelmator|affinity|snapseed|picsart|canva|"
                     r"capture one|darktable|rawtherapee|luminar|facetune|photoscape|imagemagick|"
                     r"gimp|acdsee|corel|fotor|pixlr|lightx|vsco|adobe", re.I)
EXIF_DT = "%Y:%m:%d %H:%M:%S"


def jsonable(v, depth=0):
    if isinstance(v, bytes):
        return {"bytes": len(v), "hex_head": v[:24].hex()} if len(v) > 64 or not v.isascii() else v.decode("ascii", "replace").rstrip("\x00")
    if isinstance(v, (tuple, list)):
        return [jsonable(x, depth + 1) for x in v][:64]
    if hasattr(v, "numerator") and hasattr(v, "denominator"):
        try:
            return float(v)
        except Exception:                                   # noqa: BLE001
            return str(v)
    if isinstance(v, dict):
        return {str(k): jsonable(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (int, float, str)) or v is None:
        return v
    return str(v)


def parse_dt(s: str | None, offset: str | None = None) -> datetime | None:
    if not s or not isinstance(s, str):
        return None
    s = s.strip().replace("\x00", "")
    for fmt in (EXIF_DT, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            d = datetime.strptime(s[:26] if "%f" in fmt else s[:19], fmt)
            break
        except ValueError:
            d = None
    if d is None:
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})?", s)
        if not m:
            return None
        d = datetime(*[int(x) for x in m.groups()[:6]])
        if m.group(7):
            offset = "+00:00" if m.group(7) == "Z" else m.group(7)
    if offset and re.fullmatch(r"[+-]\d{2}:\d{2}", offset):
        sign = 1 if offset[0] == "+" else -1
        d = d.replace(tzinfo=timezone(sign * timedelta(hours=int(offset[1:3]), minutes=int(offset[4:6]))))
    return d


def dms_to_deg(dms, ref) -> float | None:
    try:
        d, m, s = [float(x) for x in dms]
        v = d + m / 60 + s / 3600
        return -v if str(ref).upper() in ("S", "W") else v
    except Exception:                                       # noqa: BLE001
        return None


def read_exif(path: str):
    out = {"IFD0": {}, "Exif": {}, "GPS": {}, "Interop": {}, "IFD1": {}}
    thumb = None
    with Image.open(path) as im:
        size = im.size
        ex = im.getexif()
        if not ex:
            return out, None, size, im.info.get("icc_profile")
        for k, v in ex.items():
            out["IFD0"][TAGS.get(k, f"0x{k:04X}")] = v
        for name, ifd_id, key in (("Exif", 0x8769, "Exif"), ("GPS", 0x8825, "GPS"), ("Interop", 0xA005, "Interop"),):
            try:
                sub = ex.get_ifd(ifd_id)
            except Exception:                               # noqa: BLE001
                sub = {}
            tab = GPSTAGS if name == "GPS" else TAGS
            for k, v in sub.items():
                out[key][tab.get(k, f"0x{k:04X}")] = v
        try:
            ifd1 = ex.get_ifd(1) if hasattr(ex, "get_ifd") else {}
            for k, v in ifd1.items():
                out["IFD1"][TAGS.get(k, f"0x{k:04X}")] = v
        except Exception:                                   # noqa: BLE001
            pass
        icc = im.info.get("icc_profile")
        try:
            thumb = ex.get_ifd(0x0000) and None
        except Exception:                                   # noqa: BLE001
            thumb = None
    return out, thumb, size, icc


def extract_jpeg_thumbnail(path: str):
    """Locate the JPEG thumbnail embedded in the Exif APP1 segment, if any."""
    data = open(path, "rb").read()
    if data[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 < len(data):
        if data[pos] != 0xFF:
            break
        m = data[pos + 1]
        ln = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if m == 0xE1 and data[pos + 4:pos + 10] == b"Exif\x00\x00":
            seg = data[pos + 10:pos + 2 + ln]
            i = seg.find(b"\xff\xd8\xff", 8)
            if i > 0:
                j = seg.rfind(b"\xff\xd9")
                if j > i:
                    try:
                        with Image.open(io.BytesIO(seg[i:j + 2])) as t:
                            return t.size
                    except Exception:                       # noqa: BLE001
                        return "undecodable"
        if m == 0xDA:
            break
        pos += 2 + ln
    return None


def read_xmp(path: str) -> dict | None:
    data = open(path, "rb").read()
    i = data.find(b"<x:xmpmeta")
    if i < 0:
        i = data.find(b"<rdf:RDF")
    if i < 0:
        return None
    j = data.find(b"</x:xmpmeta>", i)
    packet = data[i:j + 12 if j > 0 else i + 65536]
    if b"<!DOCTYPE" in packet or b"<!ENTITY" in packet:
        return {"error": "XMP packet contains DOCTYPE/ENTITY declarations; not parsed (untrusted input).", "bytes": len(packet)}
    props: dict = {"packet_bytes": len(packet)}
    try:
        root = ET.fromstring(packet.decode("utf-8", "replace"))
    except ET.ParseError as e:
        return {"error": f"XMP parse error: {e}", "bytes": len(packet)}
    agents, count = [], 0
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if el.text and el.text.strip() and tag not in ("li", "Seq", "Bag", "Alt", "RDF", "xmpmeta"):
            props.setdefault(tag, el.text.strip()[:200])
        for k, v in el.attrib.items():
            kk = k.split("}")[-1]
            if kk not in ("about", "parseType") and count < 300:
                props.setdefault(kk, v[:200]); count += 1
            if kk == "softwareAgent":
                agents.append(v)
        if tag == "softwareAgent" and el.text:
            agents.append(el.text.strip())
    props["history_software_agents"] = sorted(set(agents))
    return props


def read_iptc(path: str) -> dict | None:
    data = open(path, "rb").read()
    if data[:2] != b"\xff\xd8":
        return None
    pos, out = 2, {}
    names = {(2, 5): "ObjectName", (2, 25): "Keywords", (2, 55): "DateCreated", (2, 60): "TimeCreated", (2, 80): "By-line",
             (2, 90): "City", (2, 101): "Country", (2, 105): "Headline", (2, 110): "Credit", (2, 116): "Copyright",
             (2, 120): "Caption", (2, 62): "DigitalCreationDate", (2, 65): "OriginatingProgram"}
    while pos + 4 < len(data) and data[pos] == 0xFF:
        m = data[pos + 1]
        ln = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if m == 0xED and data[pos + 4:pos + 18] == b"Photoshop 3.0\x00":
            b = data[pos + 18:pos + 2 + ln]; i = 0
            while i + 12 <= len(b) and b[i:i + 4] == b"8BIM":
                rid = struct.unpack(">H", b[i + 4:i + 6])[0]
                nl = b[i + 6]; i += 7 + nl + (1 if (nl + 1) % 2 else 0)
                (sz,) = struct.unpack(">I", b[i:i + 4]); i += 4
                if rid == 0x0404:
                    block = b[i:i + sz]; k = 0
                    while k + 5 <= len(block) and block[k] == 0x1C:
                        rec, ds, ln2 = block[k + 1], block[k + 2], struct.unpack(">H", block[k + 3:k + 5])[0]
                        val = block[k + 5:k + 5 + ln2].decode("utf-8", "replace")
                        key = names.get((rec, ds), f"{rec}:{ds}")
                        out.setdefault(key, []).append(val[:200]); k += 5 + ln2
                i += sz + (sz % 2)
        if m == 0xDA:
            break
        pos += 2 + ln
    return out or None


def read_icc(icc: bytes | None) -> dict | None:
    if not icc or len(icc) < 128:
        return None
    d = {"size": struct.unpack(">I", icc[:4])[0], "cmm": icc[4:8].decode("latin-1").strip(),
         "version": f"{icc[8]}.{icc[9] >> 4}.{icc[9] & 15}", "device_class": icc[12:16].decode("latin-1"),
         "color_space": icc[16:20].decode("latin-1"), "pcs": icc[20:24].decode("latin-1"),
         "platform": icc[40:44].decode("latin-1").strip("\x00"), "manufacturer": icc[48:52].decode("latin-1").strip("\x00"),
         "model": icc[52:56].decode("latin-1").strip("\x00"), "signature_ok": icc[36:40] == b"acsp"}
    try:
        n = struct.unpack(">I", icc[128:132])[0]
        for k in range(min(n, 60)):
            sig, off, ln = struct.unpack(">4sII", icc[132 + 12 * k:144 + 12 * k])
            if sig == b"desc":
                blob = icc[off:off + ln]
                if blob[:4] == b"desc":
                    cnt = struct.unpack(">I", blob[8:12])[0]
                    d["description"] = blob[12:12 + max(cnt - 1, 0)].decode("latin-1", "replace")
                elif blob[:4] == b"mluc":
                    d["description"] = blob[28:28 + struct.unpack(">I", blob[20:24])[0]].decode("utf-16-be", "replace")
    except Exception:                                       # noqa: BLE001
        pass
    return d


def run_exiftool(path: str) -> dict | None:
    exe = shutil.which("exiftool")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "-json", "-G1", "-a", "-u", "-n", "--", path], capture_output=True, timeout=60, check=False,
                           shell=False, stdin=subprocess.DEVNULL)
        v = subprocess.run([exe, "-ver"], capture_output=True, timeout=10, shell=False, stdin=subprocess.DEVNULL)
        return {"version": v.stdout.decode().strip(), "data": json.loads(r.stdout.decode("utf-8", "replace"))[0]}
    except Exception as e:                                  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"}


def diff_metadata(a: dict, b: dict) -> dict:
    """Compare two metadata raw dicts (as produced by this engine). Returns changed/only-a/only-b/same keys."""
    fa, fb = a.get("flat", {}), b.get("flat", {})
    keys = set(fa) | set(fb)
    return {"same": sorted(k for k in keys if k in fa and k in fb and fa[k] == fb[k]),
            "changed": {k: [fa[k], fb[k]] for k in sorted(keys) if k in fa and k in fb and fa[k] != fb[k]},
            "only_in_a": {k: fa[k] for k in sorted(set(fa) - set(fb))}, "only_in_b": {k: fb[k] for k in sorted(set(fb) - set(fa))}}


class MetadataEngine(BaseEngine):
    name = "metadata"
    version = "1.0.0"
    input_requirements = "Any image file; richest for JPEG/TIFF/PNG/WebP with EXIF/XMP/IPTC."
    default_params = {"gps_utc_tolerance_hours": 2.0, "dt_gap_seconds": 5}
    limitations = [
        "ExifTool is not available in this build; a native parser is used. MakerNotes and many vendor tags are not decoded.",
        "All metadata is self-asserted and trivially editable; consistency is not authenticity.",
        "Absence of metadata is normal after social-media upload, screenshots and many editors and is not evidence of tampering.",
        "Filesystem timestamps are not capture times and are deliberately excluded from the timeline.",
        "Time zones are unknown unless OffsetTime* tags exist; naive timestamps are compared as written.",
    ]

    def _run(self, ctx: RunContext, p):
        fmt = sniff_format(ctx.path)[0]
        ctx.progress(0.1, "EXIF")
        exif, _, size, icc_bytes = read_exif(ctx.path)
        ctx.progress(0.3, "XMP/IPTC/ICC")
        xmp = read_xmp(ctx.path); iptc = read_iptc(ctx.path); icc = read_icc(icc_bytes)
        thumb = extract_jpeg_thumbnail(ctx.path) if fmt == "jpeg" else None
        et = run_exiftool(ctx.path)
        flat: dict = {}
        for grp, d in exif.items():
            for k, v in d.items():
                if k == "MakerNote":
                    flat[f"{grp}:MakerNote"] = f"<{len(v)} bytes, not decoded>"
                else:
                    flat[f"{grp}:{k}"] = jsonable(v)
        if xmp:
            for k, v in xmp.items():
                flat[f"XMP:{k}"] = jsonable(v)
        if iptc:
            for k, v in iptc.items():
                flat[f"IPTC:{k}"] = jsonable(v)
        raw = {"backend": "exiftool" if et and "data" in et else "native (Pillow EXIF + built-in XMP/IPTC/ICC parsers)",
               "exiftool": et, "format": fmt, "image_size": list(size), "groups": jsonable(exif), "xmp": jsonable(xmp),
               "iptc": jsonable(iptc), "icc": icc, "embedded_thumbnail_size": thumb, "flat": flat}
        M = ("Tag extraction from EXIF/IPTC/XMP/ICC; cross-field consistency tests on timestamps, GPS, dimensions, thumbnail "
             "and software strings.")
        findings, events = [], []
        e0, ex, g = exif["IFD0"], exif["Exif"], exif["GPS"]
        ctx.progress(0.5, "consistency checks")
        total = sum(len(v) for v in exif.values()) + (len(xmp) if xmp else 0) + (len(iptc) if iptc else 0)
        # ---- timeline (metadata-asserted times only)
        off = ex.get("OffsetTimeOriginal") or ex.get("OffsetTime")
        t_orig = parse_dt(ex.get("DateTimeOriginal"), off)
        t_dig = parse_dt(ex.get("DateTimeDigitized"), ex.get("OffsetTimeDigitized") or off)
        t_mod = parse_dt(e0.get("DateTime"), ex.get("OffsetTime"))
        x_c, x_m, x_meta = (parse_dt(xmp.get(k)) if xmp else None for k in ("CreateDate", "ModifyDate", "MetadataDate"))
        for label, t, src in (("Capture (DateTimeOriginal)", t_orig, "EXIF"), ("Digitized", t_dig, "EXIF"),
                              ("Modified (IFD0 DateTime)", t_mod, "EXIF"), ("XMP CreateDate", x_c, "XMP"),
                              ("XMP ModifyDate", x_m, "XMP"), ("XMP MetadataDate", x_meta, "XMP")):
            if t:
                events.append({"label": label, "source": src, "time": t.isoformat()})
        # GPS
        lat = dms_to_deg(g.get("GPSLatitude"), g.get("GPSLatitudeRef")) if g.get("GPSLatitude") else None
        lon = dms_to_deg(g.get("GPSLongitude"), g.get("GPSLongitudeRef")) if g.get("GPSLongitude") else None
        gps_utc = None
        if g.get("GPSDateStamp") and g.get("GPSTimeStamp"):
            try:
                hh, mm, ss = [float(x) for x in g["GPSTimeStamp"]]
                gps_utc = datetime.strptime(str(g["GPSDateStamp"]), "%Y:%m:%d").replace(
                    hour=int(hh), minute=int(mm), second=int(ss), tzinfo=timezone.utc)
                events.append({"label": "GPS UTC time", "source": "GPS", "time": gps_utc.isoformat()})
            except Exception:                               # noqa: BLE001
                pass
        events.sort(key=lambda e: e["time"])
        raw["timeline"] = events
        raw["gps"] = {"latitude": lat, "longitude": lon, "altitude": jsonable(g.get("GPSAltitude")),
                      "valid_range": bool(lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180)}
        # ---- artifacts
        arts = []
        if events:
            arts.append(self._timeline_art(ctx, events))
        if lat is not None and lon is not None and raw["gps"]["valid_range"]:
            arts.append(self._gps_art(ctx, lat, lon))
        # ---- findings
        def add(status, obs, interp="", meas=None, lim=None):
            findings.append(self.finding(ctx, status, obs, interpretation=interp, methodology=M, measurements=meas or {},
                                         artifacts=[a.name for a in arts] if status != Status.NO_ANOMALY else [], params=p,
                                         limitations=lim))
        if total == 0:
            add(Status.INCONCLUSIVE, "No EXIF, XMP or IPTC metadata found.",
                "Metadata may never have existed (screenshot, render, export) or may have been stripped by a platform or tool. "
                "Absence is not evidence of manipulation.", {"fields": 0})
        any_anom = False
        sw = e0.get("Software") or (xmp or {}).get("CreatorTool")
        agents = (xmp or {}).get("history_software_agents", []) if xmp else []
        editor_hits = [s for s in [sw, *agents] if s and EDITORS.search(str(s))]
        if editor_hits:
            any_anom = True
            add(Status.ANOMALY, f"Editing/processing software recorded: {sorted(set(map(str, editor_hits)))}.",
                "The file was (at least last) written by software other than a camera. This documents processing, not what was changed.",
                {"software": sorted(set(map(str, editor_hits)))})
        if t_orig and t_mod and t_mod.replace(tzinfo=None) < t_orig.replace(tzinfo=None):
            any_anom = True
            add(Status.ANOMALY, f"Modified time ({t_mod}) precedes capture time ({t_orig}).",
                "Logically inconsistent; indicates edited or fabricated timestamps, or an unset camera clock.",
                {"capture": str(t_orig), "modified": str(t_mod)})
        if t_orig and t_dig and abs((t_dig.replace(tzinfo=None) - t_orig.replace(tzinfo=None)).total_seconds()) > float(p["dt_gap_seconds"]):
            any_anom = True
            add(Status.ANOMALY, f"DateTimeOriginal and DateTimeDigitized differ by "
                f"{abs((t_dig.replace(tzinfo=None) - t_orig.replace(tzinfo=None)).total_seconds()):.0f} s.",
                "Cameras normally write identical values; differing values arise for scanned or edited images.",
                {"original": str(t_orig), "digitized": str(t_dig)})
        if t_orig and x_c and abs((x_c.replace(tzinfo=None) - t_orig.replace(tzinfo=None)).total_seconds()) > 86400 + 5:
            any_anom = True
            add(Status.ANOMALY, f"XMP CreateDate ({x_c}) and EXIF DateTimeOriginal ({t_orig}) disagree by more than a day.",
                "Independent metadata blocks disagree; one was likely rewritten.", {"xmp": str(x_c), "exif": str(t_orig)})
        if gps_utc and t_orig and t_orig.tzinfo is not None:
            gap = abs((gps_utc - t_orig).total_seconds()) / 3600
            if gap > float(p["gps_utc_tolerance_hours"]):
                any_anom = True
                add(Status.ANOMALY, f"GPS UTC time and EXIF capture time (with offset) differ by {gap:.1f} h.",
                    "Inconsistent clocks or edited fields.", {"gap_hours": round(gap, 2)})
        pw = ex.get("ExifImageWidth") or ex.get("PixelXDimension")
        ph = ex.get("ExifImageHeight") or ex.get("PixelYDimension")
        if pw and ph and (int(pw), int(ph)) != tuple(size) and (int(pw), int(ph)) != tuple(size[::-1]):
            any_anom = True
            add(Status.ANOMALY, f"EXIF declares {pw}x{ph} pixels but the image is {size[0]}x{size[1]}.",
                "Image was resized/cropped after the EXIF block was written, or fields were copied from another file.",
                {"declared": [int(pw), int(ph)], "actual": list(size)})
        if isinstance(thumb, tuple) and thumb[1] and size[1]:
            ar_t, ar_m = thumb[0] / thumb[1], size[0] / size[1]
            ar_m2 = size[1] / size[0]
            if min(abs(ar_t - ar_m), abs(ar_t - ar_m2)) / max(ar_m, ar_m2) > 0.03:
                any_anom = True
                add(Status.ANOMALY, f"Embedded thumbnail {thumb[0]}x{thumb[1]} has a different aspect ratio than the image "
                    f"({size[0]}x{size[1]}).", "Thumbnails are often left stale when an image is cropped by software that edits pixels but not EXIF.",
                    {"thumbnail": list(thumb), "image": list(size)})
        if lat is not None and not raw["gps"]["valid_range"]:
            any_anom = True
            add(Status.ANOMALY, f"GPS coordinates out of range ({lat}, {lon}).", "Corrupt or fabricated GPS data.")
        if e0.get("Software") and not (e0.get("Make") or e0.get("Model")) and fmt == "jpeg" and total > 0:
            add(Status.INCONCLUSIVE, "Software tag present but no camera Make/Model.",
                "Consistent with export from editing software, or with removal of camera fields.", {"software": e0.get("Software")})
        if not any_anom and total > 0:
            add(Status.NO_ANOMALY, f"{total} metadata fields parsed; no internal inconsistencies found by the implemented checks.",
                meas={"fields": total, "has_make_model": bool(e0.get("Make") or e0.get("Model"))})
        ctx.progress(1.0, "done")
        return raw, findings

    # ---------------------------------------------------------------- visuals
    def _fig_to_rgb(self, fig) -> np.ndarray:
        fig.canvas.draw()
        a = np.asarray(fig.canvas.buffer_rgba())[..., :3].copy()
        return a

    def _timeline_art(self, ctx, events):
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(9, 2.6 + 0.2 * len(events)), dpi=100)
        ts = [datetime.fromisoformat(e["time"]).replace(tzinfo=None) for e in events]
        ys = list(range(len(events)))
        ax.scatter(ts, ys, s=40, c="#c0392b")
        for t, y, e in zip(ts, ys, events):
            ax.annotate(f"{e['label']} [{e['source']}]  {e['time']}", (t, y), textcoords="offset points", xytext=(8, 4), fontsize=7)
        ax.set_yticks([]); ax.set_title("Metadata-asserted times (self-reported; not independently verified)", fontsize=9)
        fig.autofmt_xdate(); fig.tight_layout()
        arr = self._fig_to_rgb(fig); plt.close(fig)
        return ctx.save_png("metadata_timeline", arr, legend="Each dot is a timestamp found in metadata; vertical order is by time.",
                            scale="x: calendar time as written in the file", explanation="Filesystem times are excluded by design.")

    def _gps_art(self, ctx, lat, lon):
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(7, 3.6), dpi=100)
        ax.set_xlim(-180, 180); ax.set_ylim(-90, 90); ax.grid(True, lw=0.4)
        ax.set_xticks(range(-180, 181, 60)); ax.set_yticks(range(-90, 91, 30))
        ax.scatter([lon], [lat], c="#c0392b", s=60, marker="x")
        ax.annotate(f"{lat:.5f}, {lon:.5f}", (lon, lat), textcoords="offset points", xytext=(8, 6), fontsize=8)
        ax.set_title("GPS position from metadata (graticule only; no basemap offline)", fontsize=9)
        ax.set_xlabel("longitude °"); ax.set_ylabel("latitude °"); fig.tight_layout()
        arr = self._fig_to_rgb(fig); plt.close(fig)
        return ctx.save_png("gps_position", arr, legend="Red × marks the latitude/longitude recorded in the file.",
                            scale="degrees; 30° graticule", explanation="Recorded coordinates are self-asserted and may be edited.")


register(MetadataEngine())
