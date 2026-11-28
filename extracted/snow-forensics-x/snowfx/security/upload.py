"""Upload validation. Runs on the quarantined temp copy BEFORE anything is stored as evidence.

Rejects: unknown/ambiguous signatures, extension/format mismatches, formats the engines cannot analyse
(HEIC/RAW are refused rather than stored and then silently un-analysable), images beyond the pixel
budget (decompression bombs), runaway frame counts and oversized metadata blocks, and files Pillow
cannot parse consistently. Header checks come first and never decode pixel data for oversized images.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from PIL import Image

from ..engines.imgutil import EXT_FORMAT, MAX_PIXELS, sniff_format

PIL_FORMAT = {"JPEG": "jpeg", "PNG": "png", "GIF": "gif", "BMP": "bmp", "TIFF": "tiff", "WEBP": "webp"}
SUPPORTED = set(PIL_FORMAT.values())
MAX_FRAMES = 256                      # animated GIF / multipage TIFF
MAX_METADATA_BYTES = 8 * 1024 * 1024  # ICC + EXIF + text/XMP blocks combined
FULL_DECODE_TEST_PIXELS = 16_000_000  # larger files are header-verified only (memory budget)


class UploadRejected(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason); self.status, self.reason = status, reason


@dataclass
class UploadInfo:
    format: str
    mime: str
    width: int
    height: int
    pixels: int
    frames: int


def validate_upload(path: str, filename: str, max_pixels: int = MAX_PIXELS) -> UploadInfo:
    fmt, mime = sniff_format(path)
    if fmt == "unknown":
        raise UploadRejected(415, "unrecognised file signature; not a supported image")
    if fmt == "heic":
        raise UploadRejected(415, "HEIC/HEIF is not supported (no decoder); convert externally and upload the original separately")
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in EXT_FORMAT:
        raise UploadRejected(415, "missing or unsupported file extension")
    if EXT_FORMAT[ext] != fmt:
        raise UploadRejected(415, f"extension '{ext}' does not match detected format '{fmt}'")
    if fmt not in SUPPORTED:
        raise UploadRejected(415, f"format '{fmt}' is not supported")
    try:
        with Image.open(path) as im:
            if PIL_FORMAT.get(im.format or "") != fmt:
                raise UploadRejected(415, "signature and parsed format disagree")
            w, h = im.size
            if w <= 0 or h <= 0:
                raise UploadRejected(422, "invalid image dimensions")
            if w * h > max_pixels:
                raise UploadRejected(413, f"image has {w * h:,} pixels; limit is {max_pixels:,}")
            frames = int(getattr(im, "n_frames", 1))
            if frames > MAX_FRAMES:
                raise UploadRejected(422, f"too many frames ({frames})")
            meta = sum(len(v) if isinstance(v, (bytes, str)) else 0 for v in im.info.values())
            if meta > MAX_METADATA_BYTES:
                raise UploadRejected(422, "embedded metadata blocks are unreasonably large")
            im.verify()                                   # structural/CRC check (format dependent)
        if w * h <= FULL_DECODE_TEST_PIXELS:
            with Image.open(path) as im2:                 # verify() invalidates the handle: reopen
                im2.load()
    except UploadRejected:
        raise
    except Image.DecompressionBombError:
        raise UploadRejected(413, "decompression bomb suspected")
    except Exception as e:  # noqa: BLE001  (never echo parser internals/paths to the client)
        raise UploadRejected(422, f"file is malformed or truncated ({type(e).__name__})")
    return UploadInfo(fmt, mime, w, h, w * h, frames)
