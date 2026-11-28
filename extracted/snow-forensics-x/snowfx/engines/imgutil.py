"""Shared, safe image-loading helpers. Originals are only ever opened read-only."""
from __future__ import annotations

import os

import numpy as np
from PIL import Image

from ..core.engine import UnsupportedInput

# Decompression-bomb / memory guard. 64 MP decodes to ~192 MB as uint8 RGB; engines that convert to float32
# need several times that, so the budget is deliberately modest. Override with SNOWFX_MAX_PIXELS.
MAX_PIXELS = int(os.environ.get("SNOWFX_MAX_PIXELS", 64_000_000))
Image.MAX_IMAGE_PIXELS = MAX_PIXELS

MAGIC = [
    (b"\xff\xd8\xff", "jpeg", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"GIF87a", "gif", "image/gif"),
    (b"GIF89a", "gif", "image/gif"),
    (b"II*\x00", "tiff", "image/tiff"),
    (b"MM\x00*", "tiff", "image/tiff"),
]
EXT_FORMAT = {".jpg": "jpeg", ".jpeg": "jpeg", ".jpe": "jpeg", ".png": "png", ".gif": "gif",
              ".bmp": "bmp", ".tif": "tiff", ".tiff": "tiff", ".webp": "webp",
              ".heic": "heic", ".heif": "heic"}


def sniff_format(path: str) -> tuple[str, str]:
    with open(path, "rb") as fh:
        head = fh.read(64)
    for sig, fmt, mime in MAGIC:
        if head.startswith(sig):
            return fmt, mime
    if head[:2] == b"BM" and len(head) >= 18 and int.from_bytes(head[14:18], "little") in (12, 40, 52, 56, 64, 108, 124):
        return "bmp", "image/bmp"                      # 2-byte magic alone is too ambiguous: require a valid DIB header size
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp", "image/webp"
    if head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"mif1", b"msf1", b"heim", b"heis"):
        return "heic", "image/heic"
    return "unknown", "application/octet-stream"


def ext_format(name: str) -> str | None:
    return EXT_FORMAT.get(os.path.splitext(name)[1].lower())


def load_rgb(path: str) -> np.ndarray:
    fmt, _ = sniff_format(path)
    if fmt == "unknown":
        raise UnsupportedInput("File signature does not match a supported image format.")
    if fmt == "heic":
        raise UnsupportedInput("HEIC/HEIF decoding requires pillow-heif, which is not installed.")
    try:
        with Image.open(path) as im:
            if im.size[0] * im.size[1] > MAX_PIXELS:      # header-only check BEFORE any pixel decode
                raise UnsupportedInput(f"Image has {im.size[0] * im.size[1]:,} pixels; budget is {MAX_PIXELS:,} (SNOWFX_MAX_PIXELS).")
            im.load()
            return np.array(im.convert("RGB"))
    except UnsupportedInput:
        raise
    except Image.DecompressionBombError as e:
        raise UnsupportedInput(f"Image exceeds pixel limit ({MAX_PIXELS}): {e}")
    except Exception as e:  # noqa: BLE001
        raise UnsupportedInput(f"Image could not be decoded: {type(e).__name__}: {e}")


def load_gray(path: str) -> np.ndarray:
    rgb = load_rgb(path).astype(np.float32)
    return 0.299 * rgb[..., 0] + 0.587 * rgb[..., 1] + 0.114 * rgb[..., 2]


def is_jpeg(path: str) -> bool:
    return sniff_format(path)[0] == "jpeg"
