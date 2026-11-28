"""Engine package. ``load_all()`` imports every engine module so each registers itself."""
from __future__ import annotations

import importlib

MODULES = ["ela", "copymove", "splicing", "resampling", "double_jpeg", "noise_residual", "pixel_stats",
           "cfa", "prnu", "metadata", "stego", "file_structure", "compare"]


def load_all():
    from ..core.engine import REGISTRY
    for m in MODULES:
        importlib.import_module(f"{__name__}.{m}")
    return REGISTRY
