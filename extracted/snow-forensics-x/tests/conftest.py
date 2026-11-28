import os
import sys

import numpy as np
import pytest
from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from snowfx.evidence.store import Store  # noqa: E402


def synth_scene(w=512, h=384, seed=1):
    """Deterministic natural-ish test image: smooth gradients + multi-scale texture + noise.
    Synthetic by construction; documented as such in the benchmark dataset README."""
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    base = np.stack([
        128 + 90 * np.sin(xx / 61.0 + seed) * np.cos(yy / 47.0),
        128 + 90 * np.sin(xx / 37.0) * np.sin(yy / 71.0 + seed),
        128 + 90 * np.cos(xx / 83.0 + yy / 53.0)], -1)
    tex = np.zeros((h, w), np.float32)
    for s in (4, 8, 16, 32):
        small = rng.normal(0, 1, (h // s + 2, w // s + 2)).astype(np.float32)
        import cv2
        tex += cv2.resize(small, (w, h), interpolation=cv2.INTER_CUBIC) * (40.0 / s ** 0.5)
    img = base + tex[..., None] + rng.normal(0, 2.0, (h, w, 3))
    return np.clip(img, 0, 255).astype(np.uint8)


@pytest.fixture
def scene():
    return synth_scene()


@pytest.fixture
def jpeg_path(tmp_path, scene):
    p = tmp_path / "a.jpg"
    Image.fromarray(scene).save(p, quality=90, subsampling=0)
    return str(p)


@pytest.fixture
def png_path(tmp_path, scene):
    p = tmp_path / "a.png"
    Image.fromarray(scene).save(p)
    return str(p)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "data"))
    s.create_user("analyst1", "correct-horse-battery", "analyst")
    return s


@pytest.fixture
def user(store):
    return store.user_for_token(store.login("analyst1", "correct-horse-battery"))
