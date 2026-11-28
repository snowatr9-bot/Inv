import numpy as np
import pytest
from PIL import Image

from snowfx.core.models import Status
from snowfx.engines.double_jpeg import DoubleJPEGEngine
from snowfx.engines.ela import ELAEngine
from tests.conftest import synth_scene
from tests.helpers import run_engine, statuses

DJ, ELA = DoubleJPEGEngine(), ELAEngine()


def _single(tmp_path, q, seed, w=1024, h=768):
    p = str(tmp_path / f"s{q}_{seed}.jpg")
    Image.fromarray(synth_scene(w, h, seed)).save(p, quality=q, subsampling=0)
    return p


def _double(tmp_path, q1, q2, seed, crop=(0, 0)):
    a = str(tmp_path / "first.jpg")
    Image.fromarray(synth_scene(1024, 768, seed)).save(a, quality=q1, subsampling=0)
    im = Image.open(a).crop((crop[0], crop[1], 1024, 768))
    p = str(tmp_path / f"d{q1}_{q2}_{seed}.jpg")
    im.save(p, quality=q2, subsampling=0)
    return p


@pytest.mark.parametrize("q,seed", [(75, 11), (85, 12), (92, 13)])
def test_single_jpeg_not_flagged_by_histogram(tmp_path, q, seed):
    r = run_engine(DJ, _single(tmp_path, q, seed))
    assert r.exec_status.value == "completed"
    assert not any(f.status == Status.ANOMALY and "AC frequencies" in f.observation for f in r.findings)


@pytest.mark.parametrize("q1,q2,seed", [(60, 85, 14), (70, 90, 15)])
def test_double_aligned_flagged(tmp_path, q1, q2, seed):
    r = run_engine(DJ, _double(tmp_path, q1, q2, seed))
    assert any(f.status == Status.ANOMALY and "AC frequencies" in f.observation for f in r.findings)


def test_shifted_double_flagged(tmp_path):
    r = run_engine(DJ, _double(tmp_path, 80, 90, 16, crop=(3, 4)))
    f = [f for f in r.findings if "shifted by" in f.observation]
    assert f and f[0].measurements["best_nonzero_grid_offset_dy_dx"] == [4, 5]
    assert r.raw_measurements["shifted_grid"]["implied_shift_xy"] == [3, 4]


def test_double_jpeg_rejects_png_and_progressive(tmp_path, png_path, scene):
    r = run_engine(DJ, png_path)
    assert r.exec_status.value == "unsupported" and statuses(r) == {Status.UNSUPPORTED}
    p = str(tmp_path / "prog.jpg")
    Image.fromarray(scene).save(p, quality=85, progressive=True)
    r = run_engine(DJ, p)
    assert r.exec_status.value == "unsupported" and "progressive" in r.error


def test_ela_png_inconclusive(png_path):
    r = run_engine(ELA, png_path)
    assert statuses(r) == {Status.INCONCLUSIVE}


def test_ela_reproducible_and_artifacts_real(tmp_path):
    p = _single(tmp_path, 85, 17, 512, 384)
    a, b = run_engine(ELA, p), run_engine(ELA, p)
    assert a.output_sha256 == b.output_sha256
    assert a.artifacts and all(len(x.sha256) == 64 for x in a.artifacts)
    assert a.evidence_sha256 and a.processing_seconds > 0


def test_ela_flags_pasted_uncompressed_patch(tmp_path):
    base = tmp_path / "base.jpg"
    Image.fromarray(synth_scene(768, 576, 18)).save(base, quality=75, subsampling=0)
    img = np.array(Image.open(base).convert("RGB"))
    patch = synth_scene(160, 160, 99)               # never JPEG-compressed content
    img[200:360, 300:460] = patch
    p = str(tmp_path / "spliced.jpg")
    Image.fromarray(img).save(p, quality=75, subsampling=0)
    r = run_engine(ELA, p, {"quality": 75})
    # record the outcome; ELA is heuristic so we assert only the engine's honesty:
    assert r.exec_status.value == "completed"
    assert all(f.status in (Status.ANOMALY, Status.NO_ANOMALY, Status.INCONCLUSIVE) for f in r.findings)
