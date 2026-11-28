import cv2
import numpy as np
import pytest
from PIL import Image

from snowfx.core.models import Status
from snowfx.engines.copymove import CopyMoveEngine, is_lattice
from snowfx.engines.noise_residual import NoiseResidualEngine
from snowfx.engines.resampling import ResamplingEngine
from tests.conftest import synth_scene
from tests.helpers import run_engine, statuses

CM, NR, RS = CopyMoveEngine(), NoiseResidualEngine(), ResamplingEngine()


def png(tmp_path, arr, name="x.png"):
    p = str(tmp_path / name)
    Image.fromarray(arr).save(p)
    return p


# ---------------------------------------------------------------- copy-move
def test_copymove_clean_no_anomaly(tmp_path):
    r = run_engine(CM, png(tmp_path, synth_scene(640, 480, 61)))
    assert statuses(r) == {Status.NO_ANOMALY}


def test_copymove_plain_copy_odd_shift_both_methods(tmp_path):
    img = synth_scene(640, 480, 62)
    img[250:350, 401:501] = img[60:160, 60:160]
    r = run_engine(CM, png(tmp_path, img))
    methods = {d["method"] for d in r.findings[0].measurements["details"]}
    assert r.findings[0].status == Status.ANOMALY and methods == {"SIFT+RANSAC", "block-DCT"}
    # located the source and duplicate rectangles
    regs = {(g.x, g.y) for g in r.findings[0].regions}
    assert any(abs(x - 60) < 24 and abs(y - 60) < 24 for x, y in regs)
    assert any(abs(x - 401) < 24 and abs(y - 250) < 24 for x, y in regs)


def test_copymove_rotated_and_scaled_via_keypoints(tmp_path):
    img = synth_scene(640, 480, 63)
    src = img[60:170, 60:170]
    M = cv2.getRotationMatrix2D((55, 55), 25, 1.0)
    img[250:360, 400:510] = cv2.warpAffine(src, M, (110, 110), borderMode=cv2.BORDER_REFLECT)
    r = run_engine(CM, png(tmp_path, img))
    d = [x for x in r.findings[0].measurements["details"] if x["method"] == "SIFT+RANSAC"]
    assert d and abs(abs(d[0]["rotation_deg"]) - 25) < 3 and abs(d[0]["scale"] - 1) < 0.05


def test_copymove_repetitive_texture_is_inconclusive_not_forgery(tmp_path):
    r = run_engine(CM, png(tmp_path, np.tile(synth_scene(64, 64, 64), (8, 10, 1))))
    assert statuses(r) == {Status.INCONCLUSIVE}


def test_lattice_detector():
    assert is_lattice([(64, 0), (128, 1)]) and not is_lattice([(64, 0), (10, 77)])


# -------------------------------------------------------------------- noise
def test_noise_clean_vs_modified(tmp_path):
    assert statuses(run_engine(NR, png(tmp_path, synth_scene(768, 576, 65)))) == {Status.NO_ANOMALY}
    img = synth_scene(768, 576, 66).astype(np.float32)
    img[200:328, 300:428] += np.random.default_rng(7).normal(0, 8, (128, 128, 3))
    r = run_engine(NR, png(tmp_path, np.clip(img, 0, 255).astype(np.uint8), "n.png"))
    f = r.findings[0]
    assert f.status == Status.ANOMALY
    g = f.regions[0]
    assert g.x < 340 and g.x + g.w > 390 and g.y < 240 and g.y + g.h > 290


def test_noise_small_image_unsupported(tmp_path):
    r = run_engine(NR, png(tmp_path, synth_scene(100, 100, 1)))
    assert r.exec_status.value == "unsupported"


# --------------------------------------------------------------- resampling
@pytest.mark.parametrize("f", [0.7, 1.2, 1.5])
def test_resampling_detected_for_noninteger_factors(tmp_path, f):
    r = cv2.resize(synth_scene(1024, 768, 67), None, fx=f, fy=f, interpolation=cv2.INTER_CUBIC)
    res = run_engine(RS, png(tmp_path, r))
    assert res.findings[0].status == Status.ANOMALY


def test_resampling_original_and_jpeg_not_flagged(tmp_path):
    base = synth_scene(1024, 768, 68)
    assert statuses(run_engine(RS, png(tmp_path, base))) == {Status.NO_ANOMALY}
    p = str(tmp_path / "j.jpg")
    Image.fromarray(base).save(p, quality=80)
    assert statuses(run_engine(RS, p)) == {Status.NO_ANOMALY}


def test_resampling_integer_2x_is_a_documented_weak_case(tmp_path):
    """Engine must not crash and must list the limitation; detection is NOT guaranteed here."""
    r = cv2.resize(synth_scene(512, 384, 69), None, fx=2, fy=2, interpolation=cv2.INTER_LINEAR)
    res = run_engine(RS, png(tmp_path, r))
    assert res.exec_status.value == "completed"
    assert any("Integer scale" in l for l in res.limitations)
