import cv2
import numpy as np
import pytest
from PIL import Image

from snowfx.core.models import Status
from snowfx.engines.cfa import CFAEngine
from snowfx.engines.prnu import PRNUEngine
from tests.conftest import synth_scene
from tests.helpers import run_engine

PR, CF = PRNUEngine(), CFAEngine()


def save(tmp_path, arr, name, **kw):
    p = str(tmp_path / name)
    Image.fromarray(arr).save(p, **kw)
    return p


# ------------------------------------------------------------------ PRNU
def cam(seed, K, noise=1.5):
    s = synth_scene(512, 384, seed).astype(np.float32)
    out = s * (1 + K[..., None]) + np.random.default_rng(seed + 100).normal(0, noise, s.shape)
    return np.clip(out, 0, 255).astype(np.uint8)


@pytest.fixture(scope="module")
def sensors():
    r = np.random.default_rng(5)
    return (r.normal(0, 0.03, (384, 512)).astype(np.float32),
            r.normal(0, 0.03, (384, 512)).astype(np.float32))


def test_prnu_no_reference_makes_no_claim(tmp_path, sensors):
    r = run_engine(PR, save(tmp_path, cam(50, sensors[0]), "t.png"))
    f = r.findings[0]
    assert f.status == Status.INCONCLUSIVE and f.measurements["result_class"] == "no_reference"
    assert "fingerprint_sha256" not in r.raw_measurements          # nothing invented


def test_prnu_too_few_references(tmp_path, sensors):
    refs = [save(tmp_path, cam(10 + i, sensors[0]), f"r{i}.png") for i in range(2)]
    r = run_engine(PR, save(tmp_path, cam(50, sensors[0]), "t.png"), {"reference_paths": refs})
    assert r.findings[0].measurements["result_class"] == "insufficient_references"


def test_prnu_same_vs_other_sensor(tmp_path, sensors):
    refs = [save(tmp_path, cam(10 + i, sensors[0]), f"r{i}.png") for i in range(6)]
    same = run_engine(PR, save(tmp_path, cam(50, sensors[0]), "same.png"), {"reference_paths": refs})
    other = run_engine(PR, save(tmp_path, cam(50, sensors[1]), "other.png"), {"reference_paths": refs})
    assert same.findings[0].measurements["result_class"] == "sensor_consistent"
    assert same.findings[0].measurements["peak_shift_yx"] == [0, 0]
    assert other.findings[0].status == Status.INCONCLUSIVE      # never "different camera"
    assert other.findings[0].measurements["pce"] < 60
    assert "physical camera" in same.findings[0].interpretation


def test_prnu_resolution_mismatch_skipped(tmp_path, sensors):
    refs = [save(tmp_path, cam(10 + i, sensors[0])[:300], f"r{i}.png") for i in range(6)]
    r = run_engine(PR, save(tmp_path, cam(50, sensors[0]), "t.png"), {"reference_paths": refs})
    assert r.findings[0].status == Status.INCONCLUSIVE and len(r.raw_measurements["references_skipped"]) == 6


def test_prnu_deterministic(tmp_path, sensors):
    refs = [save(tmp_path, cam(10 + i, sensors[0]), f"r{i}.png") for i in range(5)]
    t = save(tmp_path, cam(50, sensors[0]), "t.png")
    a = run_engine(PR, t, {"reference_paths": refs}); b = run_engine(PR, t, {"reference_paths": refs})
    assert a.raw_measurements["pce"] == b.raw_measurements["pce"]


# ------------------------------------------------------------------ CFA
def bayer_demosaic(rgb):
    h, w, _ = rgb.shape
    m = np.zeros((h, w), np.uint8)
    m[0::2, 0::2] = rgb[0::2, 0::2, 0]; m[0::2, 1::2] = rgb[0::2, 1::2, 1]
    m[1::2, 0::2] = rgb[1::2, 0::2, 1]; m[1::2, 1::2] = rgb[1::2, 1::2, 2]
    return cv2.cvtColor(m, cv2.COLOR_BAYER_BG2RGB)


@pytest.fixture(scope="module")
def cfa_img():
    return bayer_demosaic(synth_scene(640, 480, 7))


def test_cfa_present_consistent(tmp_path, cfa_img):
    r = run_engine(CF, save(tmp_path, cfa_img, "c.png"))
    assert r.findings[0].status == Status.NO_ANOMALY and r.raw_measurements["global_snr"] > 6


def test_cfa_absent_is_inconclusive_not_anomaly(tmp_path):
    r = run_engine(CF, save(tmp_path, synth_scene(640, 480, 7), "n.png"))
    assert r.findings[0].status == Status.INCONCLUSIVE


def test_cfa_resized_is_inconclusive(tmp_path, cfa_img):
    rs = cv2.resize(cfa_img, (500, 375), interpolation=cv2.INTER_LINEAR)
    assert run_engine(CF, save(tmp_path, rs, "r.png")).findings[0].status == Status.INCONCLUSIVE


def test_cfa_spliced_region_detected_and_localised(tmp_path, cfa_img):
    sp = cfa_img.copy()
    sp[250:410, 300:460] = cv2.resize(cfa_img[100:200, 100:200], (160, 160), interpolation=cv2.INTER_CUBIC)
    f = run_engine(CF, save(tmp_path, sp, "s.png")).findings[0]
    assert f.status == Status.ANOMALY
    r = f.regions[0]
    assert abs(r.x - 300) <= 32 and abs(r.y - 250) <= 32


def test_cfa_phase_shifted_patch_detected(tmp_path, cfa_img):
    sh = cfa_img.copy(); sh[250:410, 300:460] = cfa_img[251:411, 300:460]
    assert run_engine(CF, save(tmp_path, sh, "p.png")).findings[0].status == Status.ANOMALY


def test_cfa_tiny_image_unsupported(tmp_path):
    r = run_engine(CF, save(tmp_path, synth_scene(100, 100, 1), "t.png"))
    assert r.findings[0].status == Status.UNSUPPORTED
