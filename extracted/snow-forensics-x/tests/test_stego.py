import io
import os
import stat
import zipfile

import numpy as np
from PIL import Image

from snowfx.core.models import Status
from snowfx.engines.stego import StegoEngine, chi_pairs_p, jsteg_chi, weighted_stego
from tests.conftest import synth_scene
from tests.helpers import run_engine, statuses

E = StegoEngine()


def embed_random(img, rate, seed=3):
    rng = np.random.default_rng(seed)
    flat = img.reshape(-1).copy()
    n = int(len(flat) * rate)
    idx = rng.permutation(len(flat))[:n]
    flat[idx] = (flat[idx] & 0xFE) | rng.integers(0, 2, n, dtype=np.uint8)
    return flat.reshape(img.shape)


def embed_text_lsb(img, text: bytes):
    bits = np.unpackbits(np.frombuffer(text, np.uint8))
    flat = img.reshape(-1).copy()
    flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits
    return flat.reshape(img.shape)


def save(tmp_path, arr, name):
    p = str(tmp_path / name)
    Image.fromarray(arr).save(p)
    return p


def test_ws_estimator_tracks_true_rate():
    """Validation of the estimator itself against known embedding rates (random positions)."""
    for rate in (0.0, 0.25, 0.5, 1.0):
        e = embed_random(synth_scene(512, 384, 91), rate)
        est = np.mean([weighted_stego(e[..., c]) for c in range(3)])
        assert abs(est - rate) < 0.12, (rate, est)


def test_full_lsb_embedding_flagged_clean_not(tmp_path):
    clean = synth_scene(512, 384, 92)
    assert statuses(run_engine(E, save(tmp_path, clean, "c.png"))) == {Status.NO_ANOMALY}
    r = run_engine(E, save(tmp_path, embed_random(clean, 1.0), "s.png"))
    assert any(f.status == Status.ANOMALY and "replacement embedding" in f.observation for f in r.findings)


def test_text_in_lsb_is_extracted_verbatim(tmp_path):
    msg = b"The quick brown fox hides here, meet at midnight."
    r = run_engine(E, save(tmp_path, embed_text_lsb(synth_scene(256, 256, 93), msg), "t.png"))
    probe = r.raw_measurements["lsb_extraction_probe"]
    assert probe and "The quick brown fox" in probe[0]["text_prefix"]


def test_appended_zip_quarantined_and_never_extracted(tmp_path, jpeg_path):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("../../etc/evil.sh", "echo pwned")
    p = tmp_path / "h.jpg"
    p.write_bytes(open(jpeg_path, "rb").read() + z.getvalue())
    r = run_engine(E, str(p))
    c = [x for x in r.raw_measurements["carved"] if x["kind"] == "trailing_data"][0]
    assert c["signature"] == "ZIP archive" and c["executed"] is False
    assert c["zip_entries"][0]["name"].endswith("evil.sh")
    assert not os.path.exists("/etc/evil.sh")


def test_metadata_payload_detected(tmp_path, png_path):
    import struct, zlib
    d = open(png_path, "rb").read()
    body = b"secret\x00" + b"PK\x03\x04" + os.urandom(80)
    chunk = struct.pack(">I", len(body)) + b"prVt" + body + struct.pack(">I", zlib.crc32(b"prVt" + body) & 0xFFFFFFFF)
    i = d.find(b"IDAT") - 4
    p = tmp_path / "m.png"
    p.write_bytes(d[:i] + chunk + d[i:])
    r = run_engine(E, str(p))
    assert any(x["kind"] == "segment_payload" and x["signature"].startswith("ZIP archive") for x in r.raw_measurements["carved"])


def test_jpeg_spatial_lsb_unsupported_but_dct_test_runs(jpeg_path):
    r = run_engine(E, jpeg_path)
    assert r.raw_measurements["jpeg_dct_chi"]["p"] is not None
    assert "external_tools_missing" in r.raw_measurements


def test_jsteg_statistic_on_simulated_coefficients():
    """Statistic-level validation only (no JPEG coefficient writer is available to build a real stego JPEG)."""
    rng = np.random.default_rng(0)
    coefs = np.round(rng.laplace(0, 3.0, (4000, 64))).astype(np.int16)
    p_clean, _ = jsteg_chi(coefs)
    st = coefs.copy()
    m = (st != 0) & (st != 1)          # JSteg embeds in every coefficient except 0 and 1
    bits = rng.integers(0, 2, m.sum())
    st[m] = (st[m] & ~1) | bits
    p_stego, _ = jsteg_chi(st)
    assert p_clean < 0.5 and p_stego > 0.95
