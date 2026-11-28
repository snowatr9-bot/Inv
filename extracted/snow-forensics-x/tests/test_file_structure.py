import shutil
import struct
import zipfile

from snowfx.core.models import Status
from snowfx.engines.file_structure import FileStructureEngine
from tests.helpers import run_engine, statuses

E = FileStructureEngine()


def test_clean_jpeg_and_png(jpeg_path, png_path):
    for p in (jpeg_path, png_path):
        r = run_engine(E, p)
        assert r.exec_status.value == "completed"
        assert statuses(r) == {Status.NO_ANOMALY}, [f.observation for f in r.findings]
        assert r.findings[0].caveat       # standing caveat is attached


def test_appended_zip_detected(tmp_path, jpeg_path):
    z = tmp_path / "p.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("secret.txt", "hello")
    p = tmp_path / "stego.jpg"
    p.write_bytes(open(jpeg_path, "rb").read() + z.read_bytes())
    r = run_engine(E, str(p))
    f = [f for f in r.findings if f.status == Status.ANOMALY]
    assert f and "ZIP" in f[0].observation
    assert r.raw_measurements["trailing_bytes"] == z.stat().st_size


def test_truncated_jpeg(tmp_path, jpeg_path):
    d = open(jpeg_path, "rb").read()
    p = tmp_path / "t.jpg"; p.write_bytes(d[: len(d) // 2])
    r = run_engine(E, str(p))
    assert Status.ANOMALY in statuses(r)
    assert any("truncated" in f.observation or "EOI" in f.observation for f in r.findings)


def test_png_crc_and_truncation(tmp_path, png_path):
    d = bytearray(open(png_path, "rb").read())
    i = d.find(b"IDAT") + 10
    d[i] ^= 0xFF
    p = tmp_path / "c.png"; p.write_bytes(bytes(d))
    r = run_engine(E, str(p))
    assert any("CRC mismatch" in f.observation for f in r.findings)
    p2 = tmp_path / "t.png"; p2.write_bytes(bytes(d[: len(d) // 2]))
    r2 = run_engine(E, str(p2))
    assert Status.ANOMALY in statuses(r2)


def test_png_trailing_and_private_chunk(tmp_path, png_path):
    d = open(png_path, "rb").read()
    p = tmp_path / "x.png"; p.write_bytes(d + b"MZ" + b"\x90" * 40)
    r = run_engine(E, str(p))
    assert any("follow the end-of-image" in f.observation and "executable" in f.observation for f in r.findings)


def test_extension_mismatch(tmp_path, png_path):
    p = tmp_path / "x.jpg"; shutil.copy(png_path, p)
    r = run_engine(E, str(p), name="photo.jpg")
    assert any("Extension suggests" in f.observation for f in r.findings)


def test_unknown_file(tmp_path):
    p = tmp_path / "n.bin"; p.write_bytes(b"not an image at all")
    r = run_engine(E, str(p))
    assert Status.ANOMALY in statuses(r)
