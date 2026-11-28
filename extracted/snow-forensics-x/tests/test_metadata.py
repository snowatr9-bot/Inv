import io
from datetime import datetime

from PIL import Image

from snowfx.core.models import Status
from snowfx.engines.metadata import MetadataEngine, diff_metadata, parse_dt
from tests.conftest import synth_scene
from tests.helpers import run_engine, statuses

E = MetadataEngine()


def _jpeg(tmp_path, build, name="m.jpg", size=(400, 300)):
    ex = Image.Exif()
    build(ex)
    p = str(tmp_path / name)
    Image.fromarray(synth_scene(size[0], size[1], 5)).save(p, exif=ex, quality=90)
    return p


def _obs(r):
    return " || ".join(f.observation for f in r.findings)


def test_injected_inconsistencies_all_found(tmp_path):
    def b(ex):
        ex[0x0131] = "Adobe Photoshop 25.0"; ex[0x0132] = "2020:01:01 10:00:00"
        sub = ex.get_ifd(0x8769)
        sub[0x9003] = "2021:05:05 12:00:00"; sub[0x9004] = "2021:05:05 12:00:09"; sub[0xA002] = 999; sub[0xA003] = 888
    r = run_engine(E, _jpeg(tmp_path, b))
    o = _obs(r)
    assert "Photoshop" in o and "precedes capture" in o and "DateTimeDigitized differ" in o and "declares 999x888" in o


def test_consistent_camera_like_metadata_no_anomaly_with_caveat(tmp_path):
    def b(ex):
        ex[0x010F] = "Acme"; ex[0x0110] = "C1"; ex[0x0132] = "2021:05:05 12:00:05"
        sub = ex.get_ifd(0x8769)
        sub[0x9003] = "2021:05:05 12:00:05"; sub[0x9004] = "2021:05:05 12:00:05"; sub[0xA002] = 400; sub[0xA003] = 300
    r = run_engine(E, _jpeg(tmp_path, b))
    assert statuses(r) == {Status.NO_ANOMALY}
    assert "NOT evidence" in r.findings[0].caveat


def test_gps_parsed_and_timeline_artifacts(tmp_path):
    def b(ex):
        g = ex.get_ifd(0x8825)
        g[1] = "S"; g[2] = (33.0, 30.0, 0.0); g[3] = "W"; g[4] = (70.0, 0.0, 0.0)
        ex.get_ifd(0x8769)[0x9003] = "2021:05:05 12:00:00"
    r = run_engine(E, _jpeg(tmp_path, b))
    gps = r.raw_measurements["gps"]
    assert abs(gps["latitude"] + 33.5) < 1e-9 and abs(gps["longitude"] + 70.0) < 1e-9 and gps["valid_range"]
    assert {"metadata_timeline", "gps_position"} <= {a.name for a in r.artifacts}


def test_stripped_png_is_inconclusive_not_tampered(png_path):
    r = run_engine(E, png_path)
    assert statuses(r) == {Status.INCONCLUSIVE}
    assert "not evidence of manipulation" in r.findings[0].interpretation


def test_stale_thumbnail_detected(tmp_path):
    # build an EXIF with a thumbnail of the wrong aspect ratio using raw APP1 injection
    import struct
    big = _jpeg(tmp_path, lambda ex: None, "big.jpg", (400, 300))
    thumb = io.BytesIO(); Image.fromarray(synth_scene(100, 100, 9)).save(thumb, "JPEG"); tb = thumb.getvalue()
    exif = b"Exif\x00\x00" + b"MM\x00*\x00\x00\x00\x08" + struct.pack(">H", 0) + struct.pack(">I", 0) + tb
    data = open(big, "rb").read()
    seg = b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif
    i = data.find(b"\xff\xdb")
    p = tmp_path / "t.jpg"; p.write_bytes(data[:2] + seg + data[i:])
    r = run_engine(E, str(p))
    assert r.raw_measurements["embedded_thumbnail_size"] == (100, 100) or r.raw_measurements["embedded_thumbnail_size"] == [100, 100]
    assert "aspect ratio" in _obs(r)


def test_xmp_xxe_not_parsed(tmp_path, png_path):
    evil = (b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">&x;</rdf:RDF></x:xmpmeta>')
    p = tmp_path / "e.png"; p.write_bytes(open(png_path, "rb").read() + evil)
    r = run_engine(E, str(p))
    assert "not parsed" in str(r.raw_measurements["xmp"])
    assert "root:" not in str(r.raw_measurements)


def test_xmp_software_agent(tmp_path, png_path):
    x = (b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
         b'<rdf:Description xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="GIMP 2.10"/></rdf:RDF></x:xmpmeta>')
    p = tmp_path / "x.png"; p.write_bytes(open(png_path, "rb").read() + x)
    r = run_engine(E, str(p))
    assert "GIMP" in _obs(r)


def test_diff_and_dt_parsing():
    a = {"flat": {"IFD0:Make": "A", "IFD0:Model": "X"}}; b = {"flat": {"IFD0:Make": "A", "IFD0:Model": "Y", "XMP:t": 1}}
    d = diff_metadata(a, b)
    assert d["same"] == ["IFD0:Make"] and d["changed"]["IFD0:Model"] == ["X", "Y"] and "XMP:t" in d["only_in_b"]
    assert parse_dt("2021:05:05 12:00:00", "+03:00").utcoffset().total_seconds() == 10800
    assert parse_dt("garbage") is None
