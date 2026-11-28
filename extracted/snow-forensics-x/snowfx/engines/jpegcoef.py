"""Minimal baseline/extended-sequential Huffman JPEG decoder returning the
*quantized DCT coefficients* exactly as stored in the file (no pixel round trip).

Supported: SOF0/SOF1 (8-bit, Huffman), any sampling factors, restart intervals.
Unsupported (reported, never faked): progressive (SOF2), arithmetic coding, lossless, 12-bit.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

import numpy as np

ZZ = np.array([
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21,
    28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61,
    54, 47, 55, 62, 63])


class JpegUnsupported(Exception):
    pass


class JpegCorrupt(Exception):
    pass


@dataclass
class Component:
    cid: int
    h: int
    v: int
    tq: int
    td: int = 0
    ta: int = 0
    coefs: np.ndarray | None = None   # (blocks_y, blocks_x, 64) natural (row-major) order, quantized


@dataclass
class JpegData:
    width: int
    height: int
    precision: int
    components: list[Component]
    qtables: dict[int, np.ndarray]        # natural order 8x8, uint16
    restart_interval: int = 0
    notes: list[str] = field(default_factory=list)


class _Huff:
    def __init__(self, counts, symbols):
        self.lookup: dict[tuple[int, int], int] = {}
        code, k = 0, 0
        for length in range(1, 17):
            for _ in range(counts[length - 1]):
                self.lookup[(length, code)] = symbols[k]
                code += 1; k += 1
            code <<= 1


class _Bits:
    def __init__(self, data: bytes, pos: int):
        self.d, self.pos, self.acc, self.n = data, pos, 0, 0
        self.marker: int | None = None

    def _fill(self):
        while self.n <= 24:
            if self.marker is not None or self.pos >= len(self.d):
                self.acc <<= 8; self.n += 8; continue      # pad zeros at end / marker
            b = self.d[self.pos]; self.pos += 1
            if b == 0xFF:
                if self.pos >= len(self.d):
                    self.marker = 0xD9; b = 0
                else:
                    b2 = self.d[self.pos]
                    if b2 == 0x00:
                        self.pos += 1
                    else:
                        self.marker = b2; self.pos -= 1; b = 0
            self.acc = (self.acc << 8) | b; self.n += 8

    def bit(self) -> int:
        if self.n == 0:
            self._fill()
        self.n -= 1
        v = (self.acc >> self.n) & 1
        self.acc &= (1 << self.n) - 1
        return v

    def bits(self, k: int) -> int:
        if k == 0:
            return 0
        while self.n < k:
            self._fill()
        self.n -= k
        v = (self.acc >> self.n) & ((1 << k) - 1)
        self.acc &= (1 << self.n) - 1
        return v

    def reset(self):
        """Align to restart marker and skip it."""
        self.acc = 0; self.n = 0
        if self.marker is None:
            # search forward for the marker
            while self.pos + 1 < len(self.d):
                if self.d[self.pos] == 0xFF and 0xD0 <= self.d[self.pos + 1] <= 0xD7:
                    break
                self.pos += 1
        else:
            pass
        if self.pos + 1 < len(self.d) and self.d[self.pos] == 0xFF and 0xD0 <= self.d[self.pos + 1] <= 0xD7:
            self.pos += 2
        self.marker = None

    def decode(self, h: _Huff) -> int:
        code = 0
        for length in range(1, 17):
            code = (code << 1) | self.bit()
            s = h.lookup.get((length, code))
            if s is not None:
                return s
        raise JpegCorrupt("invalid Huffman code")

    def receive_extend(self, s: int) -> int:
        if s == 0:
            return 0
        v = self.bits(s)
        return v if v >= (1 << (s - 1)) else v - (1 << s) + 1


def decode_coefficients(path: str, max_blocks: int = 4_000_000) -> JpegData:
    data = open(path, "rb").read()
    if data[:2] != b"\xff\xd8":
        raise JpegCorrupt("missing SOI")
    pos = 2
    qt: dict[int, np.ndarray] = {}
    hts: dict[tuple[int, int], _Huff] = {}
    comps: list[Component] = []
    W = H = prec = 0
    ri = 0
    notes: list[str] = []
    while pos < len(data):
        if data[pos] != 0xFF:
            pos += 1; continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        m = data[pos]; pos += 1
        if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
            continue
        if m == 0xD9:
            break
        if pos + 2 > len(data):
            raise JpegCorrupt("truncated segment header")
        (ln,) = struct.unpack(">H", data[pos:pos + 2])
        seg = data[pos + 2:pos + ln]
        if m == 0xDB:
            i = 0
            while i < len(seg):
                pq, tq = seg[i] >> 4, seg[i] & 15; i += 1
                n = 128 if pq else 64
                if i + n > len(seg):
                    raise JpegCorrupt("truncated DQT")
                vals = np.frombuffer(seg[i:i + n], dtype=">u2" if pq else "u1").astype(np.uint16)
                tbl = np.zeros(64, np.uint16); tbl[ZZ] = vals
                qt[tq] = tbl.reshape(8, 8); i += n
        elif m in (0xC0, 0xC1):
            prec, H, W, nc = struct.unpack(">BHHB", seg[:6])
            if prec != 8:
                raise JpegUnsupported(f"{prec}-bit precision")
            comps = [Component(seg[6 + 3 * k], seg[7 + 3 * k] >> 4, seg[7 + 3 * k] & 15, seg[8 + 3 * k])
                     for k in range(nc)]
        elif m == 0xC2:
            raise JpegUnsupported("progressive JPEG (SOF2): coefficient analysis not supported")
        elif m in (0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            raise JpegUnsupported(f"JPEG process SOF{m - 0xC0} not supported")
        elif m == 0xC4:
            i = 0
            while i < len(seg):
                tc, th = seg[i] >> 4, seg[i] & 15
                counts = list(seg[i + 1:i + 17]); tot = sum(counts)
                hts[(tc, th)] = _Huff(counts, list(seg[i + 17:i + 17 + tot])); i += 17 + tot
        elif m == 0xDD:
            (ri,) = struct.unpack(">H", seg[:2])
        elif m == 0xDA:
            ns = seg[0]
            for k in range(ns):
                cid, t = seg[1 + 2 * k], seg[2 + 2 * k]
                for c in comps:
                    if c.cid == cid:
                        c.td, c.ta = t >> 4, t & 15
            if not comps:
                raise JpegCorrupt("SOS before SOF")
            _scan(data, pos + ln, comps, hts, W, H, ri, max_blocks)
            return JpegData(W, H, prec, comps, qt, ri, notes)
        pos += ln
    raise JpegCorrupt("no scan data found")


def _scan(data, pos, comps, hts, W, H, ri, max_blocks):
    hmax = max(c.h for c in comps); vmax = max(c.v for c in comps)
    mcux = -(-W // (8 * hmax)); mcuy = -(-H // (8 * vmax))
    if mcux * mcuy * sum(c.h * c.v for c in comps) > max_blocks:
        raise JpegUnsupported("image too large for coefficient decoding limit")
    for c in comps:
        c.coefs = np.zeros((mcuy * c.v, mcux * c.h, 64), np.int16)
    br = _Bits(data, pos)
    pred = [0] * len(comps)
    n_mcu = mcux * mcuy
    try:
        for mcu in range(n_mcu):
            if ri and mcu and mcu % ri == 0:
                br.reset(); pred = [0] * len(comps)
            my, mx = divmod(mcu, mcux)
            for ci, c in enumerate(comps):
                dc_t, ac_t = hts[(0, c.td)], hts[(1, c.ta)]
                for by in range(c.v):
                    for bx in range(c.h):
                        blk = c.coefs[my * c.v + by, mx * c.h + bx]
                        s = br.decode(dc_t)
                        pred[ci] += br.receive_extend(s)
                        blk[0] = pred[ci]
                        k = 1
                        while k < 64:
                            rs = br.decode(ac_t); r, s = rs >> 4, rs & 15
                            if s == 0:
                                if r == 15:
                                    k += 16; continue
                                break
                            k += r
                            if k > 63:
                                raise JpegCorrupt("coefficient index overflow")
                            blk[ZZ[k]] = br.receive_extend(s); k += 1
    except (KeyError, JpegCorrupt) as e:
        raise JpegCorrupt(f"entropy-coded data error at MCU: {e}")


STD_LUMA = np.array([
    [16, 11, 10, 16, 24, 40, 51, 61], [12, 12, 14, 19, 26, 58, 60, 55], [14, 13, 16, 24, 40, 57, 69, 56],
    [14, 17, 22, 29, 51, 87, 80, 62], [18, 22, 37, 56, 68, 109, 103, 77], [24, 35, 55, 64, 81, 104, 113, 92],
    [49, 64, 78, 87, 103, 121, 120, 101], [72, 92, 95, 98, 112, 100, 103, 99]], np.float64)
STD_CHROMA = np.array([
    [17, 18, 24, 47, 99, 99, 99, 99], [18, 21, 26, 66, 99, 99, 99, 99], [24, 26, 56, 99, 99, 99, 99, 99],
    [47, 66, 99, 99, 99, 99, 99, 99]] + [[99] * 8] * 4, np.float64)


def scaled_table(std: np.ndarray, q: int) -> np.ndarray:
    scale = 5000 / q if q < 50 else 200 - 2 * q
    return np.clip(np.floor((std * scale + 50) / 100), 1, 255)


def estimate_quality(qtable: np.ndarray, chroma: bool = False) -> dict:
    """Find the libjpeg quality whose scaled standard table is closest to `qtable`."""
    std = STD_CHROMA if chroma else STD_LUMA
    best_q, best_err = 0, 1e18
    for q in range(1, 101):
        err = float(np.abs(scaled_table(std, q) - qtable.astype(np.float64)).sum())
        if err < best_err:
            best_q, best_err = q, err
    return {"quality": best_q, "abs_table_error": best_err, "exact_libjpeg_match": best_err == 0.0}
