"""
jpeg.py - a tiny pure-Python baseline (grayscale) JPEG encoder, plus a
synthetic "CCTV" frame generator. Standard library only, so it works in the
slim Docker image with no pip installs.

It emits real, spec-compliant baseline-sequential JFIF JPEGs (SOI / APP0 / DQT /
SOF0 / DHT / SOS / EOI, standard Annex-K luminance tables), so the frames the
attacker steals open in any image viewer. Grayscale keeps the encoder small and
gives the footage a fitting night-vision look.

This stands in for the MJPEG stream a real IP camera would push over the DRW
data channel.
"""

import math
import struct

# ---- standard Annex-K luminance quantization table (natural 8x8 order) ----
_STD_LUMA_Q = [
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103, 99,
]

_ZIGZAG = [
    0, 1, 8, 16, 9, 2, 3, 10,
    17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
]

# ---- standard Annex-K Huffman tables for luminance ----
_DC_BITS = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]
_DC_VALS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
_AC_BITS = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d]
_AC_VALS = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06,
    0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08,
    0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
    0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75,
    0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3,
    0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
    0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
    0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4,
    0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
]


def _build_huff(bits, vals):
    """Return {value: (code, length)} from JPEG BITS/HUFFVAL."""
    codes = {}
    code = 0
    k = 0
    for length in range(1, 17):
        for _ in range(bits[length - 1]):
            codes[vals[k]] = (code, length)
            code += 1
            k += 1
        code <<= 1
    return codes


_DC_HUFF = _build_huff(_DC_BITS, _DC_VALS)
_AC_HUFF = _build_huff(_AC_BITS, _AC_VALS)

# precomputed DCT cosine/alpha table
_COS = [[math.cos((2 * x + 1) * u * math.pi / 16) *
         (math.sqrt(1 / 8) if u == 0 else math.sqrt(2 / 8))
         for x in range(8)] for u in range(8)]


def _scaled_q(quality):
    quality = max(1, min(100, quality))
    scale = 5000 // quality if quality < 50 else 200 - quality * 2
    return [max(1, min(255, (q * scale + 50) // 100)) for q in _STD_LUMA_Q]


def _fdct(block):
    """2-D forward DCT of an 8x8 block (separable)."""
    tmp = [[0.0] * 8 for _ in range(8)]
    for y in range(8):
        row = block[y]
        for u in range(8):
            cu = _COS[u]
            tmp[y][u] = sum(row[x] * cu[x] for x in range(8))
    out = [[0.0] * 8 for _ in range(8)]
    for u in range(8):
        for v in range(8):
            cv = _COS[v]
            out[v][u] = sum(tmp[y][u] * cv[y] for y in range(8))
    return out


class _BitWriter:
    def __init__(self):
        self.buf = bytearray()
        self.acc = 0
        self.nbits = 0

    def write(self, code, length):
        self.acc = (self.acc << length) | (code & ((1 << length) - 1))
        self.nbits += length
        while self.nbits >= 8:
            self.nbits -= 8
            byte = (self.acc >> self.nbits) & 0xFF
            self.buf.append(byte)
            if byte == 0xFF:
                self.buf.append(0x00)   # byte stuffing

    def flush(self):
        if self.nbits > 0:
            byte = (self.acc << (8 - self.nbits)) & 0xFF
            byte |= (1 << (8 - self.nbits)) - 1   # pad with 1s
            self.buf.append(byte)
            if byte == 0xFF:
                self.buf.append(0x00)
            self.nbits = 0
            self.acc = 0


def _bit_size(v):
    return v.bit_length()


def _amplitude_bits(v):
    """JPEG amplitude coding: negatives are one's-complement of the magnitude."""
    if v >= 0:
        return v, _bit_size(v)
    s = _bit_size(-v)
    return v + (1 << s) - 1, s


def encode_gray(pixels, w, h, quality=35):
    """pixels: a bytes/bytearray of length w*h, row-major, 8-bit gray."""
    qtab = _scaled_q(quality)
    # DQT wants the table in zigzag order
    qzig = [qtab[_ZIGZAG[i]] for i in range(64)]

    out = bytearray()
    out += b"\xFF\xD8"                                   # SOI
    out += b"\xFF\xE0" + struct.pack("!H", 16) + b"JFIF\x00" \
        + b"\x01\x01\x00" + struct.pack("!HH", 1, 1) + b"\x00\x00"   # APP0
    out += b"\xFF\xDB" + struct.pack("!H", 2 + 1 + 64) + b"\x00" + bytes(qzig)  # DQT
    out += b"\xFF\xC0" + struct.pack("!H", 8 + 3) + b"\x08" \
        + struct.pack("!HH", h, w) + b"\x01" + b"\x01\x11\x00"       # SOF0 (1 comp)
    out += _dht(0x00, _DC_BITS, _DC_VALS)                # DC luma
    out += _dht(0x10, _AC_BITS, _AC_VALS)                # AC luma
    out += b"\xFF\xDA" + struct.pack("!H", 2 + 1 + 2 + 3) + b"\x01" \
        + b"\x01\x00" + b"\x00\x3F\x00"                   # SOS

    bw = _BitWriter()
    prev_dc = 0
    for by in range(0, h, 8):
        for bx in range(0, w, 8):
            block = [[pixels[(by + y) * w + (bx + x)] - 128 for x in range(8)]
                     for y in range(8)]
            coeff = _fdct(block)
            # quantize into zigzag order
            zz = [0] * 64
            for i in range(64):
                nat = _ZIGZAG[i]
                v = coeff[nat // 8][nat % 8] / qtab[nat]
                zz[i] = int(math.floor(v + 0.5))

            # DC
            diff = zz[0] - prev_dc
            prev_dc = zz[0]
            if diff == 0:
                bw.write(*_DC_HUFF[0])
            else:
                amp, size = _amplitude_bits(diff)
                bw.write(*_DC_HUFF[size])
                bw.write(amp, size)

            # AC
            run = 0
            for i in range(1, 64):
                if zz[i] == 0:
                    run += 1
                    continue
                while run > 15:
                    bw.write(*_AC_HUFF[0xF0])   # ZRL
                    run -= 16
                amp, size = _amplitude_bits(zz[i])
                bw.write(*_AC_HUFF[(run << 4) | size])
                bw.write(amp, size)
                run = 0
            if run > 0:
                bw.write(*_AC_HUFF[0x00])        # EOB

    bw.flush()
    out += bw.buf
    out += b"\xFF\xD9"                                   # EOI
    return bytes(out)


def _dht(tc_th, bits, vals):
    body = bytes([tc_th]) + bytes(bits) + bytes(vals)
    return b"\xFF\xC4" + struct.pack("!H", 2 + len(body)) + body


# ---------------------------------------------------------------------------
# Synthetic CCTV frame: gradient + scanlines + a moving marker + a big frame
# number, so each stolen frame is visibly different.
# ---------------------------------------------------------------------------
_DIGITS = {
    "0": [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
    "1": [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
    "2": [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
    "3": [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
    "4": [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
    "5": [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
    "6": [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
    "7": [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
    "8": [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
    "9": [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
    "#": [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00],
    ":": [0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00],
    "H": [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
    "I": [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
    "J": [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
    "A": [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
    "C": [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
    "K": [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
    "E": [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
    "D": [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
}


def _draw_text(px, w, h, x0, y0, text, scale, val):
    for ci, ch in enumerate(text):
        glyph = _DIGITS.get(ch)
        if not glyph:
            continue
        gx = x0 + ci * 6 * scale
        for ry in range(7):
            bitsrow = glyph[ry]
            for rx in range(5):
                if bitsrow & (1 << (4 - rx)):
                    for sy in range(scale):
                        for sx in range(scale):
                            x = gx + rx * scale + sx
                            y = y0 + ry * scale + sy
                            if 0 <= x < w and 0 <= y < h:
                                px[y * w + x] = val


def frame(n, w=160, h=120, quality=35, stamp=None):
    """Build synthetic frame #n and return baseline-JPEG bytes.
    If stamp is set (e.g. "HIJACKED"), it is drawn large across the centre."""
    px = bytearray(w * h)
    for y in range(h):
        base = 40 + (y * 120 // h)          # vertical gradient
        scan = 0 if (y % 3 == 0) else 20     # CCTV scanlines
        for x in range(w):
            px[y * w + x] = max(0, min(255, base + (x * 40 // w) - scan))

    # moving bright marker (position depends on frame number)
    mx = 10 + (n * 23) % (w - 30)
    my = 20 + (n * 11) % (h - 40)
    for y in range(my, min(h, my + 12)):
        for x in range(mx, min(w, mx + 12)):
            px[y * w + x] = 245

    _draw_text(px, w, h, 6, 6, "#" + str(n), 2, 255)          # frame no. (top-left)
    _draw_text(px, w, h, 6, h - 20, "00:0" + str(n), 2, 230)  # fake timecode

    if stamp:
        sx = max(1, (w - len(stamp) * 6 * 2) // 2)
        sy = (h - 14) // 2
        _draw_text(px, w, h, sx, sy, stamp, 2, 255)

    return encode_gray(px, w, h, quality)


if __name__ == "__main__":
    # quick self-test: write a frame to disk
    data = frame(1)
    with open("sample_frame.jpg", "wb") as f:
        f.write(data)
    print(f"wrote sample_frame.jpg ({len(data)} bytes)")
