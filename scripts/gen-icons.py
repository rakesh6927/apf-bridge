#!/usr/bin/env python3
"""Deterministically generates the Tauri bundle icons.

Placeholder branding (solid rounded tile with a "bridge" motif in raw RGBA);
real branding is deferred to R7. Pure stdlib (zlib + struct), no Pillow.

Outputs: src-tauri/icons/{32x32.png,128x128.png,128x128@2x.png,icon.ico,icon.icns}
"""
import struct
import zlib
import os

OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")

BG = (26, 27, 32, 255)        # dark tile
FG = (0, 200, 255, 255)       # accent
CORNER = 12                   # rounded-corner radius (px at 128 scale)


def pixels(size):
    """Simple motif: rounded tile + horizontal 'bridge' band with two pylons."""
    s = size
    r = max(2, CORNER * s // 128)
    band_top, band_h = s * 55 // 128, s * 14 // 128
    pylon_w = s * 12 // 128
    pylon_x = (s * 28 // 128, s * 88 // 128)
    rows = []
    for y in range(s):
        row = bytearray()
        for x in range(s):
            # rounded-square mask
            in_rounded = True
            for cx, cy in ((r, r), (s - 1 - r, r), (r, s - 1 - r), (s - 1 - r, s - 1 - r)):
                dx, dy = abs(x - cx), abs(y - cy)
                if x < r and (y < r or y > s - 1 - r) or y < r and x > s - 1 - r or x > s - 1 - r and y > s - 1 - r:
                    if (x < r or x > s - 1 - r) and (y < r or y > s - 1 - r) and dx * dx + dy * dy > r * r:
                        in_rounded = False
            if not in_rounded:
                row += bytes((0, 0, 0, 0))
                continue
            on_band = band_top <= y < band_top + band_h
            on_pylon = x in range(pylon_x[0], pylon_x[0] + pylon_w) or x in range(pylon_x[1], pylon_x[1] + pylon_w)
            if y >= band_top:  # pylons extend from the band down to the bottom
                on_pylon = (pylon_x[0] <= x < pylon_x[0] + pylon_w or pylon_x[1] <= x < pylon_x[1] + pylon_w) and band_top <= y
            color = FG if (on_band or (on_pylon and y >= band_top)) else BG
            row += bytes(color)
        rows.append(bytes(row))
    return rows


def png(rows):
    h, w = len(rows), len(rows[0]) // 4
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + row for row in rows)
    return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def ico(pngs_by_size):
    n = len(pngs_by_size)
    out = struct.pack("<HHH", 0, 1, n)
    offset = 6 + 16 * n
    entries = b""
    blobs = b""
    for size, data in pngs_by_size:
        w = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", w, w, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    return out + entries + blobs


def icns(png128, png256):
    chunks = b""
    for tag, data in ((b"ic07", png128), (b"ic08", png256)):
        chunks += tag + struct.pack(">I", len(data) + 8) + data
    return b"icns" + struct.pack(">I", len(chunks) + 8) + chunks


def main():
    os.makedirs(OUT, exist_ok=True)
    r32, r128, r256 = pixels(32), pixels(128), pixels(256)
    p32, p128, p256 = png(r32), png(r128), png(r256)
    open(os.path.join(OUT, "32x32.png"), "wb").write(p32)
    open(os.path.join(OUT, "128x128.png"), "wb").write(p128)
    open(os.path.join(OUT, "128x128@2x.png"), "wb").write(p256)
    open(os.path.join(OUT, "icon.ico"), "wb").write(ico([(32, p32), (128, p128), (256, p256)]))
    open(os.path.join(OUT, "icon.icns"), "wb").write(icns(p128, p256))
    print("icons written to", os.path.abspath(OUT))


if __name__ == "__main__":
    main()
