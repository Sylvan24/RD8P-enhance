"""RD8P firmware container tool.

File layout:
  0x00 magic(4) | 0x04 version(2) | 0x06 payload_len(4,BE) | 0x0a crc32(4,BE) | 0x0e ff ff ff ff
  0x12 blocks: [00][len24 BE][LZMA-alone, 128KiB raw each] ...
  then 'CRC32_OF_IMAGE=0x00000000\n' (26B)  <- still inside payload
  then signature trailer (not covered)
payload = file[0x0e : 0x0e + payload_len]; crc32 (zlib) over payload.
"""
import sys, zlib, lzma

BLOCK = 0x20000
HDR = 0x12
MARK = b'CRC32_OF_IMAGE=0x00000000\n'
FILTERS = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x4000000, "lc": 3, "lp": 0, "pb": 2, "preset": 9}]


def parse(d):
    p = HDR
    blocks = []
    while p + 4 <= len(d) and d[p] == 0:
        ln = int.from_bytes(d[p + 1:p + 4], 'big')
        if ln == 0 or p + 4 + ln > len(d):
            break
        blocks.append(d[p + 4:p + 4 + ln])
        p += 4 + ln
    return blocks, p


def unpack(path):
    d = open(path, 'rb').read()
    blocks, end = parse(d)
    raws = [lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(b) for b in blocks]
    return d, blocks, raws, end


def compress_block(raw):
    """Try several encoder settings (lc/lp/pb fixed to 3/0/2 = props 0x5d) and keep the smallest."""
    best = None
    for mf in (lzma.MF_BT4, lzma.MF_BT3, lzma.MF_BT2, lzma.MF_HC4):
        for nice in (273, 192, 128, 96, 64, 48, 32):
            for depth in (0, 200, 1000):
                f = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x4000000, "lc": 3, "lp": 0, "pb": 2,
                      "preset": 9 | lzma.PRESET_EXTREME, "mf": mf, "nice_len": nice, "depth": depth}]
                try:
                    c = lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=f)
                except lzma.LZMAError:
                    continue
                if best is None or len(c) < len(best):
                    best = c
    return best[:5] + b'\xff' * 8 + best[13:]


VER_STR_OFF = 0x3e9dad   # ascii digits of "TWS_SW_VER 1383" inside the image


def build(orig_path, patches, out_path=None, version=None):
    """patches: list of (image_offset, bytes). version: 4-digit string like '1384'
    (sets header bytes 4..5 as BCD and the TWS_SW_VER string). Returns new file bytes."""
    d, blocks, raws, end = unpack(orig_path)
    img = bytearray(b''.join(raws))
    for off, data in patches:
        img[off:off + len(data)] = data
    if version is not None:
        assert len(version) == 4 and version.isdigit()
        assert bytes(img[VER_STR_OFF - 11:VER_STR_OFF]) == b'TWS_SW_VER ', 'version string not found'
        img[VER_STR_OFF:VER_STR_OFF + 4] = version.encode()
        d = d[:4] + bytes.fromhex(version) + d[6:]
    newblocks = []
    for i, b in enumerate(blocks):
        raw = bytes(img[i * BLOCK:(i + 1) * BLOCK])
        newblocks.append(b if raw == raws[i] else compress_block(raw))
    body = b''.join(b'\x00' + len(b).to_bytes(3, 'big') + b for b in newblocks)
    assert d[end:end + len(MARK)] == MARK, 'unexpected marker'
    trailer = d[end + len(MARK):]
    payload = b'\xff\xff\xff\xff' + body + MARK  # starts at 0x0e
    hdr = bytearray(d[:HDR])
    hdr[6:10] = len(payload).to_bytes(4, 'big')
    hdr[10:14] = (zlib.crc32(payload) & 0xffffffff).to_bytes(4, 'big')
    # NOTE: hdr[14:18] (the ff ff ff ff) is part of payload; keep consistent
    out = bytes(hdr[:14]) + payload + trailer
    if out_path:
        open(out_path, 'wb').write(out)
    return out


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'selftest':
        src = sys.argv[2]
        orig = open(src, 'rb').read()
        out = build(src, [])
        print('orig', len(orig), 'rebuilt', len(out), 'IDENTICAL' if out == orig else 'DIFFERENT')
        if out != orig:
            for i, (a, b) in enumerate(zip(orig, out)):
                if a != b:
                    print('first diff at', hex(i)); break
    elif cmd == 'unpackimg':
        d, blocks, raws, end = unpack(sys.argv[2])
        open(sys.argv[3], 'wb').write(b''.join(raws))
