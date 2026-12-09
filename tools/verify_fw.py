import sys, zlib, lzma
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

orig = open(sys.argv[1], 'rb').read()
new = open(sys.argv[2], 'rb').read()


def parse(d):
    p = 0x12
    raws = []
    while d[p] == 0:
        ln = int.from_bytes(d[p + 1:p + 4], 'big')
        blk = d[p + 4:p + 4 + ln]
        assert blk[:5] == bytes.fromhex('5d00000004') and blk[5:13] == b'\xff' * 8, 'bad lzma header'
        dc = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
        raws.append(dc.decompress(blk))
        assert dc.eof and set(dc.unused_data) <= {0xff}, 'stream not clean'
        p += 4 + ln
    return b''.join(raws), p


io, eo = parse(orig)
inn, en = parse(new)
print('image sizes', len(io), len(inn), 'equal size:', len(io) == len(inn))

# header checks on the new file
plen = int.from_bytes(new[6:10], 'big')
crc = int.from_bytes(new[10:14], 'big')
payload = new[0x0e:0x0e + plen]
print('payload_len ok:', 0x0e + plen == en + 26, ' crc ok:', (zlib.crc32(payload) & 0xffffffff) == crc, hex(crc))
print('marker present:', new[en:en + 26] == b'CRC32_OF_IMAGE=0x00000000\n')
print('signature trailer identical:', new[en + 26:] == orig[eo + 26:], len(new[en + 26:]))
print('version bytes same:', new[4:6] == orig[4:6], ' magic same:', new[:4] == orig[:4])

# diff
diffs = []
i = 0
while i < len(io):
    if io[i] != inn[i]:
        j = i
        while j < len(io) and io[j] != inn[j]:
            j += 1
        diffs.append((i, j))
        i = j
    else:
        i += 1
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
print('diff regions:', len(diffs))
for s, e in diffs:
    # show decoded instruction covering the region start (aligned to 4 for 32-bit encodings)
    a = io[s - (s % 2):s - (s % 2) + 4]
    b = inn[s - (s % 2):s - (s % 2) + 4]
    ia = list(md.disasm(a, 0x2c018000 + s - (s % 2)))[0]
    ib = list(md.disasm(b, 0x2c018000 + s - (s % 2)))[0]
    print(hex(s), e - s, 'bytes |', ia.mnemonic, ia.op_str, '->', ib.mnemonic, ib.op_str)
