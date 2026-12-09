"""Cumulative build: base = community firmware 1.3.8.3, all patches applied into ONE image.

usage: build_all.py <base.bin> <out.bin>
Add new patches by appending to PATCH_FUNCS; bump VERSION when the set changes.
"""
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
import rb8p_fw
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

VERSION = '1384'
LOWLAT_N = 6                     # patch 2: frames = N - level
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)


def enc_movw(rd, imm):
    hw1 = 0xF240 | (((imm >> 11) & 1) << 10) | ((imm >> 12) & 0xf)
    hw2 = (((imm >> 8) & 7) << 12) | (rd << 8) | (imm & 0xff)
    return struct.pack('<HH', hw1, hw2)


def dec(img, off):
    return list(md.disasm(img[off:off + 4], 0x2c018000 + off))[0]


def patch1_anc_fade(img):
    # encoder self-check against two real original 'movw r1,#0x226'
    for o in (0x16724c, 0x166f94):
        assert enc_movw(1, 0x226) == img[o:o + 4]
    sites = [(0x16710c, 1000, 600), (0x167132, 800, 500), (0x16724c, 550, 400), (0x166f94, 550, 400)]
    out = []
    for off, old, new in sites:
        ins = dec(img, off)
        assert ins.op_str.startswith('r1,') and int(ins.op_str.split('#')[1], 0) == old, (hex(off), ins.op_str)
        out.append((off, enc_movw(1, new)))
    return out


def patch2_lowlat(img):
    out = []
    for off in (0x15c360, 0x15c516):
        assert img[off:off + 4] == bytes.fromhex('c0f10800'), hex(off)
        out.append((off + 2, bytes([LOWLAT_N])))
    return out


PATCH_FUNCS = [patch1_anc_fade, patch2_lowlat]

if __name__ == '__main__':
    src, dst = sys.argv[1], sys.argv[2]
    d, blocks, raws, end = rb8p_fw.unpack(src)
    img = b''.join(raws)
    patches = []
    for f in PATCH_FUNCS:
        p = f(img)
        print(f.__name__, [(hex(o), b.hex()) for o, b in p])
        patches += p
    offs = [o for o, _ in patches]
    assert len(set(offs)) == len(offs), 'overlapping patches'
    out = rb8p_fw.build(src, patches, dst, version=VERSION)
    print('written', dst, len(out))
