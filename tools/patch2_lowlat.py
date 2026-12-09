import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(sys.argv[0])))
import rb8p_fw
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

SRC, OUTDIR = sys.argv[1], sys.argv[2]
SITES = [0x15c360, 0x15c516]   # rsb.w r0, r0, #8   (frames = 8 - level)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

d, blocks, raws, end = rb8p_fw.unpack(SRC)
img = b''.join(raws)
for off in SITES:
    raw = img[off:off + 4]
    ins = list(md.disasm(raw, 0x2c018000 + off))[0]
    print(hex(off), raw.hex(' '), ins.mnemonic, ins.op_str)
    assert raw == bytes.fromhex('c0f10800') and ins.mnemonic == 'rsb.w' and ins.op_str == 'r0, r0, #8', 'unexpected original'

VERSIONS = {6: '1384', 5: '1385', 4: '1386'}   # header BCD + TWS_SW_VER string
for n in (6, 5, 4):
    patches = [(off + 2, bytes([n])) for off in SITES]  # imm8 lives in the low byte of the 2nd halfword
    for off, b in patches:
        ins = list(md.disasm(img[off - 2:off - 2] + bytes.fromhex('c0f1') + b + b'\x00', 0x2c018000))[0]
        assert ins.op_str == 'r0, r0, #%d' % n, ins.op_str
    v = VERSIONS[n]
    out = os.path.join(OUTDIR, 'rb8p-%s-patch2-lowlat-%d.bin' % ('.'.join(v), n))
    data = rb8p_fw.build(SRC, patches, out, version=v)
    print('written', out, len(data))
