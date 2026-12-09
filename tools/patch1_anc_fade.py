import sys, struct, lzma
sys.path.insert(0, sys.argv[0].rsplit('\\', 1)[0])
import rb8p_fw
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

SRC = sys.argv[1]
OUT = sys.argv[2]

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)


def enc_movw(rd, imm):
    imm4 = (imm >> 12) & 0xf
    i = (imm >> 11) & 1
    imm3 = (imm >> 8) & 7
    imm8 = imm & 0xff
    hw1 = 0xF240 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack('<HH', hw1, hw2)



# (image offset, expected old imm, new imm, label)
SITES = [
    (0x16710c, 1000, 600, 'switch fade-out'),
    (0x167132, 800, 500, 'switch fade-in'),
    (0x16724c, 550, 400, 'fade-out'),
    (0x166f94, 550, 400, 'open fade-in'),
]

d, blocks, raws, end = rb8p_fw.unpack(SRC)
img = b''.join(raws)

# encoder self-check against the real original bytes of two existing 'movw r1,#0x226' sites
for chk_off in (0x16724c, 0x166f94):
    assert enc_movw(1, 0x226) == img[chk_off:chk_off + 4], (hex(chk_off), img[chk_off:chk_off + 4].hex(), enc_movw(1, 0x226).hex())
print('encoder self-check OK')

patches = []
for off, old, new, label in SITES:
    ins = list(md.disasm(img[off:off + 4], 0x2c018000 + off))[0]
    ok = ins.mnemonic in ('mov.w', 'movw') and ins.op_str.startswith('r1,') and int(ins.op_str.split('#')[1], 0) == old
    print(hex(off), label, ins.mnemonic, ins.op_str, 'OK' if ok else 'MISMATCH')
    if not ok:
        sys.exit('abort: unexpected original instruction')
    new_bytes = enc_movw(1, new)
    chk = list(md.disasm(new_bytes, 0x2c018000 + off))[0]
    assert chk.mnemonic == 'movw' and int(chk.op_str.split('#')[1], 0) == new, chk
    patches.append((off, new_bytes))

out = rb8p_fw.build(SRC, patches, OUT)
print('written', OUT, len(out))
