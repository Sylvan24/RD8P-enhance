import sys,struct
from capstone import *
d=open(sys.argv[1],'rb').read();base=0x2c018000
a=int(sys.argv[2],16);b=int(sys.argv[3],16)
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=False
def ann(v):
    o=v-base
    if 0<=o<len(d):
        if 0x300000<o<0x4a0000 and 32<=d[o]<127:
            e=d.find(b'\0',o);return ' ; "%s"'%d[o:e][:70].decode('latin1')
        return ' ; flash+%x'%o
    if 0x20000000<=v<0x30000000: return ' ; ram'
    return ''
for i in md.disasm(d[a:b],base+a):
    t=i.mnemonic+' '+i.op_str
    if i.mnemonic.startswith('ldr') and 'pc' in i.op_str and '[' in i.op_str:
        try:
            tgt=int(i.op_str.split('#')[-1].rstrip(']'),0)
            addr=((i.address+4)&~3)+tgt
            v=struct.unpack('<I',d[addr-base:addr-base+4])[0]
            t+='  ; =0x%x'%v+ann(v)
        except Exception as e: pass
    print('%x: %s'%(i.address-base,t))
