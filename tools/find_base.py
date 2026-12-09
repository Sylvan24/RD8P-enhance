import numpy as np,re,sys
d=open(sys.argv[1],'rb').read()
w=np.frombuffer(d[:len(d)//4*4],dtype='<u4')
p=w[(w>=0x2c000000)&(w<0x2c600000)].astype(np.int64)
isstr=np.zeros(len(d),dtype=bool)
for m in re.finditer(rb'(?<=\x00)[\x20-\x7e]{8,}\x00',d): isstr[m.start()]=True
res=[]
for base in range(0x2c000000-0x20000,0x2c000000+0x20000,4):
    o=p-base
    m=(o>=0)&(o<len(d))
    res.append((int(isstr[o[m]].sum()),base))
res.sort(reverse=True);print([(c,hex(b)) for c,b in res[:6]])
