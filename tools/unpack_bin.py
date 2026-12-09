import sys,lzma
d=open(sys.argv[1],'rb').read()
p=0x12;out=[];n=0
while p+4<=len(d):
    flag=d[p]; ln=int.from_bytes(d[p+1:p+4],'big')
    if flag!=0 or ln==0 or p+4+ln>len(d): print('stop',hex(p),d[p:p+8].hex(),len(d)-p);break
    blk=d[p+4:p+4+ln]
    dc=lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    o=dc.decompress(blk); out.append(o); n+=1
    if n<4 or not dc.eof: print(n,hex(p),ln,len(o),dc.eof,len(dc.unused_data))
    p+=4+ln
print(n,'chunks',sum(map(len,out)),'tail',hex(p),len(d)-p)
open(sys.argv[2],'wb').write(b''.join(out))
open(sys.argv[2]+'.tail','wb').write(d[p:])
