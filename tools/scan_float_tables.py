import struct,math,sys
d=open(sys.argv[1],'rb').read()
n=len(d)//4
f=struct.unpack('<%df'%n,d[:n*4])
def ok(x): return x==x and (x==0 or 1e-7<abs(x)<100)
runs=[];i=0
while i<n:
    if ok(f[i]):
        j=i
        while j<n and ok(f[j]): j+=1
        if j-i>=48:
            seg=f[i:j]; nz=sum(1 for x in seg if x!=0)
            if nz>len(seg)*0.5: runs.append((i*4,(j-i),nz))
        i=j
    else:i+=1
print(len(runs))
for o,l,nz in runs[:80]:print(hex(o),l,nz, [round(x,4) for x in f[o//4:o//4+6]])
