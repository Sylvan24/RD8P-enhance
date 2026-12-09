import sys
a=open(sys.argv[1],'rb').read();b=open(sys.argv[2],'rb').read()
i=0;n=len(a);regs=[]
while i<n:
    if a[i]!=b[i]:
        j=i
        while j<n and any(a[k]!=b[k] for k in range(j,min(j+16,n))): j+=1
        regs.append((i,j));i=j
    else:i+=1
print(len(regs))
for s,e in regs:
    print(hex(s),e-s,a[s:s+24].hex(' '),'->',b[s:s+24].hex(' '))
