# python3 vector_parties.py conformance/vectors/replay/*.jsonl.gz  (needs pycryptodome for keccak)
"""Count transactions in the committed replay vectors whose sender or recipient is a heavy
Apothem account (genesis 2^256-1 holders and the three known wide accounts). Top level only."""
import gzip, json, sys
from Crypto.Hash import keccak

def k(b):
    h = keccak.new(digest_bits=256); h.update(b); return h.digest()

def rlp_dec(b, i=0):
    p = b[i]
    if p < 0x80: return b[i:i+1], i+1
    if p < 0xb8: n = p-0x80; return b[i+1:i+1+n], i+1+n
    if p < 0xc0:
        ll = p-0xb7; n = int.from_bytes(b[i+1:i+1+ll],'big'); s=i+1+ll; return b[s:s+n], s+n
    if p < 0xf8: n = p-0xc0; s = i+1
    else:
        ll = p-0xf7; n = int.from_bytes(b[i+1:i+1+ll],'big'); s = i+1+ll
    out=[]; j=s
    while j < s+n:
        x, j = rlp_dec(b, j); out.append(x)
    return out, s+n

def enc(x):
    if isinstance(x, list):
        p = b''.join(enc(y) for y in x)
        return (bytes([0xc0+len(p)]) if len(p)<56 else bytes([0xf7+len(len(p).to_bytes(8,'big').lstrip(b'\0'))])+len(p).to_bytes(8,'big').lstrip(b'\0')) + p
    if len(x)==1 and x[0]<0x80: return x
    return (bytes([0x80+len(x)]) if len(x)<56 else bytes([0xb7+len(len(x).to_bytes(8,'big').lstrip(b'\0'))])+len(x).to_bytes(8,'big').lstrip(b'\0')) + x

P=2**256-2**32-977; N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def add(a,b):
    if a is None: return b
    if b is None: return a
    if a[0]==b[0] and (a[1]+b[1])%P==0: return None
    l = (3*a[0]*a[0]*pow(2*a[1],-1,P)) if a==b else ((b[1]-a[1])*pow(b[0]-a[0],-1,P))
    l%=P; x=(l*l-a[0]-b[0])%P; return (x,(l*(a[0]-x)-a[1])%P)
def mul(p,n):
    r=None
    while n:
        if n&1: r=add(r,p)
        p=add(p,p); n>>=1
    return r
def recover(h,v,r,s):
    x=r; y2=(pow(x,3,P)+7)%P; y=pow(y2,(P+1)//4,P)
    if y%2!=v: y=P-y
    R=(x,y); e=int.from_bytes(h,'big'); ri=pow(r,-1,N)
    Q=add(mul(R,s*ri%N), mul(G,(-e*ri)%N))
    return k(Q[0].to_bytes(32,'big')+Q[1].to_bytes(32,'big'))[12:]

def sender(tx):
    if isinstance(tx, bytes):  # typed tx
        t = tx[0]; f,_ = rlp_dec(tx,1)
        yp,r,s = [int.from_bytes(x,'big') for x in f[-3:]]
        return recover(k(bytes([t])+enc(f[:-3])),yp,r,s), (f[5] if t==2 else f[4])
    nonce,gp,gas,to,val,data,v,r,s = tx
    v,r,s=[int.from_bytes(x,'big') for x in (v,r,s)]
    if v>=35:
        cid=(v-35)//2; h=k(enc([nonce,gp,gas,to,val,data,cid.to_bytes(8,'big').lstrip(b'\0'),b'',b''])); yp=(v-35)%2
    else:
        h=k(enc([nonce,gp,gas,to,val,data])); yp=v-27
    return recover(h,yp,r,s), to

GEN=["03c0d9bc556be68870b96976e81d32ebb49d335d","065551f0dcac6f00cae11192d462db709be3758c","38b20a2594939531373efcd2e6aa54d03fc534be","42e694adfd403152cd9cad82a62fb6cd403f150a","4398241671b3dd484fe3213a4fb7511f30e7d7c0","4e37f91e3bc69725326af96facf85c14128b07ed","7aa125338be075260e77c6a66a56c90a5dec4c58","9a3787688fd210ec8f8d0224c6c50b8178d75bc0","a65010026b83368ca05df6e8b467985d6de3eac5"]
WIDE=["b6c1f9da410d0739efbe934b4c30dfbee2755233","6c7ff2b9a79ee2b9113966f67a895c09dca3c759","2a5c77b016df1b3b0ae4e79a68f8adf64ee741ba"]
GEN=set(bytes.fromhex(a) for a in GEN); WIDE=set(bytes.fromhex(a) for a in WIDE)
for path in sys.argv[1:]:
    blocks=txs=heavy=wide=0; first=last=None; senders={}
    for line in gzip.open(path,'rt'):
        j=json.loads(line); b=bytes.fromhex(j['raw'][2:]); blk,_=rlp_dec(b)
        blocks+=1; first = j['n'] if first is None else first; last=j['n']
        for tx in blk[1]:
            txs+=1; s,to=sender(tx); parties={s,to}
            if parties & (GEN|WIDE): heavy+=1
            if parties & WIDE: wide+=1
            senders[s]=senders.get(s,0)+1
    print(json.dumps({"file":path.split('/')[-1],"blocks":blocks,"range":[first,last],"txs":txs,"txs_with_heavy_top_level_party":heavy,"txs_with_known_wide_top_level_party":wide,"distinct_senders":len(senders),"top_senders":sorted(((v,'0x'+k_.hex()) for k_,v in senders.items()),reverse=True)[:5]}))
