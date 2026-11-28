#!/usr/bin/env python3
"""Hostile-request matrix for the HTTP RPC (XOR-AUD-06, #2119). Loopback dev node only.

    xone --dev --http --http.port 18545 --http.api eth,net,web3,debug,txpool &
    ci/rpc-hostile-matrix.py 18545 PID_OF_XONE

Prints one row per case: status, time, RSS before and after, whether the node still answers.
Never point it at a node that carries anything you need: the trace case allocates and the
idle-connection case holds the connection cap for the header timeout."""
import json, socket, time, sys, os, http.client, threading
H, P = "127.0.0.1", int(sys.argv[1]); PID = int(sys.argv[2])
def rss(): 
    for l in open(f"/proc/{PID}/status"):
        if l.startswith("VmRSS"): return int(l.split()[1])//1024
def post(body, headers=None, timeout=30):
    t=time.time()
    try:
        c=http.client.HTTPConnection(H,P,timeout=timeout)
        h={"content-type":"application/json"}; h.update(headers or {})
        c.request("POST","/",body=body,headers=h)
        r=c.getresponse(); d=r.read(4096*4)
        return r.status, d[:160], time.time()-t
    except Exception as e:
        return "ERR", repr(e)[:100], time.time()-t
def rq(m,p,i=1): return json.dumps({"jsonrpc":"2.0","id":i,"method":m,"params":p}).encode()
LOOP="0x5b600056"
rows=[]
def run(name, body, headers=None, timeout=30):
    r0=rss(); st,d,dt=post(body,headers,timeout); r1=rss()
    alive = post(rq("eth_blockNumber",[]))[0]==200
    rows.append((name,st,f"{dt:.2f}s",f"{r0}->{r1}MB","alive" if alive else "DEAD",(d.decode(errors='replace') if isinstance(d,bytes) else d)[:70].replace("\n"," ")))
    print(rows[-1], flush=True)
run("body 6MiB", b'{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[],"x":"'+b"a"*(6<<20)+b'"}')
run("body 40MiB", b'{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[],"x":"'+b"a"*(40<<20)+b'"}')
run("batch 1001", json.dumps([json.loads(rq("eth_blockNumber",[],i)) for i in range(1001)]).encode())
run("batch 100k tiny", b"["+b",".join([b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}']*100000)+b"]")
run("nest depth 200k", b'{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":'+b"["*200000+b"]"*200000+b"}")
run("object nest 200k", b'{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":'+b'{"a":'*200000+b"1"+b"}"*200000+b"}")
run("huge hex block param 1M", rq("eth_getBalance",["0x"+"00"*20,"0x"+"f"*(1<<20)]))
run("huge number 1e999999", b'{"jsonrpc":"2.0","id":1e999999,"method":"eth_chainId","params":[]}')
run("duplicate keys", b'{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","method":"debug_setHead","params":[]}')
run("method name 1MiB", rq("a"*(1<<20),[]))
run("id 1MiB", rq("eth_chainId",[],"x"*(1<<20)))
run("getLogs 10001 addresses", rq("eth_getLogs",[{"fromBlock":"0x0","toBlock":"latest","address":["0x"+"%040x"%i for i in range(10001)]}]))
run("getLogs 10001 topics", rq("eth_getLogs",[{"fromBlock":"0x0","toBlock":"latest","topics":[["0x"+"%064x"%i for i in range(10001)]]}]))
run("getLogs wide range", rq("eth_getLogs",[{"fromBlock":"0x0","toBlock":"0xffffffffff"}]))
run("call gas 2^64-1", rq("eth_call",[{"to":"0x"+"11"*20,"gas":"0xffffffffffffffff"},"latest",{"0x"+"11"*20:{"code":LOOP}}]),timeout=60)
run("call loop default gas", rq("eth_call",[{"to":"0x"+"11"*20},"latest",{"0x"+"11"*20:{"code":LOOP}}]),timeout=60)
run("estimateGas loop", rq("eth_estimateGas",[{"to":"0x"+"11"*20},"latest",{"0x"+"11"*20:{"code":LOOP}}]),timeout=60)
run("traceCall loop", rq("debug_traceCall",[{"to":"0x"+"11"*20,"gas":"0x2faf080"},"latest",{"stateOverrides":{"0x"+"11"*20:{"code":LOOP}}}]),timeout=90)
run("call 5MB calldata", rq("eth_call",[{"to":"0x"+"11"*20,"data":"0x"+"00"*(5<<20)},"latest"]))
run("feeHistory 1e9 blocks", rq("eth_feeHistory",["0x3b9aca00","latest",[]]))
run("feeHistory 1e6 percentiles", rq("eth_feeHistory",["0x1","latest",[50.0]*1000000]))
# vhost / cors
run("Host evil.com", rq("eth_blockNumber",[]), {"Host":"evil.com"})
run("Origin evil.com", rq("eth_blockNumber",[]), {"Origin":"http://evil.com"})
# filters
t=time.time(); n=0
for i in range(20000):
    st,d,_=post(rq("eth_newFilter",[{"fromBlock":"latest"}],i),timeout=5)
    if st!=200 or b"error" in d: print("newFilter stopped at",i,d); break
    n=i+1
print("filters created",n,f"{time.time()-t:.1f}s rss",rss())
rows.append(("newFilter x20000",n,"","rss %dMB"%rss(),"",""))
# idle connections
socks=[]
for i in range(3000):
    try:
        s=socket.create_connection((H,P),timeout=3); socks.append(s)
    except Exception as e: print("conn stopped at",i,e); break
print("idle conns held",len(socks),"alive after:",post(rq("eth_blockNumber",[]))[:1],"rss",rss())
rows.append(("idle conns",len(socks),"","rss %dMB"%rss(),"alive" if post(rq("eth_blockNumber",[]))[0]==200 else "DEAD",""))
time.sleep(35)
n2=0
for s in socks:
    try:
        s.settimeout(0.01); d=s.recv(1)
        if d==b"": continue
        n2+=1
    except socket.timeout: n2+=1
    except Exception: pass
print("idle conns still open after 35s:",n2)
rows.append(("idle conns after 35s",n2,"","","",""))
print(json.dumps(rows))
