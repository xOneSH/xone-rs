"""Makes the inputs of the t8n vectors (signed with the public test key of the test-junk mnemonic, by `cast mktx`).
Then run record.sh with the pinned geth evm to write exp-result.json and exp-alloc.json."""
import json, subprocess, os, sys
K="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
A="f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
runtime="6007600055"+"6001"+"6000"+"6000"+"a1"+"00"
n=len(runtime)//2
pre="602a600155"
# PUSH1 n PUSH1 off PUSH1 0 CODECOPY PUSH1 n PUSH1 0 RETURN  => 2+2+2+1+2+2+1 = 12 bytes
off=len(pre)//2+12
init=pre+"60%02x60%02x600039"%(n,off)+"60%02x6000f3"%n+runtime
LOG="00000000000000000000000000000000000000aa"
REV="00000000000000000000000000000000000000bb"
def mktx(nonce,to,value,data,gas):
    a=["cast","mktx","--private-key",K,"--chain","51","--nonce",str(nonce),"--gas-limit",str(gas),"--gas-price","1000000000","--legacy"]
    if to: a+=[to]
    else: a+=["--create"]
    if data: a+=[("0x"+data)] if to is None else []
    if value: a+=["--value",str(value)]
    if to and data: a+=[data]
    return subprocess.run(a,check=True,capture_output=True,text=True).stdout.strip()
def rlp_list(items):
    p=b"".join(bytes.fromhex(i[2:]) for i in items)
    if len(p)<56: h=bytes([0xc0+len(p)])
    else:
        l=len(p).to_bytes((len(p).bit_length()+7)//8,"big"); h=bytes([0xf7+len(l)])+l
    return "0x"+(h+p).hex()
env={"currentCoinbase":"0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba","currentDifficulty":"0x20000","currentGasLimit":"0x1000000","currentNumber":"0x1","currentTimestamp":"0x3e8"}
alloc={"0x"+A:{"balance":"0x3635c9adc5dea00000","nonce":"0x0"},
 "0x"+LOG:{"balance":"0x0","code":"0x"+runtime,"nonce":"0x1","storage":{}},
 "0x"+REV:{"balance":"0x0","code":"0x60006000fd","nonce":"0x1","storage":{}}}
vecs={
 "transfer":[mktx(0,"0x000000000000000000000000000000000000c0de",1000,"",21000)],
 "create":[mktx(0,None,0,init,200000)],
 "call-log-revert":[mktx(0,"0x"+LOG,0,"",100000), mktx(1,"0x"+REV,0,"",100000), mktx(2,"0x000000000000000000000000000000000000c0de",5,"",21000)],
}
for name,txs in vecs.items():
    d=os.path.join(os.path.dirname(os.path.abspath(__file__)),name); os.makedirs(d,exist_ok=True)
    json.dump(alloc,open(d+"/alloc.json","w"),indent=1)
    json.dump(env,open(d+"/env.json","w"),indent=1)
    json.dump(rlp_list(txs),open(d+"/txs.rlp","w"))
    json.dump({"fork":"ConstantinopleFix","chainid":51},open(d+"/args.json","w"))
