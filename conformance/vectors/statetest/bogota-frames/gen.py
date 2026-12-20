#!/usr/bin/env python3 -I
"""State-gas no-spill cases under the Hegota frame payload (EIP-8141 at ethereum/EIPs 2a8d5a46, as
hegota-devnet-0 runs it), on the Bogota network.

  python3 conformance/vectors/statetest/bogota-frames/gen.py write <xone> <out-dir>

A DEFAULT frame with a state gas limit of 0 calls a contract whose callee needs state gas: a CALL that
sends 1 wei to a new account, a CREATE, or an SSTORE of a new slot. The callee halts and the frame
continues: per-frame state gas does not spill into the transaction. The sender is a code-less account
whose VERIFY frame runs the default code on a secp256k1 proof frame. The roots come from the build under
test; the outcome and the post state are asserted here from its xone evm t8n. These replace the
bogota/2 vectors of the same names (hand-modified tests-bogota-devnet@v2.0.0 fixtures), which could
not be re-signed. Needs the Python packages rlp, eth-keys and eth-utils. The test key is public.
"""
import json, os, subprocess, sys, tempfile
import rlp
from eth_keys import keys
from eth_utils import keccak

KEY = keys.PrivateKey(keccak(b"bogota-frames state-gas spill sender (public test key)"))
SENDER = KEY.public_key.to_canonical_address()
SECP = bytes.fromhex("00" * 18 + "81a1")
CALLER = bytes.fromhex("c3b05d474cbb797beb6a9133ecf237ef1437ff94")
CALLEE = bytes.fromhex("00000000000000000000000000000000000c0de0")
NEW = bytes.fromhex("0000000000000000000000000000000000012345")
# CALL(gas, CALLEE, 0, 0, 0, 0, 0) STOP: the frame goes on whatever the call returns
CALLER_CODE = bytes.fromhex("5f5f5f5f5f73") + CALLEE + bytes.fromhex("5af100")
CALLEES = {
    "call": (bytes.fromhex("5f5f5f5f600173") + NEW + bytes.fromhex("5af100"), 0x10,
             "calls a contract that sends 1 wei to a new account"),
    "create": (bytes.fromhex("5f5f5ff000"), 0, "calls a contract that CREATEs"),
    "sstore": (bytes.fromhex("600160005500"), 0, "calls a contract that SSTOREs a new slot"),
}
ENV = {"currentCoinbase": "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", "currentGasLimit": "0x07270e00",
       "currentNumber": "0x01", "currentTimestamp": "0x03e8", "currentRandom": "0x" + "00" * 32,
       "currentDifficulty": "0x00", "currentBaseFee": "0x07", "currentExcessBlobGas": "0x00", "slotNumber": "0x00"}

def h(b): return "0x" + bytes(b).hex()
def ib(i): return i.to_bytes((i.bit_length() + 7) // 8, "big")

def acct(code, bal=0, nonce=1):
    return {"nonce": hex(nonce), "balance": hex(bal), "code": h(code), "storage": {}}

def transaction():
    """[secp256k1 proof of the sender over the signature hash, default VERIFY, DEFAULT frame with state
    gas limit 0 to CALLER]; the proof is elided to [claim, length] in the signature hash."""
    claim = bytes(12) + SENDER + bytes(32)
    frames = [[3, 0, SECP, [3100, 0], 0, claim + bytes(65)],
              [1, 3, b"", [5000, 0], 0, b""],
              [0, 0, CALLER, [0x1e140, 0], 0, b""]]
    body = lambda fr: [1, [], 0, SENDER, fr, [ib(10**18), b""], []]
    elided = [[*frames[0][:5], [claim, 65]]] + frames[1:]
    s = KEY.sign_msg_hash(keccak(b"\x06" + rlp.encode(body(elided))))
    frames[0][5] = claim + bytes([s.v]) + s.r.to_bytes(32, "big") + s.s.to_bytes(32, "big")
    return b"\x06" + rlp.encode(body(frames))

def case(kind):
    code, bal, what = CALLEES[kind]
    pre = {h(SENDER): acct(b"", 10**24, 0), h(CALLER): acct(CALLER_CODE), h(CALLEE): acct(code, bal, 0)}
    ent = {"hash": "0x" + "00" * 32, "logs": "0x" + keccak(rlp.encode([])).hex(), "txbytes": h(transaction()),
           "indexes": {"data": 0, "gas": 0, "value": 0}, "state": {}}
    info = {"fixture-format": "state_test",
            "comment": f"re-encoded for the Hegota frame payload (EIP-8141 at 2a8d5a46) by conformance/vectors/statetest/bogota-frames/gen.py: a frame with state gas limit 0 {what}; the spill halts that call, the frame continues. The expected root is from a run of xone evm statetest"}
    return {"env": ENV, "pre": pre, "transaction": {}, "post": {"Bogota": [ent]},
            "config": {"chainid": "0x01", "blobSchedule": {}}, "_info": info}

def t8n(xone, doc):
    with tempfile.TemporaryDirectory() as d:
        json.dump(doc["pre"], open(os.path.join(d, "alloc.json"), "w"))
        json.dump({**doc["env"], "parentBeaconBlockRoot": "0x" + "00" * 32, "withdrawals": []},
                  open(os.path.join(d, "env.json"), "w"))
        raw = bytes.fromhex(doc["post"]["Bogota"][0]["txbytes"][2:])
        json.dump(h(rlp.encode([raw])), open(os.path.join(d, "txs.rlp"), "w"))
        r = subprocess.run([xone, "evm", "t8n", "--state.fork", "Bogota", "--state.eth", "--state.chainid", "1",
                            "--input.alloc", "alloc.json", "--input.env", "env.json", "--input.txs", "txs.rlp",
                            "--output.basedir", d, "--output.result", "result.json", "--output.alloc", "out.json"],
                           cwd=d, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        return json.load(open(os.path.join(d, "result.json"))), json.load(open(os.path.join(d, "out.json")))

def unchanged(kind, alloc):
    callee = alloc[h(CALLEE)]
    if kind == "call":
        return h(NEW) not in alloc and int(callee["balance"], 16) == 0x10
    if kind == "create":
        # no contract was created: the callee's nonce did not move and no account besides the sender, the
        # two contracts and the fee recipients exists
        known = {h(SENDER), h(CALLER), h(CALLEE), ENV["currentCoinbase"]}
        return int(callee.get("nonce", "0x0"), 16) == 0 and set(alloc) <= known
    return not callee.get("storage")

if __name__ == "__main__":
    cmd, xone, out = sys.argv[1], sys.argv[2], sys.argv[3]
    assert cmd == "write"
    for kind in CALLEES:
        name = f"crafted_{kind}_cannot_spill_frame_state_gas"
        doc = case(kind)
        res, alloc = t8n(xone, doc)
        assert not res.get("rejected") and res["receipts"][0]["status"] == "0x1", (name, res)
        assert unchanged(kind, alloc), (name, alloc)
        doc["post"]["Bogota"][0]["hash"] = res["stateRoot"]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.json"); json.dump({name: doc}, open(p, "w"))
            row = json.loads(subprocess.run([xone, "evm", "statetest", "--state.eth", p],
                                            capture_output=True, text=True).stdout)[0]
        assert row["stateRoot"] == res["stateRoot"] and row.get("pass"), (name, row)
        print(name, res["stateRoot"][:12], res["receipts"][0]["gasUsed"])
        json.dump({name: doc}, open(os.path.join(out, name + ".json"), "w"), indent=1)
