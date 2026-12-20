"""Contract-wallet hint: an `ecrecover` call plus a validation selector in the same bytecode (synthetic code only)."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ecrecover_census as c

# the selectors are keccak256 of the signatures
v06 = "validateUserOp((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,bytes,bytes),bytes32,uint256)"
v07 = "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
for sig, name in [(v06, "validateUserOp_v06"), (v07, "validateUserOp_v07"), ("isValidSignature(bytes32,bytes)", "isValidSignature")]:
    assert c.VALIDATION_SELECTORS[int.from_bytes(c.keccak256(sig.encode())[:4], "big")] == name

CALL = bytes.fromhex("6001" "5a" "fa")  # PUSH1 1, GAS, STATICCALL: the ecrecover call shape the census finds
def sel(s): return b"\x63" + s.to_bytes(4, "big") + b"\x14"  # PUSH4 selector, EQ

wallet = sel(0x19822F7C) + CALL           # selector and ecrecover call
erc1271 = sel(0x1626BA7E) + CALL
plain = CALL                              # ecrecover, no validation selector
no_call = sel(0x19822F7C)                 # selector, no ecrecover
data_only = b"\x7f" + b"\x00" * 28 + bytes.fromhex("19822f7c") + CALL  # selector inside PUSH32 data, not an operand
assert c.classify(wallet)["aa_ecrecover_candidate"]
assert c.classify(erc1271)["aa_ecrecover_candidate"]
assert not c.classify(plain)["aa_ecrecover_candidate"] and c.classify(plain)["ecrecover_call"]
assert not c.classify(no_call)["aa_ecrecover_candidate"]
assert not c.classify(data_only)["aa_ecrecover_candidate"]

def acct(i, code, bal):
    return json.dumps({"address": f"0x{i:040x}", "balance": str(bal), "nonce": 1, "code": "0x" + code.hex(), "codeHash": f"0x{i:064x}"})
r = c.census([acct(1, wallet, 5), acct(2, erc1271, 7), acct(3, plain, 11), acct(4, no_call, 13)])
assert r["ecrecover_callers"] == 3
assert r["aa_ecrecover_candidates"]["count"] == 2 and r["aa_ecrecover_candidates"]["native_balance"] == "12", r["aa_ecrecover_candidates"]
print("ok")
