"""A geth dump may give a balance as 0x-hex; the census must treat it as the same integer."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ecrecover_census import census

code = "0x6000"  # PUSH1 0, a tiny contract
dec = census([json.dumps({"address": "0x01", "balance": "255", "nonce": 0, "code": code, "codeHash": "0xaa"})])
hexd = census([json.dumps({"address": "0x01", "balance": "0xff", "nonce": 0, "code": code, "codeHash": "0xaa"})])
assert json.dumps(dec, sort_keys=True) == json.dumps(hexd, sort_keys=True), (dec, hexd)
print("ok")
