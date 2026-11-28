#!/usr/bin/env python3
"""The fixed transaction set of ci/extractor-compat.sh (#2584). Usage: <rpc-url>

Sends from the dev chain's funded test key, one block apart: a value transfer, an ERC-20 style
contract (create, then a call that writes storage and logs Transfer), a create that
self-destructs in its constructor, and a call that reverts. Prints the block of each transaction (one each).
Needs eth-account (pip install eth-account).
"""
import json, sys, time, urllib.request
from eth_account import Account
from eth_utils import to_checksum_address

URL = sys.argv[1]
# public test key of the test-junk mnemonic, which --dev funds (not a secret)
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ACC = Account.from_key(KEY)
TRANSFER = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(URL, body, {"content-type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=10))
    if "error" in out:
        raise SystemExit(f"{method}: {out['error']}")
    return out["result"]


def initcode(runtime: str) -> str:
    # PUSH1 len, DUP1, PUSH1 offset(11), PUSH1 0, CODECOPY, PUSH1 0, RETURN, then runtime
    n = len(runtime) // 2
    head = f"60{n:02x}80600b6000396000f3"
    assert len(head) == 22
    return head + runtime


# token runtime, assembled by hand:
#   PUSH1 0x24 CALLDATALOAD            amount
#   DUP1 CALLER SSTORE                 storage[caller] = amount
#   PUSH1 0 MSTORE                     mem[0..32] = amount
#   PUSH1 0x04 CALLDATALOAD            to
#   CALLER                             from
#   PUSH32 Transfer                    topic0
#   PUSH1 0x20 PUSH1 0                 size, offset
#   LOG3 STOP
TOKEN_RUNTIME = ("602435" "8033" "55" "600052" "600435" "33" "7f" + TRANSFER + "6020" "6000" "a3" "00")
REVERT_RUNTIME = "60006000fd"
SELFDESTRUCT_INIT = "33ff"


def send(tx):
    nonce = int(rpc("eth_getTransactionCount", [ACC.address, "pending"]), 16)
    base = {"chainId": CHAIN, "nonce": nonce, "gasPrice": PRICE, "gas": 300_000, "value": 0, "data": "0x"}
    base.update(tx)
    raw = Account.sign_transaction(base, KEY).raw_transaction
    h = rpc("eth_sendRawTransaction", ["0x" + raw.hex()])
    for _ in range(60):
        r = rpc("eth_getTransactionReceipt", [h])
        if r:
            return r
        time.sleep(0.5)
    raise SystemExit(f"no receipt for {h}")


CHAIN = int(rpc("eth_chainId", []), 16)
PRICE = int(rpc("eth_gasPrice", []), 16) * 2
receipts = []
receipts.append(send({"to": "0x000000000000000000000000000000000000dEaD", "value": 10**18, "gas": 21_000}))
tok = send({"to": None, "data": "0x" + initcode(TOKEN_RUNTIME)})
token = to_checksum_address(tok["contractAddress"])
receipts.append(tok)
to = "000000000000000000000000000000000000000000000000000000000000beef"
amount = f"{1000:064x}"
receipts.append(send({"to": token, "data": "0xa9059cbb" + to + amount}))
receipts.append(send({"to": None, "data": "0x" + SELFDESTRUCT_INIT}))
rev = send({"to": None, "data": "0x" + initcode(REVERT_RUNTIME)})
receipts.append(rev)
receipts.append(send({"to": to_checksum_address(rev["contractAddress"]), "data": "0x"}))
status = [int(r["status"], 16) for r in receipts]
assert status == [1, 1, 1, 1, 1, 0], status
blocks = [int(r["blockNumber"], 16) for r in receipts]
print(" ".join(map(str, blocks)))
