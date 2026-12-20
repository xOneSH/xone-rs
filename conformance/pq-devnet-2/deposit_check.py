#!/usr/bin/env python3
"""Config intake: the CL DEPOSIT_CHAIN_ID must equal the EL genesis config.chainId.

  deposit_check.py <genesis.json> <config.yaml>

ERC-8517 keys use the path m/5326/3600/<chain_id>/<role>/<i> with chain_id = DEPOSIT_CHAIN_ID, so a
config whose two values differ gives keys that do not work if an operator takes the EL chain id.
Prints "verified (deposit chain id) <value>" and exits 0 when equal; prints "MISMATCH deposit chain id ..."
naming both values and exits 1 when they differ or one cannot be read.
"""
import json
import re
import sys


def deposit_chain_id(yaml_text):
    m = re.search(r"^DEPOSIT_CHAIN_ID:\s*['\"]?(\d+)['\"]?\s*(?:#.*)?$", yaml_text, re.M)
    return m.group(1) if m else None


def el_chain_id(genesis_text):
    v = json.loads(genesis_text).get("config", {}).get("chainId")
    return None if v is None else str(v)


def check(genesis_text, yaml_text):
    """Return (ok, message)."""
    el, dep = el_chain_id(genesis_text), deposit_chain_id(yaml_text)
    if el is None or dep is None:
        return False, "MISMATCH deposit chain id: unreadable (EL chainId %s, DEPOSIT_CHAIN_ID %s)" % (el, dep)
    if el != dep:
        return False, "MISMATCH deposit chain id: DEPOSIT_CHAIN_ID %s != EL chainId %s (use DEPOSIT_CHAIN_ID in pq-keys --chain-id)" % (dep, el)
    return True, "verified (deposit chain id) %s" % dep


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    ok, msg = check(open(sys.argv[1]).read(), open(sys.argv[2]).read())
    print(msg)
    sys.exit(0 if ok else 1)
