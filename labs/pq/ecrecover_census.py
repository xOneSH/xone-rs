#!/usr/bin/env python3
"""Read-only census of contracts that call precompile 0x01 (ecrecover), and of proxies.

Input: the JSONL of `xone db dump --datadir <dir> --nostorage` (code included; run the dump on a datadir the owner names).
Output: one JSON report on stdout or --out. No network access and no node restart: the script only reads a file.
Exit 0: report written. Exit 1: a malformed line (its line number is printed). Exit 3: report written, but
some accounts have a codeHash and no code (`code_missing` > 0), so the census is incomplete.

The same pass also classifies every account by key exposure: a = EOA with nonce > 0 or an EIP-7702 delegation
(key seen on this chain), b = nonce 0, no code, balance > 0 (key not observed on this chain), c = contract.
"Not observed" is never "safe": limits are in docs/pq/threat-model.md section 5.

Staked value in the validator contract 0x88 sits in the code-holding account, so class c has its whole native balance.
When the dump has the storage of 0x88 (a full-state dump without --nostorage; the voters' accounts must be in the same file,
else their value is reported as `not_in_dump`) the report adds `exposure.held_in_0x88`: each voter entry (the candidate owner is a voter too) goes to the
class of the voter address; the candidate cap is never added. Pending refunds (`withdrawsState`) are not read: a known gap.

The same pass reports callers of the BN254 (alt_bn128) precompiles 0x06 ecAdd, 0x07 ecMul and 0x08 ecPairing,
with the native balance each holds: `bn254` in the report, `bn254_*` flags per entry. A caller of 0x08 is a SNARK verifier
candidate. An EIP-1167 proxy whose implementation address is a 0x08 caller in the same dump is counted too. Token value
and EIP-1967 implementations are not read. Read-only like the rest: no transaction, no key, no network.

Contract wallets: `aa_ecrecover_candidates` counts contracts that call 0x01 and also hold a `validateUserOp` (ERC-4337, two
struct layouts) or `isValidSignature` (ERC-1271) selector as a PUSH4 operand, with their native balance. It is a bytecode
co-occurrence hint, not a proof that the call sits inside that function; wallets behind a proxy or a library are missed.

Method and blind spots are in docs/pq/builders.md section 3."""
import argparse, json, pathlib, sys

CALLS = {0xF1, 0xFA}  # CALL, STATICCALL
LOOKBACK = 10  # opcodes before the call that may push the address 0x01
EIP1167 = bytes.fromhex("363d3d373d3d3d363d73")  # minimal proxy prefix
EMPTY_CODE_HASH = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"  # keccak256 of no code
DELEGATION = bytes.fromhex("ef0100")  # EIP-7702 designator prefix, 23 bytes in all
EIP1967_SLOT = bytes.fromhex("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")


def ops(code):
    """Yield (opcode, push data) with PUSH data skipped, so data bytes are never read as opcodes."""
    i = 0
    while i < len(code):
        op = code[i]
        n = op - 0x5F if 0x60 <= op <= 0x7F else 0
        yield op, code[i + 1 : i + 1 + n]
        i += 1 + n


# Validation entry points of a contract wallet, as 4-byte selectors (keccak256 of the signature, checked in the test):
# ERC-4337 `validateUserOp` v0.6 and v0.7/v0.8 struct layouts, and ERC-1271 `isValidSignature(bytes32,bytes)`.
VALIDATION_SELECTORS = {0x3A871CDD: "validateUserOp_v06", 0x19822F7C: "validateUserOp_v07", 0x1626BA7E: "isValidSignature"}


def validation_selectors(code):
    """Names of the validation selectors that appear as a PUSH4 operand (a dispatcher compare). A hint only: the selector
    is in the dispatcher, but this does not show that the `ecrecover` call sits inside that function, and a wallet behind
    a proxy or a library call has the selector or the call in other code."""
    return sorted({VALIDATION_SELECTORS[int.from_bytes(d, "big")] for p, d in ops(code) if p == 0x63 and len(d) == 4 and int.from_bytes(d, "big") in VALIDATION_SELECTORS})


def classify(code):
    seq = list(ops(code))
    ecrecover = False
    for k, (op, _) in enumerate(seq):
        if op in CALLS and any(
            0x60 <= p <= 0x7F and int.from_bytes(d, "big") == 1 for p, d in seq[max(0, k - LOOKBACK) : k]
        ):
            ecrecover = True
            break
    return {
        "ecrecover_call": ecrecover,
        "aa_ecrecover_candidate": ecrecover and bool(validation_selectors(code)),
        "proxy_1167": code.startswith(EIP1167),
        "proxy_1967": EIP1967_SLOT in code,
    }


BN254 = {6: "ecadd", 7: "ecmul", 8: "pairing"}  # precompile address -> name
# between the push of the address and the call, only what builds the gas argument: GAS, PUSH, DUP, SWAP, ADD, SUB
GAS_SETUP = {0x01, 0x03, 0x5A} | set(range(0x60, 0x80)) | set(range(0x80, 0xA0))
DIRECT_WINDOW = 4  # opcodes before the call: `PUSH 8, PUSH 2000, GAS, SUB, STATICCALL` is the longest common shape


def bn254_calls(code):
    """Flags for calls to 0x06, 0x07, 0x08. `bn254_<name>_call` uses the ecrecover rule (a push of the address within
    LOOKBACK opcodes before a CALL or STATICCALL). `bn254_<name>_direct` is the stricter subset: the push is within
    DIRECT_WINDOW opcodes and only gas-building opcodes lie between it and the call, so a 6, 7 or 8 pushed as an offset or
    a length is less likely to count. Both can be false positives, and neither sees an address built at run time."""
    seq = list(ops(code))
    loose, direct = set(), set()
    for k, (op, _) in enumerate(seq):
        if op not in CALLS:
            continue
        for p, d in seq[max(0, k - LOOKBACK) : k]:
            if 0x60 <= p <= 0x7F and int.from_bytes(d, "big") in BN254:
                loose.add(int.from_bytes(d, "big"))
        for p, d in reversed(seq[max(0, k - DIRECT_WINDOW) : k]):
            if p not in GAS_SETUP:
                break
            if 0x60 <= p <= 0x7F and int.from_bytes(d, "big") in BN254:
                direct.add(int.from_bytes(d, "big"))
    out = {}
    for a, name in BN254.items():
        out[f"bn254_{name}_call"] = a in loose
        out[f"bn254_{name}_direct"] = a in direct
    return out


def proxy_1167_target(code):
    """The implementation address of an EIP-1167 minimal proxy, or None."""
    n = len(EIP1167)
    return int.from_bytes(code[n : n + 20], "big") if code.startswith(EIP1167) and len(code) >= n + 20 else None


def exposure_class(nonce, code, balance):
    """a, b, c, "empty" (nonce 0, no code, no balance) or None when the dump lacks what is needed."""
    if code:
        return "a" if code.startswith(DELEGATION) and len(code) == 23 else "c"
    if nonce is None:
        return None
    if nonce > 0:
        return "a"
    return "b" if balance > 0 else "empty"


def keccak256(data):
    """Keccak-256 (the original padding, which hashlib's sha3_256 lacks); stdlib only."""
    rc = [0x1, 0x8082, 0x800000000000808A, 0x8000000080008000, 0x808B, 0x80000001, 0x8000000080008081,
          0x8000000000008009, 0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B, 0x800000000000008B,
          0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800A,
          0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008]
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    m = (1 << 64) - 1
    rl = lambda x, n: ((x << n) | (x >> (64 - n))) & m if n else x
    st = [[0] * 5 for _ in range(5)]
    buf = bytearray(data) + b"\x01"
    buf += b"\x00" * (-len(buf) % 136)
    buf[-1] |= 0x80
    for off in range(0, len(buf), 136):
        for i in range(17):
            st[i % 5][i // 5] ^= int.from_bytes(buf[off + 8 * i : off + 8 * i + 8], "little")
        for r in rc:
            c = [st[x][0] ^ st[x][1] ^ st[x][2] ^ st[x][3] ^ st[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rl(c[(x + 1) % 5], 1) for x in range(5)]
            st = [[st[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rl(st[x][y], rot[x][y])
            st = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) & m for y in range(5)] for x in range(5)]
            st[0][0] ^= r
    return b"".join(st[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


ADDR_0X88 = 0x88
M256 = 1 << 256
# validator_0x88.rs: validatorsState at slot 1 (owner +0, cap +1, voters mapping +2), voters at slot 2, candidates at 8
VALIDATORS_STATE, VOTERS, CANDIDATES = 1, 2, 8


def _w(v):
    return (v % M256).to_bytes(32, "big")


def _map(key, slot):
    return int.from_bytes(keccak256(_w(key) + _w(slot)), "big")


def _arr(slot, i):
    return (int.from_bytes(keccak256(_w(slot)), "big") + i) % M256


class Storage0x88:
    """Slot reader over the `storage` object of a dump line. Keys are slots or, without a preimage, their hashes.
    One mode per dump, not a mix: raw when the candidates length slot (8) is a key, else hashed (the hash of
    slot 8 is also the first candidates element, so a per-slot guess would be ambiguous)."""

    def __init__(self, st):
        self.by = {int(k, 16): int(v, 16) for k, v in st.items()}
        self.hashed = CANDIDATES not in self.by

    def read(self, slot):
        hs = int.from_bytes(keccak256(_w(slot)), "big")
        first, other = (hs, slot) if self.hashed else (slot, hs)
        if first not in self.by and other in self.by:
            raise ValueError("0x88 storage keys mix raw slots and hashed slots; dump with preimages for all or none")
        return self.by.get(first, 0)

    def candidates(self):
        words = [self.read(_arr(CANDIDATES, i)) for i in range(self.read(CANDIDATES))]
        return [w % (1 << 160) for w in words if w]

    def voter_entries(self):
        """{(candidate, voter): amount}; a voter listed twice for a candidate is read once."""
        out = {}
        for cand in self.candidates():
            n_slot = _map(cand, VOTERS)
            seen = {self.read(_arr(n_slot, i)) % (1 << 160) for i in range(self.read(n_slot))}
            base = _map(cand, VALIDATORS_STATE) + 2
            for v in seen:
                out[(cand, v)] = self.read(_map(v, base))
        return out


def ids_of(addr):
    """The two ways a dump line can name an account: its address, or its key (keccak of the address) without a preimage."""
    return addr, ("key", int.from_bytes(keccak256(addr.to_bytes(20, "big")), "big"))


def id_of_line(a):
    if a.get("address"):
        return int(a["address"], 16)
    return ("key", int(a["key"], 16)) if a.get("key") else None


def to_int(v):
    return None if v is None else int(v, 0) if isinstance(v, str) else int(v)


def classes_of(lines, wanted):
    """Second pass: {voter address: class} for the addresses in `wanted`. A voter with no account line is 'not_in_dump'
    (a partial dump says nothing about it; a complete dump has no such voter unless the account is gone)."""
    want = {}
    for addr in wanted:
        for i in ids_of(addr):
            want[i] = addr
    got = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        a = json.loads(line)
        if not isinstance(a, dict) or "balance" not in a:
            continue
        i = id_of_line(a)
        if i in want:
            c = a.get("code")
            raw = bytes.fromhex(c[2:] if c.startswith("0x") else c) if c else b""
            got[want[i]] = exposure_class(to_int(a.get("nonce")), raw, to_int(a["balance"]))
    return {addr: got.get(addr, "not_in_dump") for addr in wanted}


def held_88(st, balance, again, reopen):
    """Value held in 0x88 per class of the voter address, or the reason it was not measured."""
    if st is None:
        return {"read": False, "reason": "no 0x88 account with storage in the dump (--nostorage, or 0x88 absent)"}
    entries = st.voter_entries()
    src = again if again is not None else reopen() if reopen else None
    if src is None:
        return {"read": False, "reason": "dump was a one-shot iterator and no reopen function was given"}
    cls = classes_of(src, {v for _, v in entries})
    per = {k: 0 for k in ("a", "b", "c", "empty", "unclassified", "not_in_dump")}
    for (_, v), amt in entries.items():
        per[cls[v] if cls[v] in per else "unclassified"] += amt
    total = sum(per.values())
    return {
        "read": True,
        "storage_slots_read": len(st.by),
        "candidates": len(st.candidates()),
        "voter_entries": len(entries),
        "per_class": {k: str(v) for k, v in per.items()},
        "voter_entries_total": str(total),
        "native_balance_0x88": str(balance),
        "difference": str(balance - total),
        "difference_note": "native balance minus voter entries; pending refunds (withdrawsState) are not read, "
        "and genesis caps can differ from the voter entries",
        "withdrawsState": "not read: known gap",
        "candidate_cap": "never added: it duplicates the voter entries",
    }


def bn254_summary(rows):
    """Counts and native balance of the BN254 callers in `rows`, and of EIP-1167 proxies of a 0x08 caller."""
    bal = lambda rs: str(sum(int(r["balance"]) for r in rs if r["balance"].isdigit()))
    per = {}
    for name in BN254.values():
        loose = [r for r in rows if r[f"bn254_{name}_call"]]
        direct = [r for r in rows if r[f"bn254_{name}_direct"]]
        per[name] = {
            "callers": len(loose), "native_balance": bal(loose),
            "direct_callers": len(direct), "native_balance_direct": bal(direct),
        }
    holding = [r for r in rows if r["bn254_pairing_call"] and r["balance"].isdigit() and int(r["balance"]) > 0]
    via = [r for r in rows if r.get("bn254_pairing_via_1167")]
    return {
        "precompiles": {f"0x{a:02x}": per[n] for a, n in BN254.items()},
        "any_caller": sum(any(r[f"bn254_{n}_call"] for n in BN254.values()) for r in rows),
        "pairing_callers_holding_value": len(holding),
        "proxies_1167_of_pairing_callers": {"count": len(via), "native_balance": bal(via)},
        "proxies_1967": sum(r["proxy_1967"] for r in rows),
        "proxies_1967_note": "implementation is in storage and is not resolved: scan it as its own entry",
        "token_value": "not read: native balance only; token balances need the token list and storage",
        "wording": "a 0x08 caller is a verifier candidate, not a finding: review each entry; the balance is what the "
        "contract holds, not what a forged proof could release",
    }


def census(lines, top=10, reopen=None):
    """`lines` is a list or an iterator. The 0x88 voter join needs a second pass: a list is read again, an iterator needs `reopen` (a function returning a new iterator)."""
    cache, rows, missing, total, with_code = {}, [], [], 0, 0
    v88, bal88 = None, None
    classes = {k: {"count": 0, "balance": 0, "top": []} for k in "abc"}
    other = {"empty": 0, "unclassified": 0}
    pairing_ids = {}  # id of an account that calls 0x08 -> its balance, for the proxy join
    proxy_impl = []  # (row, implementation address) of each EIP-1167 proxy
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            a = json.loads(line)
            if not isinstance(a, dict):
                raise ValueError("not a JSON object")
            if "balance" not in a:  # the {"root": ...} header line
                continue
            total += 1
            c, h = a.get("code"), a.get("codeHash")
            ident = {"address": a.get("address"), "key": a.get("key"), "codeHash": h, "balance": str(to_int(a["balance"]))}
            raw = bytes.fromhex(c[2:] if c.startswith("0x") else c) if c else b""
            bal = to_int(a["balance"])
            if a.get("storage") and id_of_line(a) in ids_of(ADDR_0X88):
                v88, bal88 = Storage0x88(a["storage"]), bal
            cls = exposure_class(to_int(a.get("nonce")), raw, bal)
            if cls in classes:
                classes[cls]["count"] += 1
                classes[cls]["balance"] += bal
                classes[cls]["top"].append({**ident, "nonce": to_int(a.get("nonce"))})
            else:
                other["empty" if cls == "empty" else "unclassified"] += 1
            if not c or c == "0x":
                if h and str(h).lower() != EMPTY_CODE_HASH:  # code expected but not in the dump
                    missing.append(ident)
                continue
            with_code += 1
            k = h or c
            if k not in cache:
                code_b = bytes.fromhex(c[2:] if c.startswith("0x") else c)
                cache[k] = {**classify(code_b), **bn254_calls(code_b), "_impl": proxy_1167_target(code_b)}
        except (ValueError, TypeError, AttributeError) as e:
            raise ValueError(f"line {n}: {e}") from e
        flags = {f: v for f, v in cache[k].items() if f != "_impl"}
        if flags["bn254_pairing_call"] and id_of_line(a) is not None:
            pairing_ids[id_of_line(a)] = bal
        if any(flags.values()):
            rows.append({**ident, **flags})
            if cache[k]["_impl"] is not None:
                proxy_impl.append((rows[-1], cache[k]["_impl"]))
    for row, impl in proxy_impl:
        row["bn254_pairing_via_1167"] = any(i in pairing_ids for i in ids_of(impl))
    rows.sort(key=lambda r: (-int(r["balance"]) if r["balance"].isdigit() else 0, str(r["address"] or r["key"])))
    return {
        "accounts": total,
        "contracts": with_code,
        "code_missing": len(missing),
        "ecrecover_callers": sum(r["ecrecover_call"] for r in rows),
        "aa_ecrecover_candidates": {
            "count": sum(r["aa_ecrecover_candidate"] for r in rows),
            "native_balance": str(sum(int(r["balance"]) for r in rows if r["aa_ecrecover_candidate"] and r["balance"].isdigit())),
            "wording": "contracts with an ecrecover call and a validateUserOp or isValidSignature selector in the same code; a hint, not proof of a wallet",
        },
        "proxies": sum(r["proxy_1167"] or r["proxy_1967"] for r in rows),
        "native_balance_ecrecover_callers": str(sum(int(r["balance"]) for r in rows if r["ecrecover_call"] and r["balance"].isdigit())),
        "bn254": bn254_summary(rows),
        "exposure": {
            **{
                k: {
                    "count": v["count"],
                    "native_balance": str(v["balance"]),
                    "top": sorted(v["top"], key=lambda r: (-int(r["balance"]), str(r["address"] or r["key"])))[:top],
                }
                for k, v in classes.items()
            },
            **other,
            "held_in_0x88": held_88(v88, bal88, lines if isinstance(lines, (list, tuple)) else None, reopen),
            "wording": "class b is 'not observed on this chain', not 'safe'; native balance only",
        },
        "entries": rows,
        "missing_code_entries": missing,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("dump", help="JSONL from `xone db dump --nostorage` (with code)")
    p.add_argument("--out")
    p.add_argument("--top", type=int, default=10, help="top-N addresses per exposure class")
    a = p.parse_args()
    try:
        with open(a.dump, encoding="utf-8") as f:
            report = census(f, a.top, reopen=lambda: open(a.dump, encoding="utf-8"))  # second pass only for 0x88
    except (OSError, UnicodeDecodeError, ValueError) as e:
        sys.exit(f"ecrecover_census: {a.dump}: {e}")
    text = json.dumps(report, indent=2) + "\n"
    if a.out:
        pathlib.Path(a.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if report["code_missing"]:
        print(
            f"ecrecover_census: {report['code_missing']} account(s) have a codeHash but no code in the dump"
            " (a --nocode dump or a missing bytecode record); the census is incomplete",
            file=sys.stderr,
        )
        sys.exit(3)
