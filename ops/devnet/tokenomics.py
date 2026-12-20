"""XDC mainnet tokenomics for the devnet generators (gen.py, gen-gate-d.py), as `xone network init` applies them
(`crates/xone-node/src/dev.rs`, `Supply`).

Every number is read from the repo, never typed: the total supply (the sum of the genesis `alloc`), the supply
holder and the 0x88 stake minimums (`minCandidateCap` slot 11, `minVoterCap` slot 12) from
`crates/xone-chainspec/genesis/mainnet.json`, and the epoch, gap, reward, reward checkpoint, foundation wallet and
V2 tier rewards (newest mainnet V2 config) from the mainnet row of `crates/xone-chainspec/generated/forks.json`.
"""
import json
import os

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
V88 = "0000000000000000000000000000000000000088"
TIERS = ("masternodeReward", "protectorReward", "observerReward")


def num(v):
    """A genesis number: 0x hex or decimal string, or an int; absent is 0."""
    if v is None:
        return 0
    if isinstance(v, int):
        return v
    return int(v, 16) if v.startswith("0x") else int(v)


def slot(n):
    return "0x" + n.to_bytes(32, "big").hex()


def storage_word(st, n):
    for k, v in st.items():
        if num(k) == n:
            return num(v)
    return 0


def addr(a):
    """`0x` or `xdc` address -> 40 lower-case hex digits."""
    a = a.strip().lower()
    a = a[3:] if a.startswith("xdc") else a.removeprefix("0x")
    if len(a) != 40 or any(c not in "0123456789abcdef" for c in a):
        raise SystemExit(f"{a!r}: not an address")
    return a


def mainnet(repo=REPO):
    g = json.load(open(os.path.join(repo, "crates/xone-chainspec/genesis/mainnet.json")))
    t = json.load(open(os.path.join(repo, "crates/xone-chainspec/generated/forks.json")))
    alloc = g["alloc"]
    x = t["networks"]["mainnet"]["xdpos"]
    rows = x["v2"]["allConfigs"]
    newest = rows[max(rows, key=int)]
    st = alloc[V88]["storage"]
    return {
        "supply": sum(num(a.get("balance")) for a in alloc.values()),
        "holder": max((k for k, a in alloc.items() if "code" not in a), key=lambda k: num(alloc[k].get("balance"))),
        "foundation": addr(x["foudationWalletAddr"]),
        "candidate_cap": storage_word(st, 11),
        "voter_cap": storage_word(st, 12),
        "epoch": x["epoch"],
        "gap": x["gap"],
        "reward": x["reward"],
        "reward_checkpoint": x["rewardCheckpoint"],
        "tiers": {k: newest[k] for k in TIERS},
    }


def set_rewards(xdpos, m, tiers=None):
    """Mainnet's `reward` and the tier rewards (`tiers`, default mainnet's) in an XDPoS section: the genesis
    `config.XDPoS` or a fork table's `xdpos`, every V2 config."""
    xdpos["reward"] = m["reward"]
    v2 = xdpos.get("v2", {})
    for c in list(v2.get("allConfigs", {}).values()) + ([v2["config"]] if "config" in v2 else []):
        c.update(tiers or m["tiers"])


def apply(g, candidates, treasury, foundation=None, m=None):
    """The genesis `g` (the devnet genesis) with mainnet's balances: the devnet's funded accounts dropped, every
    protocol contract at 0 except 0x88, which holds `candidates` x the minimum stake, mainnet's stake minimums in
    0x88 slots 11 and 12, the foundation wallet, and `treasury` holding the rest of mainnet's supply. Mainnet's
    reward and tier rewards via `set_rewards`. Returns `m`."""
    m = m or mainnet()
    t = check(treasury, foundation, m)
    alloc = g["alloc"]
    for k in list(alloc):
        if "code" in alloc[k]:
            alloc[k]["balance"] = "0x0"
        elif num(alloc[k].get("balance")):
            del alloc[k]  # a devnet test account
    if t in alloc:
        raise SystemExit(f"--treasury {treasury}: a protocol contract of the genesis")
    alloc[V88]["balance"] = hex(candidates * m["candidate_cap"])
    st = alloc[V88]["storage"]
    for k in [k for k in st if num(k) in (11, 12)]:
        del st[k]
    st[slot(11)], st[slot(12)] = slot(m["candidate_cap"]), slot(m["voter_cap"])
    alloc[t] = {"balance": hex(m["supply"] - sum(num(a.get("balance")) for a in alloc.values()))}
    x = g["config"]["XDPoS"]
    if foundation is not None:
        x["foudationWalletAddr"] = "0x" + addr(foundation)
    set_rewards(x, m)
    return m


def check(treasury, foundation, m):
    """Refuses a zero, mainnet holder or mainnet foundation treasury and a zero foundation, before anything is
    written. Returns the treasury as 40 hex digits."""
    t = addr(treasury)
    if int(t, 16) == 0 or t in (m["holder"], m["foundation"]):
        raise SystemExit(f"--treasury {treasury}: the zero address or XDC mainnet's supply holder or foundation wallet")
    if foundation is not None and int(addr(foundation), 16) == 0:
        raise SystemExit("--foundation: the zero address")
    return t
