#!/usr/bin/env python3
"""Makes the chain of the Gate D rehearsal (docs/ops/gate-d-rehearsal.md): N validators, each with its own throwaway key.

    gen-gate-d.py OUTDIR GETH_BIN [N] --treasury ADDR [--foundation ADDR] [--short-epoch] [--tier-rewards]

OUTDIR gets `v0` .. `v{N-1}` (each: `keystore.json`, `password`, `address`; mode 0600), `genesis.json` and
`chain.json` (addresses in masternode order, genesis hash). The genesis is the pinned devnet genesis (its system
contracts) with a private chain id, 2 s blocks, every fork at a low height in net2040's order, and the N keys as
the V1 masternodes and the only candidates of the 0x88 contract (owner and voter of themselves). Both clients read
the forks from the genesis `config` block (xone: no `--chainspec`).
The genesis has XDC mainnet's tokenomics (`tokenomics.py`): mainnet's supply, held by `--treasury` less the N
stakes in 0x88, mainnet's stake minimums, epoch (900, V2 from block 900), reward and V2 tier rewards (0). The Gate
D rehearsal (`gate-d.sh`) opts in to `--short-epoch` (epoch 30, gap 10, V2 switch at block 30, the same reward per
30-block checkpoint) and `--tier-rewards` (the Reward 2.0 tier row from round 0); either makes the chain not
mainnet-like, and `chain.json` and the output say so.
Nothing here touches a public network or a real key. Needs `cast` (foundry).
"""
import argparse, json, os, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokenomics  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("geth")
ap.add_argument("n", nargs="?", type=int, default=4)
ap.add_argument("--treasury", required=True, help="the account that holds mainnet's supply less the stakes")
ap.add_argument("--foundation", help="the foundation wallet (default: the devnet genesis's)")
ap.add_argument("--short-epoch", action="store_true", help="opt-in: epoch 30, not mainnet-like")
ap.add_argument("--tier-rewards", action="store_true", help="opt-in: the Reward 2.0 tier row, not mainnet-like")
args = ap.parse_args()
out, geth, n = args.out, args.geth, args.n
repo = tokenomics.REPO
m = tokenomics.mainnet(repo)
tokenomics.check(args.treasury, args.foundation, m)
CHAIN_ID = 4747
EPOCH, GAP, SWITCH = (30, 10, 30) if args.short_epoch else (m["epoch"], m["gap"], m["epoch"])
CAP = m["candidate_cap"]
notes = (["--short-epoch pays the epoch reward every 30 blocks"] if args.short_epoch else []) + \
        (["--tier-rewards pays the Reward 2.0 tier rewards"] if args.tier_rewards else [])
TOKENOMICS = ("not mainnet-like (opt-in): " + "; ".join(notes)) if notes else "mainnet"
os.makedirs(out, exist_ok=True)


def run(*a):
    return subprocess.run(a, check=True, capture_output=True, text=True).stdout.strip()


def slot(x):
    return "0x" + x.to_bytes(32, "big").hex()


def word(addr, flag=0):  # an address, with a bool packed after it (`owner, isCandidate`)
    return "0x" + "00" * 11 + f"{flag:02x}" + addr


pw = "throwaway-password"
addrs = []
for i in range(n):
    d = os.path.join(out, f"v{i}")
    os.makedirs(d, exist_ok=True)
    txt = run("cast", "wallet", "new", d, "key", "--unsafe-password", pw)
    a = [l.split()[-1] for l in txt.splitlines() if "Address" in l][0].lower().removeprefix("0x")
    ks = json.load(open(os.path.join(d, "key")))
    ks["address"] = a  # geth indexes a keystore by this field; cast leaves it out
    json.dump(ks, open(os.path.join(d, "keystore.json"), "w"))
    os.remove(os.path.join(d, "key"))
    open(os.path.join(d, "password"), "w").write(pw + "\n")
    open(os.path.join(d, "address"), "w").write("0x" + a + "\n")
    for f in ("keystore.json", "password"):
        os.chmod(os.path.join(d, f), 0o600)
    addrs.append(a)

g = json.load(open(os.path.join(repo, "crates/xone-chainspec/genesis/devnet.json")))
tokenomics.apply(g, n, args.treasury, args.foundation, m)
c = g["config"]
# net2040's fork order (crates/xone-chainspec/generated/forks.json), compressed below block 160
forks = dict(homesteadBlock=1, tip2019Block=1, eip150Block=2, eip155Block=3, eip158Block=3, byzantiumBlock=4,
             constantinopleBlock=4, petersburgBlock=4, istanbulBlock=4, tipSigningBlock=5, tipRandomizeBlock=6,
             tipIncreaseMasternodesBlock=7, denylistBlock=8, tipNoHalvingMNRewardBlock=8, tipXDCXBlock=8,
             tipXDCXLendingBlock=8, tipXDCXCancellationFeeBlock=8, tipTRC21FeeBlock=8, berlinBlock=9, londonBlock=9,
             mergeBlock=9, shanghaiBlock=9, gas50xBlock=12, tipXDCXMinerDisableBlock=12,
             tipXDCXReceiverDisableBlock=13, gas2500xBlock=14, eip1559Block=14, cancunBlock=16,
             dynamicGasLimitBlock=40, pragueBlock=45, osakaBlock=50, amsterdamBlock=55,
             tipUpgradeRewardBlock=150, tipUpgradePenaltyBlock=150, tipEpochHalvingBlock=999999999)
for k in [k for k in c if k.endswith("Block")]:
    del c[k]
c.update(chainId=CHAIN_ID, **forks)
x = c["XDPoS"]
x.update(epoch=EPOCH, rewardCheckpoint=EPOCH, gap=GAP, maxMasternodesV2=108)
row = dict(x["v2"]["config"], timeoutPeriod=10, minePeriod=2, maxProtectorNodes=432, maxObserverNodes=99999,
           minimumMinerBlockPerEpoch=1, limitPenaltyEpoch=2, minimumSigningTx=1,
           expTimeoutConfig={"base": 1.0, "maxExponent": 0})
if args.tier_rewards:
    row.update(masternodeReward=63.4196, protectorReward=50.7357, observerReward=25.3678)
x["v2"].pop("SwitchEpoch", None)
x["v2"].update(switchBlock=SWITCH, switchEpoch=SWITCH // EPOCH, config=row, allConfigs={"0": row})

# geth's validator does not seal while its head is older than its at-tip window (`eth/sync_xdc.go:740-763`, about
# 30 s): a genesis stamped a few seconds ahead of the start lets the in-turn geth seal block 1
g["timestamp"] = hex(int(time.time()) + 10)
order = sorted(addrs)  # the V1 masternode list of the genesis checkpoint, ascending
g["extraData"] = "0x" + "00" * 32 + "".join(order) + "00" * 65
v = g["alloc"]["0000000000000000000000000000000000000088"]["storage"]
v[slot(8)] = v[slot(9)] = slot(len(order))  # candidates.length, candidateCount
first = int(run("cast", "keccak", slot(8)), 16)
for i, a in enumerate(order):
    v[slot(first + i)] = "0x" + "00" * 12 + a
    state = int(run("cast", "index", "address", "0x" + a, "1"), 16)  # validatorsState[a]
    v[slot(state)] = word(a, 1)  # owner = a, isCandidate
    v[slot(state + 1)] = slot(CAP)
    v[run("cast", "index", "address", "0x" + a, str(state + 2))] = slot(CAP)  # its own voter cap
    voters = run("cast", "index", "address", "0x" + a, "2")  # voters[a] = [a]
    v[voters] = slot(1)
    v[run("cast", "keccak", voters)] = "0x" + "00" * 12 + a
json.dump(g, open(os.path.join(out, "genesis.json"), "w"), indent=1)

d = tempfile.mkdtemp()
run(geth, "--datadir", d, "init", os.path.join(out, "genesis.json"))
b = run(geth, "--datadir", d, "--networkid", str(CHAIN_ID), "--nodiscover", "--maxpeers", "0", "--port", "0",
        "--authrpc.port", "0", "--verbosity", "0", "console", "--exec",
        "var b=eth.getBlockByNumber(0); b.hash+' '+b.stateRoot")
shutil.rmtree(d)
hash_, root = b.strip().strip('"').split()
info = {"chainId": CHAIN_ID, "genesis": hash_, "stateRoot": root, "masternodes": ["0x" + a for a in order],
        "keys": {f"v{i}": "0x" + a for i, a in enumerate(addrs)}, "tokenomics": TOKENOMICS}
json.dump(info, open(os.path.join(out, "chain.json"), "w"), indent=1)
print(json.dumps(info))
