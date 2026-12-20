"""ops/devnet/gen.py and gen-gate-d.py write XDC mainnet's tokenomics by default (docs/ops/devnet.md section 4a):
the total supply, the 0x88 stakes and stake minimums, the epoch reward and checkpoint, V2 tier rewards 0 and no
balance in the other protocol contracts. The expected numbers are read here from the mainnet genesis and fork
table, not typed, and not through ops/devnet/tokenomics.py. The generators run on a temp dir with stand-ins for
`cast` and geth-XDC (no network, no real key)."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TIERS = ("masternodeReward", "protectorReward", "observerReward")
V88 = "0000000000000000000000000000000000000088"
TREASURY = "0x" + "7e" * 20

# `cast` stand-in: deterministic fake addresses and slot hashes (the slot positions do not matter to the
# tokenomics checks); `wallet new` writes a placeholder keystore.
CAST = '''import hashlib, json, os, sys
a = sys.argv[1:]
h = lambda s: hashlib.sha256(s.encode()).hexdigest()
if a[:2] == ["wallet", "new"]:
    json.dump({"crypto": {}}, open(os.path.join(a[2], a[3]), "w"))
    print("Address: 0x" + h(a[2] + a[3])[:40])
elif a[0] == "keccak":
    print("0x" + h(a[1]))
elif a[:2] == ["index", "address"]:
    print("0x" + h(a[2] + a[3]))
else:
    sys.exit("cast stand-in: " + " ".join(a))
'''
# geth-XDC stand-in: `init` succeeds, the console prints a genesis hash and state root.
GETH = '''import sys
if "console" in sys.argv:
    print('"0x' + "ab" * 32 + " 0x" + "cd" * 32 + '"')
'''


def num(v):
    if v is None:
        return 0
    return v if isinstance(v, int) else int(v, 16) if v.startswith("0x") else int(v)


def word(st, n):
    return next((num(v) for k, v in st.items() if num(k) == n), 0)


def mainnet():
    g = json.loads((ROOT / "crates/xone-chainspec/genesis/mainnet.json").read_text())
    t = json.loads((ROOT / "crates/xone-chainspec/generated/forks.json").read_text())
    x = g["config"]["XDPoS"]
    tiers = {c[k] for c in t["networks"]["mainnet"]["xdpos"]["v2"]["allConfigs"].values() for k in TIERS}
    st = g["alloc"][V88]["storage"]
    return {
        "supply": sum(num(a.get("balance")) for a in g["alloc"].values()),
        "holder": max((k for k, a in g["alloc"].items() if "code" not in a),
                      key=lambda k: num(g["alloc"][k].get("balance"))),
        "foundation": x["foudationWalletAddr"], "cap": word(st, 11), "voter": word(st, 12),
        "reward": x["reward"], "checkpoint": x["rewardCheckpoint"], "epoch": x["epoch"], "tiers": tiers,
    }


class Gen(unittest.TestCase):
    m = mainnet()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        bin_ = self.dir / "bin"
        bin_.mkdir()
        for name, body in (("cast", CAST), ("geth", GETH)):
            p = bin_ / name
            p.write_text(f"#!{sys.executable}\n{body}")
            p.chmod(p.stat().st_mode | stat.S_IXUSR)
        self.env = dict(os.environ, PATH=f"{bin_}{os.pathsep}{os.environ.get('PATH', '')}")
        self.geth = str(bin_ / "geth")

    def tearDown(self):
        self.tmp.cleanup()

    def gen(self, script, out, *args):
        return subprocess.run([sys.executable, "-I", str(ROOT / "ops/devnet" / script), str(out), self.geth, *args],
                              capture_output=True, text=True, env=self.env)

    def check(self, g, n, xdpos_rows, epoch=None):
        m = self.m
        alloc = g["alloc"]
        self.assertEqual(sum(num(a.get("balance")) for a in alloc.values()), m["supply"], "total supply")
        st = alloc[V88]["storage"]
        self.assertEqual(word(st, 11), m["cap"], "minCandidateCap")
        self.assertEqual(word(st, 12), m["voter"], "minVoterCap")
        self.assertEqual(num(alloc[V88]["balance"]), n * m["cap"], "0x88 holds the stakes")
        for a in ("68", "89", "90", "99"):
            self.assertEqual(num(alloc[a.rjust(40, "0")].get("balance")), 0, f"0x{a}")
        self.assertEqual(num(alloc[TREASURY[2:]]["balance"]), m["supply"] - n * m["cap"], "treasury")
        for x in xdpos_rows:
            self.assertEqual(x["reward"], m["reward"])
            self.assertEqual(x["rewardCheckpoint"], epoch or m["checkpoint"])
            self.assertEqual(x["epoch"], epoch or m["epoch"])
            v2 = x["v2"]
            for c in list(v2["allConfigs"].values()) + ([v2["config"]] if "config" in v2 else []):
                for k in TIERS:
                    self.assertEqual(c[k], 0, k)
                    self.assertIn(c[k], m["tiers"])

    def test_gen_defaults_to_mainnet(self):
        out = self.dir / "net"
        r = self.gen("gen.py", out, "--treasury", TREASURY)
        self.assertEqual(r.returncode, 0, r.stderr)
        g = json.loads((out / "genesis.json").read_text())
        t = json.loads((out / "forks.json").read_text())
        self.check(g, 1, [g["config"]["XDPoS"], t["networks"]["private"]["xdpos"]])
        self.assertNotIn("tokenomics", t)
        self.assertEqual(json.loads(r.stdout)["tokenomics"], "mainnet")
        self.assertEqual(g["config"]["XDPoS"]["v2"]["switchBlock"], self.m["epoch"])

    def test_gen_short_epoch_is_opt_in_and_flagged(self):
        out = self.dir / "net"
        r = self.gen("gen.py", out, "--treasury", TREASURY, "--short-epoch")
        self.assertEqual(r.returncode, 0, r.stderr)
        g = json.loads((out / "genesis.json").read_text())
        t = json.loads((out / "forks.json").read_text())
        self.check(g, 1, [g["config"]["XDPoS"], t["networks"]["private"]["xdpos"]], epoch=30)
        self.assertTrue(t["tokenomics"].startswith("not mainnet-like"))
        self.assertTrue(json.loads(r.stdout)["tokenomics"].startswith("not mainnet-like"))

    def test_gate_d_defaults_to_mainnet(self):
        for n in (1, 4, 21):
            out = self.dir / f"net{n}"
            r = self.gen("gen-gate-d.py", out, str(n), "--treasury", TREASURY)
            self.assertEqual(r.returncode, 0, r.stderr)
            g = json.loads((out / "genesis.json").read_text())
            self.check(g, n, [g["config"]["XDPoS"]])
            self.assertEqual(json.loads((out / "chain.json").read_text())["tokenomics"], "mainnet")

    def test_gate_d_opt_ins_are_flagged(self):
        out = self.dir / "net"
        r = self.gen("gen-gate-d.py", out, "4", "--treasury", TREASURY, "--short-epoch", "--tier-rewards")
        self.assertEqual(r.returncode, 0, r.stderr)
        g = json.loads((out / "genesis.json").read_text())
        alloc = g["alloc"]
        self.assertEqual(sum(num(a.get("balance")) for a in alloc.values()), self.m["supply"])
        self.assertEqual(g["config"]["XDPoS"]["epoch"], 30)
        self.assertNotEqual(g["config"]["XDPoS"]["v2"]["config"]["masternodeReward"], 0)
        note = json.loads((out / "chain.json").read_text())["tokenomics"]
        self.assertTrue(note.startswith("not mainnet-like") and "--short-epoch" in note and "--tier-rewards" in note)

    def test_treasury_is_required_and_never_mainnets(self):
        for script, extra in (("gen.py", []), ("gen-gate-d.py", ["2"])):
            for t in ([], ["--treasury", "0x" + "00" * 20], ["--treasury", "0x" + self.m["holder"]],
                      ["--treasury", self.m["foundation"]]):
                out = self.dir / "refused"
                r = self.gen(script, out, *extra, *t)
                self.assertNotEqual(r.returncode, 0, f"{script} {t}")
                self.assertFalse(out.exists(), f"{script} {t}: wrote files")


if __name__ == "__main__":
    unittest.main()
