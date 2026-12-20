"""labs/pq/profile-smoke/profile-smoke.py --dry-run: needs no binary, never prints the ethstats secret."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "labs/pq/profile-smoke/profile-smoke.py"


def left_out_of_this_tree():
    """True when the harness is absent because ci/public-snapshot-exclude.txt lists its directory (the public tree).
    Absent and not listed: False, so the tests run and fail, never skip."""
    if SCRIPT.exists():
        return False
    listed = (ROOT / "ci/public-snapshot-exclude.txt").read_text().splitlines()
    return any(l.strip().rstrip("/") == "labs/pq/profile-smoke" for l in listed)
SECRET = "s3cr3tvalue99@stats.example.invalid:443"


def run(*extra, env=None, pair="leanxmss", chain="6123"):
    e = {k: v for k, v in os.environ.items() if k != "XONE_ETHSTATS_URL"}
    e.update(env or {})
    return subprocess.run([sys.executable, str(SCRIPT), "--xone", "/no/such/xone", "--pair", pair, "--chain-id", chain,
                           "--keys", "/no/keys", "--workdir", "/no/work", *extra], capture_output=True, text=True, env=e)


def load():
    import importlib.util
    s = importlib.util.spec_from_file_location("ps", SCRIPT)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


@unittest.skipIf(left_out_of_this_tree(), "labs/pq/profile-smoke is not in this tree: the public tree leaves it out (ci/public-snapshot-exclude.txt)")
class ProfileSmoke(unittest.TestCase):
    def test_dry_run_masks_the_secret_and_every_node_has_ethstats(self):
        for pair in ("leanxmss", "leanxmss160", "mldsa65", "falcon512", "falcon1024"):
            r = run("--dry-run", env={"XONE_ETHSTATS_URL": SECRET}, pair=pair)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = r.stdout + r.stderr
            for part in ("s3cr3tvalue99", SECRET):
                self.assertNotIn(part, text)
            starts = [l for l in r.stdout.splitlines() if l.startswith("START v")]
            self.assertEqual(len(starts), 5)
            for l in starts:
                self.assertIn("--ethstats ***", l)
                self.assertIn("--nodiscover", l)
                self.assertIn("--p2p.addr 127.0.0.1", l)
            self.assertIn("xone-rs-pqlab-%s-6123-v3" % pair, r.stdout)
            self.assertIn("api/v1/nodes?chainId=6123", r.stdout)
            self.assertIn("/no/such/xone pq profile-leaf-audit --genesis /no/work/net/genesis.json", r.stdout)

    def test_no_secret_reports_to_skynet_without_one(self):
        # SkyNet takes nodes without a secret (owner, 13 Dec): unset means the public ingest, no secret
        r = run("--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        m = load()
        os.environ.pop("XONE_ETHSTATS_URL", None)
        stats = m.ethstats_env(False)
        self.assertEqual(stats, "@" + m.STATS_HOST)
        out = m.Out(stats)
        self.assertEqual((out.bad, out.secret_only), ([], []))
        self.assertEqual(out.scrub("wss://" + m.STATS_HOST), "wss://" + m.STATS_HOST)

    def test_a_malformed_url_is_refused(self):
        r = run(env={"XONE_ETHSTATS_URL": "no-port-here"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("XONE_ETHSTATS_URL", r.stderr)

    def test_builtin_chain_ids_are_refused(self):
        for cid in ("50", "51", "5051", "5052", "2040"):
            r = run("--dry-run", env={"XONE_ETHSTATS_URL": SECRET}, chain=cid)
            self.assertNotEqual(r.returncode, 0, cid)
            self.assertNotIn("s3cr3tvalue99", r.stdout + r.stderr)

    def test_keccak_empty_vector(self):
        m = load()
        self.assertEqual(m.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


if __name__ == "__main__":
    unittest.main()
