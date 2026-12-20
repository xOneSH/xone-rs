import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_receipts", ROOT / "conformance/receipts/check-receipts.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
MAN = ROOT / "conformance/receipts/manifest.json"


def good():
    man = json.loads(MAN.read_text())
    h = {s: {"block": "0xb", "state": "0xs", "receipts": "0xr"} for s in ("el_a", "el_b")}
    case = {"status": "pass", "fixture_id": "f1", "included_block": 5, "effect_checked": True, "hashes": h}
    cases = {c: copy.deepcopy(case) for c in man["required_cases"]}
    cases["precompile_call"]["reference_match"] = True
    cases["rejection_control"] = {"status": "pass", "fixture_id": "f2", "rejected_on": ["el_a", "el_b"]}
    return {
        "profile": man["profile"], "fork": man["fork"], "genesis_digest": man["genesis_digest"],
        "images": man["images"], "cases": cases, "restart_acked": True,
        "finalized": {"block": 9, "optimistic": False, "pairs": {"pair_a": "0xf", "pair_b": "0xf"}},
    }


class T(unittest.TestCase):
    def run_check(self, rec):
        with tempfile.TemporaryDirectory() as d:
            if rec is not None:
                (Path(d) / "receipt.json").write_text(json.dumps(rec))
            return mod.check(d, MAN)

    def test_good(self):
        self.assertEqual(self.run_check(good()), [])

    def test_missing_file(self):
        self.assertTrue(self.run_check(None))

    def test_missing_case(self):
        r = good(); del r["cases"]["blob_tx"]
        self.assertIn("blob_tx: no receipt", self.run_check(r))

    def test_timeout_fails(self):
        r = good(); r["cases"]["eip7702_tx"]["status"] = "timeout"
        self.assertIn("eip7702_tx: status timeout", self.run_check(r))

    def test_hash_disagree(self):
        r = good(); r["cases"]["blob_tx"]["hashes"]["el_b"]["state"] = "0xother"
        self.assertTrue(any("state hash" in e for e in self.run_check(r)))

    def test_optimistic_and_no_restart(self):
        r = good(); r["finalized"]["optimistic"] = True; r["restart_acked"] = False
        self.assertEqual(len(self.run_check(r)), 2)

    def test_image_mismatch(self):
        r = good(); r["images"]["el_a"] = "x:latest"
        self.assertTrue(any("el_a" in e for e in self.run_check(r)))


if __name__ == "__main__":
    unittest.main()
