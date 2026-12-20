"""The Hive genesis mapper: alloc storage pass-through and timestamp fork activation."""
import os
import json
from pathlib import Path
import subprocess
import unittest

MAPPER = Path(__file__).resolve().parents[2] / "conformance/hive/xoners/mapper.py"


class HiveMapper(unittest.TestCase):
    def test_short_storage_keys_pass_through(self):
        g = {"config": {"chainId": 1}, "alloc": {"0x01": {"storage": {"0x22": "0x1"}}}}
        out = subprocess.run(["python3", "-I", str(MAPPER)], input=json.dumps(g), capture_output=True, text=True, check=True)
        st = json.loads(out.stdout)["alloc"]["0x01"]["storage"]
        self.assertEqual(st, {"0x22": "0x1"})

    def test_a_fork_after_genesis_activates_by_timestamp_without_a_chain_file(self):
        # A transition fixture (CancunToPragueAtTime15k) passes the fork time only in the Hive
        # environment, and the Engine API simulators give no /chain.rlp to map it to a block.
        g = {"config": {"chainId": 1}, "timestamp": "0x0", "alloc": {}}
        env = {k: v for k, v in os.environ.items() if not k.startswith("HIVE_") and k != "CHAIN_RLP"}
        env.update(HIVE_SHANGHAI_TIMESTAMP="0", HIVE_CANCUN_TIMESTAMP="0", HIVE_PRAGUE_TIMESTAMP="15000")
        out = subprocess.run(["python3", "-I", str(MAPPER)], input=json.dumps(g), capture_output=True, text=True, check=True, env=env)
        cfg = json.loads(out.stdout)["config"]
        self.assertEqual((cfg["shanghaiBlock"], cfg["cancunBlock"]), (0, 0))
        self.assertEqual(cfg.get("pragueTime"), 15000)
        self.assertNotIn("pragueBlock", cfg)


if __name__ == "__main__":
    unittest.main()
