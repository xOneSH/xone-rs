"""The Hive genesis mapper leaves short alloc storage keys and values to the loader (#1974)."""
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


if __name__ == "__main__":
    unittest.main()
