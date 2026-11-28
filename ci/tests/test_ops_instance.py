import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("xi", Path(__file__).resolve().parents[2] / "ops/tools/xone-instance.py")
xi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xi)


class Instance(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        os.environ["XONE_HOME"] = self.d.name
        self.data = Path(self.d.name) / "chain"
        self.data.mkdir()

    def tearDown(self):
        self.d.cleanup()

    def test_two_apothem_instances_and_collisions(self):
        xi.add("a", network="apothem", datadir="/d/a")
        xi.add("b", network="apothem", datadir="/d/b")
        with self.assertRaises(ValueError):
            xi.add("c", network="apothem", datadir="/d/a")
        self.assertEqual(xi.load()["instances"]["a"]["service"], "xone@a")

    def test_signing_material_refused(self):
        with self.assertRaises(ValueError):
            xi.add("a", network="apothem", datadir="/d/a", signer_key="0x1")

    def test_rm_keeps_data(self):
        xi.add("a", network="apothem", datadir=str(self.data))
        xi.remove("a")
        self.assertTrue(self.data.is_dir())
        self.assertEqual(xi.load()["instances"], {})

    def test_lock_excludes_and_other_instance_is_free(self):
        xi.acquire("a", "setup")
        with self.assertRaises(RuntimeError):
            xi.acquire("a", "uninstall")
        xi.acquire("b", "setup")
        xi.release("a")
        xi.acquire("a", "setup")

    def test_stale_lock_is_diagnosed_not_removed(self):
        os.makedirs(os.path.dirname(xi.lock_path("a")))
        import socket
        Path(xi.lock_path("a")).write_text(json.dumps({"pid": 2 ** 22 + 7, "host": socket.gethostname(), "op": "x"}))
        with self.assertRaisesRegex(RuntimeError, "stale"):
            xi.acquire("a", "setup")
        self.assertTrue(os.path.exists(xi.lock_path("a")))

    def test_run_records_failure_and_no_args(self):
        xi.add("a", network="apothem", datadir="/d/a")
        self.assertEqual(xi.run("a", "switch", ["sh", "-c", "exit 3", "SECRETARG"]), 3)
        self.assertEqual(xi.run("a", "setup", ["true"]), 0)
        text = (Path(self.d.name) / "history/a.jsonl").read_text()
        self.assertNotIn("SECRETARG", text)
        recs = [json.loads(l) for l in text.splitlines()]
        self.assertEqual([r["outcome"] for r in recs], ["failed rc=3", "ok"])
        self.assertFalse(os.path.exists(xi.lock_path("a")))


if __name__ == "__main__":
    unittest.main()
