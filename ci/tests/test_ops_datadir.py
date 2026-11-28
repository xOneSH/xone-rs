import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("xdd", Path(__file__).resolve().parents[2] / "ops/tools/xone-datadir.py")
xdd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xdd)


def mk(r):
    r = Path(r)
    (r / "xone").mkdir(parents=True)
    (r / "xone/head.json").write_text('{"number": 7}')
    (r / "xone/seg0").write_bytes(b"s" * 5000)
    (r / "state").mkdir()
    (r / "state/ckpt-1.json.gz").write_bytes(b"c")
    (r / "nodekey").write_text("ab" * 32)
    (r / "keystore").mkdir()
    (r / "keystore/UTC--x").write_text("{}")
    (r / "node.toml").write_text("x=1")
    return r


class Datadir(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = mk(Path(self.t.name) / "dd")

    def tearDown(self):
        self.t.cleanup()

    def test_resync_moves_only_chain_and_is_recoverable(self):
        chain, custody, _, q = xdd.resync(str(self.d), yes=True)
        self.assertEqual(chain, ["state", "xone"])
        self.assertTrue((self.d / "nodekey").exists() and (self.d / "keystore/UTC--x").exists() and (self.d / "node.toml").exists())
        self.assertFalse((self.d / "xone").exists())
        self.assertEqual((Path(q) / "xone/head.json").read_text(), '{"number": 7}')

    def test_plan_changes_nothing(self):
        xdd.resync(str(self.d))
        self.assertTrue((self.d / "xone/head.json").exists())

    def test_signer_refused(self):
        (self.d / "safety").mkdir()
        (self.d / "safety/record").write_text("9")
        with self.assertRaises(ValueError):
            xdd.resync(str(self.d), yes=True)
        with self.assertRaises(ValueError):
            xdd.backup(str(self.d), str(self.d.parent / "b.tgz"))
        self.assertTrue((self.d / "xone").exists())

    def test_backup_excludes_custody_and_restores_to_new_dir(self):
        arc = str(self.d.parent / "b.tgz")
        xdd.backup(str(self.d), arc)
        new = self.d.parent / "restored"
        r = xdd.rehearse(arc, str(new))
        self.assertEqual(r["head"], {"number": 7})
        self.assertFalse((new / "nodekey").exists() or (new / "keystore").exists() or (new / "node.toml").exists())
        self.assertEqual((self.d / "nodekey").read_text(), "ab" * 32)  # original untouched

    def test_truncated_backup_fails_before_restore(self):
        arc = self.d.parent / "b.tgz"
        xdd.backup(str(self.d), str(arc))
        (self.d.parent / "b.tgz.sha256").unlink()
        data = arc.read_bytes()
        arc.write_bytes(data[: len(data) // 2])
        with self.assertRaises(ValueError):
            xdd.rehearse(str(arc), str(self.d.parent / "r2"))

    def test_digest_mismatch(self):
        arc = self.d.parent / "b.tgz"
        xdd.backup(str(self.d), str(arc))
        (self.d.parent / "b.tgz.sha256").write_text("0" * 64 + "\n")
        with self.assertRaises(ValueError):
            xdd.rehearse(str(arc), str(self.d.parent / "r3"))


if __name__ == "__main__":
    unittest.main()
