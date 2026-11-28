import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

T = Path(__file__).resolve().parents[2] / "ops/tools"


def load(n, f):
    s = importlib.util.spec_from_file_location(n, T / f)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


em = load("em", "xone-env-migrate.py")
un = load("un", "xone-uninstall.py")

ENV = "# my node\nNETWORK=mainnet\nDATADIR=/data/x\nOLD_NAME=a\nWEIRD=1\n"


class EnvMigrate(unittest.TestCase):
    def test_migrates_once_keeps_comments_reports_unknown(self):
        new, notes, errs = em.migrate(ENV, {"OLD_NAME": "NODENAME"})
        self.assertIn("# my node", new)
        self.assertIn("NETWORK=xdcmainnet", new)
        self.assertIn("NODENAME=a", new)
        self.assertTrue(any("unsupported key WEIRD" in n for n in notes))
        self.assertFalse(errs)
        again, _, _ = em.migrate(new, {"OLD_NAME": "NODENAME"})
        self.assertEqual(again, new)

    def test_consensus_rename_and_duplicates_stop(self):
        _, _, e = em.migrate("OLD=1\n", {"OLD": "CHAINID"})
        self.assertTrue(e)
        _, _, e = em.migrate("DATADIR=a\nDATADIR=b\n")
        self.assertTrue(e)

    def test_apply_backup_and_revert(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "a.env")
            open(f, "w").write(ENV)
            self.assertEqual(em.main([f, "--apply"]), 0)
            self.assertIn("xdcmainnet", open(f).read())
            self.assertEqual(em.main([f, "--apply"]), 0)  # no-op, backup stays the original
            self.assertEqual(open(f + ".premigrate").read(), ENV)
            em.main([f, "--revert"])
            self.assertEqual(open(f).read(), ENV)


class Uninstall(unittest.TestCase):
    def test_keeps_data_and_keys_and_unrelated(self):
        with tempfile.TemporaryDirectory() as d:
            r = Path(d)
            for p in ["usr/bin/xone", "etc/xone/a.env", "var/lib/xone/chain/db", "usr/bin/other", "etc/systemd/system/other.service"]:
                (r / p).parent.mkdir(parents=True, exist_ok=True)
                (r / p).write_text("x")
            (r / "opt/xone").mkdir(parents=True)
            self.assertEqual(un.main(["apply", "--root", d]), 1)  # needs --yes
            self.assertTrue((r / "usr/bin/xone").exists())
            un.main(["apply", "--root", d, "--yes"])
            self.assertFalse((r / "usr/bin/xone").exists() or (r / "opt/xone").exists())
            for p in ["etc/xone/a.env", "var/lib/xone/chain/db", "usr/bin/other", "etc/systemd/system/other.service"]:
                self.assertTrue((r / p).exists(), p)


if __name__ == "__main__":
    unittest.main()
