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


vr = load("vr", "xone-validator-readiness.py")
ad = load("ad", "xone-adopt.py")
mo = load("mo", "xone-monitoring.py")


class Readiness(unittest.TestCase):
    def test_follower_is_never_called_validator(self):
        self.assertEqual(vr.verdict(51, False, False, False, False)[0], "follower")
        self.assertEqual(vr.verdict(51, True, True, True, True)[0], "follower")

    def test_unavailable_and_production_are_explicit(self):
        v, n = vr.verdict(None, None, True, True, None)
        self.assertEqual(v, "follower")
        self.assertTrue(any("unavailable" in x for x in n))
        self.assertTrue(any("unsupported" in x for x in vr.verdict(50, False, True, True, True)[1]))
        self.assertEqual(vr.verdict(50, False, True, True, True)[0], "follower")

    def test_only_full_pass_is_candidate_and_says_it_cannot_enable(self):
        v, n = vr.verdict(51, False, True, True, True)
        self.assertEqual(v, "candidate")
        self.assertIn("cannot enable", n[0])

    def test_unreachable_rpc_is_unavailable_not_error(self):
        self.assertIsNone(vr.rpc("http://127.0.0.1:9/", "eth_chainId"))


class Adopt(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        os.environ["XONE_HOME"] = self.t.name + "/home"
        self.d = Path(self.t.name, "dd")
        self.d.mkdir()
        (self.d / "xone-chain.json").write_text("{}")
        (self.d / "nodekey").write_text("k")
        self.xi = ad.inst()
        os.mkdir(self.t.name + "/noproc")

    def tearDown(self):
        self.t.cleanup()

    def test_adopts_without_touching_data(self):
        p = ad.plan(str(self.d), "a", "apothem", "xone@a", self.xi, proc=self.t.name + "/noproc")
        self.xi.add(p["name"], network=p["network"], datadir=p["datadir"], service=p["service"])
        self.assertEqual((self.d / "nodekey").read_text(), "k")
        with self.assertRaisesRegex(ValueError, "owned by"):
            ad.plan(str(self.d), "b", "apothem", "xone@b", self.xi, proc=self.t.name + "/noproc")

    def test_refuses_foreign_dir_and_running_process(self):
        with self.assertRaises(ValueError):
            ad.plan(self.t.name, "a", "apothem", "xone@a", self.xi, proc=self.t.name + "/noproc")
        pr = Path(self.t.name, "proc/123")
        pr.mkdir(parents=True)
        (pr / "cmdline").write_bytes(b"xone\0--datadir\0" + str(self.d.resolve()).encode() + b"\0")
        with self.assertRaisesRegex(ValueError, "running process"):
            ad.plan(str(self.d), "a", "apothem", "xone@a", self.xi, proc=self.t.name + "/proc")


class Monitoring(unittest.TestCase):
    def test_disable_keeps_volumes_and_node(self):
        notes, cmd = mo.plan("disable")
        self.assertEqual(cmd[-1], "stop")
        self.assertNotIn("-v", cmd)
        self.assertNotIn("down", cmd)
        self.assertNotIn("xone@", " ".join(cmd))

    def test_enable_shows_ports_and_budget_first(self):
        notes, cmd = mo.plan("enable")
        self.assertIn("127.0.0.1:9090", notes[0])
        self.assertIn("RETENTION_SIZE", notes[0])
        self.assertEqual(cmd[-2:], ["up", "-d"])
        self.assertTrue(os.path.exists(mo.COMPOSE))


if __name__ == "__main__":
    unittest.main()
