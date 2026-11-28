import importlib.util
import tempfile
import unittest
from pathlib import Path

T = Path(__file__).resolve().parents[2] / "ops/tools"


def load(n, f):
    s = importlib.util.spec_from_file_location(n, T / f)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


db = load("db", "xone-dashboard.py")
rm = load("rm", "xone-remote.py")


class Dashboard(unittest.TestCase):
    def test_identifies_network_and_instance(self):
        v = db.view({"state": "synced", "chain_id": 51, "network": "Apothem", "head": 5, "at": 100}, "a1", now=105)
        self.assertEqual((v["instance"], v["network"], v["state"]), ("a1", "Apothem", "synced"))
        self.assertIn(b"a1", db.page(v))

    def test_stale_never_looks_healthy(self):
        v = db.view({"state": "synced", "chain_id": 51, "network": "Apothem", "head": 5, "at": 0}, "a1", now=1000)
        self.assertEqual(v["state"], "STALE")

    def test_down_is_down_and_page_escapes(self):
        v = db.view({"state": "DOWN", "at": 100}, "<x>", now=100)
        self.assertEqual(v["state"], "DOWN")
        self.assertNotIn(b"<x>", db.page(v))

    def test_unreachable_poll_is_down(self):
        self.assertEqual(db.poll("http://127.0.0.1:9/")["state"], "DOWN")

    def test_no_write_or_key_surface(self):
        src = (T / "xone-dashboard.py").read_text()
        for w in ("do_POST", "do_PUT", "keystore", "personal_", "eth_sendTransaction", "--mine"):
            self.assertNotIn(w, src.split('"""', 2)[2])
        self.assertEqual(db.main(["--instance", "a", "--bind", "0.0.0.0"]), 1)


class Remote(unittest.TestCase):
    def test_unknown_host_stops_and_cmd_is_strict(self):
        with tempfile.NamedTemporaryFile() as kh:
            self.assertFalse(rm.known("me@nowhere.invalid", kh.name))
        c = rm.remote_cmd("me@h")
        self.assertIn("StrictHostKeyChecking=yes", c)
        self.assertEqual(c[-3:], ["-I", "-", "all"])


if __name__ == "__main__":
    unittest.main()


class Provision(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.tb = Path(self.t.name, "x.tgz")
        self.tb.write_bytes(b"data")

    def tearDown(self):
        self.t.cleanup()

    def test_steps_hold_no_secret_and_never_start_a_unit(self):
        st = rm.steps("me@h", str(self.tb), "0.1.0")
        text = " ".join(" ".join(a) for _, a, _ in st)
        self.assertEqual([n for n, _, _ in st], ["inventory", "upload", "verify", "unpack"])
        for w in ("systemctl", "enable", "SECRET", "password"):
            self.assertNotIn(w, text)
        self.assertIn("StrictHostKeyChecking=yes", text)
        with self.assertRaises(ValueError):
            rm.steps("h", str(self.tb), "1; rm -rf /")

    def test_interrupted_run_resumes_after_last_finished_step(self):
        st = rm.steps("h", str(self.tb), "1")
        j = str(Path(self.t.name, "r/h.json"))
        calls = []
        fail = {"unpack": True}

        def runner(argv, stdin):
            name = next(n for n, a, _ in st if a == argv)
            calls.append(name)
            return 1 if fail.get(name) else 0

        self.assertEqual(rm.run_steps("h", st, j, runner), "unpack")
        calls.clear()
        fail.clear()
        self.assertIsNone(rm.run_steps("h", st, j, runner))
        self.assertEqual(calls, ["unpack"])
        calls.clear()
        self.assertIsNone(rm.run_steps("h", st, j, runner))
        self.assertEqual(calls, [])

    def test_unknown_host_stops_before_any_step(self):
        self.assertEqual(rm.main(["provision", "me@nowhere.invalid", "--tarball", str(self.tb), "--version", "1"]), 1)
