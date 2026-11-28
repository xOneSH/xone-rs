"""Start templates of xbench (#3028). Run: python3 -m unittest discover -s bench/xbench/tests."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import xbench  # noqa: E402

PORTS = {"http": 18545, "p2p": 30399, "auth": 18551}


class Templates(unittest.TestCase):
    def test_every_template_renders_with_its_ports_and_datadir(self):
        for kind in xbench.TEMPLATES:
            with self.subTest(kind=kind):
                argv = xbench.render(kind, "/opt/my bin/" + kind, "/tmp/dd", PORTS)
                self.assertEqual(argv[0], "/opt/my bin/" + kind)
                self.assertIn("/tmp/dd", argv)
                self.assertIn("18545", argv)
                self.assertIn("30399", argv)
                self.assertIn("18551", argv)
                self.assertFalse([a for a in argv if "{" in a or "}" in a], argv)

    def test_rpc_listens_on_loopback_only(self):
        for kind in xbench.TEMPLATES:
            with self.subTest(kind=kind):
                argv = xbench.render(kind, "b", "d", PORTS)
                self.assertIn("127.0.0.1", argv)
                self.assertNotIn("0.0.0.0", argv)

    def test_nethermind_uses_the_dev_preset_without_peers(self):
        argv = xbench.render("nethermind", "nethermind", "d", PORTS)
        self.assertEqual(argv[argv.index("-c") + 1], "spaceneth")
        self.assertEqual(argv[argv.index("--Network.MaxActivePeers") + 1], "0")
        self.assertEqual(argv[argv.index("--Init.DiscoveryEnabled") + 1], "false")
        self.assertEqual(argv[argv.index("--JsonRpc.Port") + 1], "18545")

    def test_names_pick_templates_by_prefix(self):
        self.assertEqual(xbench.kind_of("xone"), "xone")
        self.assertEqual(xbench.kind_of("xone-before"), "xone")
        self.assertEqual(xbench.kind_of("nethermind"), "nethermind")
        self.assertIsNone(xbench.kind_of("besu"))


class Failures(unittest.TestCase):
    def test_a_client_that_cannot_start_gets_an_error_and_log_tail(self):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "geth")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\nfor i in $(seq 30); do echo line $i; done\nexit 3\n")
            os.chmod(fake, 0o755)
            out = xbench.bench_local("geth", fake, idle_s=0, n=1, trials=1)
        self.assertNotIn("median", out)
        self.assertIn("no RPC answer", out["error"])
        tail = out["runs"][0]["log_tail"]
        self.assertEqual(len(tail), xbench.LOG_TAIL_LINES)
        self.assertEqual(tail[-1], "line 30")

    def test_an_unknown_client_is_an_error_not_a_null_median(self):
        out = xbench.bench_local("besu", sys.executable, idle_s=0, n=1, trials=1)
        self.assertIn("no start template", out["error"])


if __name__ == "__main__":
    unittest.main()
