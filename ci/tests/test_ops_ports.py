import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("xp", Path(__file__).resolve().parents[2] / "ops/tools/xone-ports.py")
xp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xp)

SS = (
    "tcp LISTEN 0 4096 127.0.0.1:8545 0.0.0.0:*\n"
    "tcp LISTEN 0 4096 0.0.0.0:8551 0.0.0.0:*\n"
    "tcp LISTEN 0 4096 *:30303 *:*\n"
    "udp UNCONN 0 0 0.0.0.0:30303 0.0.0.0:*\n"
)


class Ports(unittest.TestCase):
    def test_two_instances_distinct_and_rerun_keeps(self):
        st = xp.allocate({}, ["a", "b"], lambda p, udp=False: True)
        a, b = st["instances"]["a"], st["instances"]["b"]
        self.assertFalse(set(a.values()) & set(b.values()))
        again = xp.allocate(st, ["a", "b", "c"], lambda p, udp=False: True)
        self.assertEqual(again["instances"]["a"], a)

    def test_tcp_and_udp_checked_separately(self):
        st = xp.allocate({}, ["a"], lambda p, udp=False: not (udp and p == 30303))
        self.assertEqual(st["instances"]["a"]["p2p"], 30304)

    def test_firewall_opens_only_p2p_and_keeps_ssh_first(self):
        ports = {"p2p": 30303, "http": 8545, "ws": 8546, "auth": 8551, "metrics": 6060}
        t = xp.firewall(ports, 2222)
        ssh = next(i for i, l in enumerate(t) if "2222/tcp" in l)
        enable = next(i for i, l in enumerate(t) if l == "ufw enable")
        self.assertLess(ssh, enable)
        self.assertEqual([l for l in t if l.startswith("ufw allow")], ["ufw allow 2222/tcp", "ufw allow 30303/tcp", "ufw allow 30303/udp"])
        self.assertIn("nft delete table inet xone", "\n".join(xp.firewall(ports, 22, "nft")))

    def test_exposure(self):
        ports = {"p2p": 30303, "http": 8545, "ws": 8546, "auth": 8551, "metrics": 6060}
        rep = dict((m.split()[0], s) for s, m in xp.exposure(ports, SS))
        self.assertEqual(rep["http"], "ok")
        self.assertEqual(rep["auth"], "EXPOSED")
        self.assertEqual(rep["p2p"], "ok")
        self.assertTrue(any(s == "EXPOSED" for s, _ in xp.exposure(ports, SS, "eth,debug")))


if __name__ == "__main__":
    unittest.main()
