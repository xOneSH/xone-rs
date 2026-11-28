import importlib.util
import socket
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("xs", Path(__file__).resolve().parents[2] / "ops/tools/xone-ssh.py")
xs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xs)


class Tunnel(unittest.TestCase):
    def test_command_binds_loopback_and_checks_host_key(self):
        c = xs.tunnel_cmd("me@h", 8545, 18545)
        self.assertIn("StrictHostKeyChecking=yes", c)
        self.assertIn("127.0.0.1:18545:127.0.0.1:8545", c)
        self.assertNotIn("0.0.0.0", " ".join(c))

    def test_busy_local_port_is_refused_before_connect(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        try:
            with self.assertRaises(ValueError):
                xs.free_port(s.getsockname()[1])
        finally:
            s.close()
        self.assertGreater(xs.free_port(), 0)


class Harden(unittest.TestCase):
    def test_refuses_without_authorized_key_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            ak = Path(d, "ak")
            with self.assertRaises(ValueError):
                xs.harden(d, True, authorized_keys=str(ak))
            ak.write_text("ssh-ed25519 AAAA test")
            self.assertEqual(xs.harden(d, False, authorized_keys=str(ak))[0], "would write")
            self.assertFalse(Path(d, xs.SSHD).exists())
            v, fs = xs.harden(d, True, authorized_keys=str(ak))
            self.assertEqual(len(fs), 2)
            self.assertEqual(xs.harden(d, True, authorized_keys=str(ak))[1], [])

    def test_undo_removes_only_its_files(self):
        with tempfile.TemporaryDirectory() as d:
            ak = Path(d, "ak")
            ak.write_text("k")
            other = Path(d, "etc/ssh/sshd_config.d/10-mine.conf")
            other.parent.mkdir(parents=True)
            other.write_text("x")
            xs.harden(d, True, authorized_keys=str(ak))
            xs.harden(d, True, undo=True)
            self.assertFalse(Path(d, xs.SSHD).exists() or Path(d, xs.F2B).exists())
            self.assertTrue(other.exists())


if __name__ == "__main__":
    unittest.main()
