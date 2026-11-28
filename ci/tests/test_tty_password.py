"""#622: hidden terminal password entry for `xone account` (runs when a built xone exists)."""
import glob
import os
import pathlib
import pty
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = next(iter(sorted(glob.glob(str(ROOT / "target" / "*" / "xone")))), None)


def run(args, inputs):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(args[0], args)
    out = b""
    for chunk in inputs:
        time.sleep(0.5)
        try:
            out += os.read(fd, 4096)
        except OSError:
            pass
        os.write(fd, chunk)
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            d = os.read(fd, 4096)
        except OSError:
            break
        if not d:
            break
        out += d
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st), out.decode(errors="replace")


@unittest.skipUnless(BIN, "needs a built xone (target/*/xone)")
class TtyPasswordTest(unittest.TestCase):
    def test_hidden_confirmed_and_cancelled(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = run([BIN, "account", "new", "--lightkdf", "--datadir", d], [b"pw1x\x7f\r", b"pw1\r"])
            self.assertEqual(rc, 0, out)
            self.assertNotIn("pw1", out)  # not echoed
            ks = os.path.join(d, "keystore")
            f = os.path.join(ks, os.listdir(ks)[0])
            rc, out = run([BIN, "account", "verify-backup", f], [b"pw1\r"])
            self.assertEqual(rc, 0, out)
            e = os.path.join(d, "e")
            rc, out = run([BIN, "account", "new", "--lightkdf", "--datadir", e], [b"a\r", b"b\r"])
            self.assertNotEqual(rc, 0)
            self.assertIn("differ", out)
            rc, out = run([BIN, "account", "new", "--lightkdf", "--datadir", e], [b"a\x03"])
            self.assertIn("cancelled", out)
            self.assertFalse(os.path.isdir(os.path.join(e, "keystore")) and os.listdir(os.path.join(e, "keystore")))


if __name__ == "__main__":
    unittest.main()
