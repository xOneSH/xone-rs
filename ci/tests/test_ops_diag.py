import importlib.util
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("xd", Path(__file__).resolve().parents[2] / "ops/tools/xone-diag.py")
xd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xd)

KEY = "ab" * 32
SECRETS = [KEY, "hunter2", "s3cr3t"]
LOG = (
    f"run-xone: exec xone --ethstats n:s3cr3t@stats:443 --password hunter2\n"
    f"ETHSTATS_SECRET=s3cr3t signer 0x{KEY}\n"
)


class Diag(unittest.TestCase):
    def test_distinct_causes(self):
        c = lambda show, j="x": xd.classify(show, j)[0]
        self.assertEqual(c("Result=start-limit-hit"), "start-limit")
        self.assertEqual(c("Result=oom-kill"), "oom-kill")
        self.assertEqual(c("Result=signal\nExecMainStatus=9"), "signal 9")
        self.assertEqual(c("Result=exit-code", "xone-node: disk_full free=1 exit_below=2; stopping the node"), "disk-admission")
        self.assertEqual(c("Result=exit-code\nExecMainStatus=2", "error: invalid value for --port"), "config-refusal")
        self.assertEqual(c("Result=exit-code", ""), "unknown")
        self.assertIn("journal", xd.classify("Result=exit-code", "")[1])

    def test_redaction(self):
        out = xd.redact(LOG)
        for s in SECRETS:
            self.assertNotIn(s, out)

    def test_bundle_has_no_secret_and_is_capped(self):
        with tempfile.TemporaryDirectory() as d:
            p = f"{d}/b.tar.gz"
            m = xd.bundle(p, {"journal.txt": LOG * 1000, "show.txt": "Result=x"}, max_bytes=500)
            with tarfile.open(p) as tf:
                body = b"".join(tf.extractfile(n).read() for n in tf.getnames())
                names = tf.getnames()
            for s in SECRETS:
                self.assertNotIn(s.encode(), body)
            self.assertIn("MANIFEST.json", names)
            self.assertTrue(m["members"]["journal.txt"]["truncated"])
            self.assertLessEqual(sum(v["bytes"] for v in m["members"].values()), 500)


if __name__ == "__main__":
    unittest.main()
