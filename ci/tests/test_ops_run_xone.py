import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "ops/run-xone.sh"


class RunXone(unittest.TestCase):
    def test_ethstats_secret_is_in_env_not_argv(self):
        # argv is world-readable through /proc/<pid>/cmdline
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            stub = t / "xone"
            stub.write_text('#!/bin/sh\necho "ARGV: $*"\necho "ENV: $XONE_ETHSTATS"\n')
            stub.chmod(0o755)
            env = {**os.environ, "NETWORK": "apothem", "DATADIR": str(t / "dd"), "XONE_BIN": str(stub),
                   "ETHSTATS_SECRET": "s3cr3t", "NODENAME": "n1", "BOOTNODES": "x"}
            r = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            argv = next(l for l in r.stdout.splitlines() if l.startswith("ARGV:"))
            self.assertNotIn("s3cr3t", argv)
            self.assertNotIn("--ethstats", argv)
            self.assertIn("ENV: n1:s3cr3t@stats.xdcindia.com:443", r.stdout)


if __name__ == "__main__":
    unittest.main()
