import tempfile
import unittest
from pathlib import Path

import ops_sandbox

SCRIPT = Path(__file__).resolve().parents[2] / "ops/run-xone.sh"


class RunXone(unittest.TestCase):
    @unittest.skipUnless(ops_sandbox.bash_at_least(4, 4), "bash < 4.4 takes the empty EXTRA_ARGS array as unset")
    def test_ethstats_secret_is_in_env_not_argv(self):
        # argv is world-readable through /proc/<pid>/cmdline; generated secrets and node names,
        # with characters a shell treats as special (dummy values only)
        secrets = ["s3cr3t", "a b", "p$HOME", "q'x\"y", "x@y:z", "-- --ethstats", "e" * 300, "7777777"]
        names = ["n1", "node-2", "n_3.x"]
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            stub = t / "xone"
            stub.write_text('#!/bin/sh\necho "ARGV: $*"\necho "ENV: $XONE_ETHSTATS"\n')
            stub.chmod(0o755)
            for i, (secret, name) in enumerate((s, n) for s in secrets for n in names):
                env = {"NETWORK": "apothem", "DATADIR": str(t / f"dd{i}"), "XONE_BIN": str(stub),
                       "ETHSTATS_SECRET": secret, "NODENAME": name, "BOOTNODES": "x"}
                # in the ops sandbox: stubbed PATH, temp HOME and TMPDIR, no caller environment
                with ops_sandbox.Sandbox() as sb:
                    r = sb.run(SCRIPT, env=env)
                    self.assertEqual(sb.forbidden_calls(), [])
                self.assertEqual(r.returncode, 0, r.stderr)
                argv = next(l for l in r.stdout.splitlines() if l.startswith("ARGV:"))
                self.assertNotIn(secret, argv)
                self.assertNotIn("--ethstats", argv)
                self.assertIn(f"ENV: {name}:{secret}@stats.xdcindia.com:443", r.stdout)

if __name__ == "__main__":
    unittest.main()
