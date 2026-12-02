import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "ops/xone-support-bundle.sh"


class SupportBundle(unittest.TestCase):
    def test_ethstats_secret_never_reaches_instance_env(self):
        # the documented XONE_ETHSTATS="name:<secret>@host:port" line
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            (t / "n1.env").write_text(
                'XONE_ETHSTATS="n1:s3cr3tA@stats.example:443"\n'
                "export xone_ethstats=n1:s3cr3tB@stats.example:443\n"
                "export API_TOKEN=s3cr3tC\n"
                "EXTRA=--foo n1:s3cr3tD@stats.example:3000\n"
                "NETWORK=apothem\n"
            )
            out = t / "b.tgz"
            env = {**os.environ, "XONE_ENV_DIR": str(t), "XONE_BIN": "true", "PATH": os.environ["PATH"]}
            r = subprocess.run(["bash", str(SCRIPT), "n1", "--out", str(out)], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            with tarfile.open(out) as tf:
                text = tf.extractfile("bundle/instance.env").read().decode()
            self.assertIn("NETWORK=apothem", text)
            self.assertNotIn("s3cr3t", text)


if __name__ == "__main__":
    unittest.main()
