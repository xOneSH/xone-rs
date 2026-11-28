import unittest
from pathlib import Path

OPS = Path(__file__).resolve().parents[2] / "ops"
rd = lambda p: (OPS / p).read_text()


class Podman(unittest.TestCase):
    t = rd("podman/xone.container")

    def test_rootless_safe(self):
        for bad in ("Privileged", "PodmanArgs=--privileged", "Network=host", "User=root"):
            self.assertNotIn(bad, self.t)
        self.assertIn("Volume=xone-data.volume:/data:U", self.t)
        self.assertIn("127.0.0.1:8545:8545", self.t)
        self.assertNotRegex(self.t, r"(?m)^PublishPort=(?!127\.0\.0\.1:8545|30303:30303)")
        self.assertIn("WantedBy=default.target", self.t)
        self.assertNotRegex(self.t, r"(?m)^Environment=.*SECRET")

    def test_volume_unit_exists(self):
        self.assertIn("[Volume]", rd("podman/xone-data.volume"))


class Journald(unittest.TestCase):
    def test_namespace_scoped_and_bounded(self):
        c = rd("journald/journald@xone.conf")
        self.assertIn("SystemMaxUse=", c)
        self.assertIn("MaxRetentionSec=", c)
        self.assertIn("LogNamespace=xone", rd("journald/xone-logns.conf"))
        self.assertNotIn("vacuum", c.lower())


class EthDocker(unittest.TestCase):
    t = rd("integrations/eth-docker/xone.yml")

    def test_standalone_and_pinned(self):
        self.assertIn("${XONE_IMAGE:?", self.t)
        self.assertNotIn("depends_on", self.t)
        for w in ("beacon", "consensus", "8551"):
            self.assertNotIn(w, self.t.split("services:")[1])
        self.assertIn("xone-data:/data", self.t)


if __name__ == "__main__":
    unittest.main()
