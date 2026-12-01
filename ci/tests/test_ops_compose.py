"""File-content checks of the Compose bundles (docker cannot run in CI here)."""
import re
import unittest
from pathlib import Path

OPS = Path(__file__).resolve().parents[2] / "ops/compose"


class FollowerCompose(unittest.TestCase):
    text = (OPS / "follower.yml").read_text()

    def test_no_unpinned_image(self):
        self.assertIn("${XONE_IMAGE:?", self.text)
        self.assertNotIn(":latest", self.text)

    def test_rpc_published_on_loopback_only(self):
        ports = re.findall(r'^\s+- "([^"]+)"$', self.text, re.M)
        rpc = [p for p in ports if p.endswith(":8545/tcp")]
        self.assertEqual(len(rpc), 1)
        self.assertTrue(rpc[0].startswith("127.0.0.1:"))
        self.assertFalse(any(p.endswith(":8551/tcp") for p in ports))  # engine API stays private

    def test_p2p_tcp_and_udp(self):
        self.assertIn(":30303/tcp", self.text)
        self.assertIn(":30303/udp", self.text)

    def test_volume_is_named_and_logs_are_bounded(self):
        self.assertIn("xone-data:/data", self.text)
        self.assertRegex(self.text, r"max-size:")
        self.assertRegex(self.text, r"max-file:")

    def test_sample_has_no_secret(self):
        sample = (OPS / "follower.env.sample").read_text()
        self.assertNotRegex(sample, r"(?m)^[^#\n]*SECRET\s*=")
        self.assertRegex(sample, r"(?m)^XONE_IMAGE=")


class EthereumCompose(unittest.TestCase):
    """ops/compose/ethereum.yml: xone under --chain, Lighthouse, one shared JWT secret."""

    text = (OPS / "ethereum.yml").read_text()

    def test_images_are_set_not_latest(self):
        self.assertIn("${XONE_IMAGE:?", self.text)
        self.assertNotIn(":latest", self.text)

    def test_only_loopback_rpc_and_no_engine_port_published(self):
        ports = re.findall(r'^\s+- "([^"]+)"$', self.text, re.M)
        for p in ports:
            self.assertFalse(p.endswith(":8551/tcp"), p)  # the Engine API stays on the compose network
            if p.endswith(("8545/tcp", "5052/tcp", "6060/tcp")):
                self.assertTrue(p.startswith("127.0.0.1:"), p)

    def test_both_clients_read_the_same_secret(self):
        self.assertEqual(self.text.count("- jwt:/jwt:ro"), 2)
        self.assertIn("--authrpc.jwtsecret=/jwt/jwt.hex", self.text)
        self.assertIn("--execution-jwt=/jwt/jwt.hex", self.text)
        self.assertIn("chmod 0400 /jwt/jwt.hex", self.text)
        self.assertNotIn("chmod 0440", self.text)
        self.assertIn("--execution-endpoint=http://xone:8551", self.text)

    def test_xone_runs_under_chain_without_an_xdc_preset(self):
        self.assertIn("--chain=${CHAIN}", self.text)
        self.assertNotRegex(self.text, r"(?m)^\s+NETWORK[:=]")

    def test_sample_names_a_checkpoint_url_and_no_secret(self):
        sample = (OPS / "ethereum.env.sample").read_text()
        self.assertRegex(sample, r"(?m)^CHECKPOINT_URL=https://")
        self.assertRegex(sample, r"(?m)^CHAIN=(mainnet|sepolia|hoodi)$")
        self.assertNotRegex(sample, r"(?m)^[^#\n]*SECRET\s*=")


if __name__ == "__main__":
    unittest.main()
