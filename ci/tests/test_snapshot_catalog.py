"""#650: snapshot catalog selection refuses wrong network/format, pins the digest, never falls back."""
import hashlib, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "ops/xone-snapshot-catalog.py"


class SnapshotCatalog(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        blob = os.urandom(3000)
        (self.d / "s.xsnap").write_bytes(blob)
        sha = hashlib.sha256(blob).hexdigest()
        base = {"network": "apothem", "chain_id": 51, "genesis_hash": "0x1", "block": 900, "block_hash": "0xbb",
                "format": 1, "url": f"file://{self.d}/s.xsnap", "sha256": sha, "size": 3000, "created": "2026-11-10T00:00:00Z"}
        entries = [dict(base, id="ok"), dict(base, id="fmt", format=2),
                   dict(base, id="net", network="xdcmainnet", chain_id=50), dict(base, id="bad", sha256="0" * 64)]
        (self.d / "cat.json").write_text(json.dumps({"version": 1, "entries": entries}))

    def run_tool(self, *args):
        return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True)

    def fetch(self, id_, out):
        return self.run_tool("fetch", "--catalog", str(self.d / "cat.json"), "--network", "apothem", "--id", id_, "--out", str(self.d / out))

    def test_selects_and_verifies(self):
        r = self.fetch("ok", "o.xsnap")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.d / "o.xsnap").read_bytes(), (self.d / "s.xsnap").read_bytes())

    def test_wrong_network_or_format_cannot_be_selected(self):
        for i in ("fmt", "net"):
            r = self.fetch(i, f"{i}.xsnap")
            self.assertEqual(r.returncode, 1)
            self.assertIn("cannot be selected", r.stderr)
            self.assertFalse((self.d / f"{i}.xsnap").exists())

    def test_digest_mismatch_leaves_nothing(self):
        r = self.fetch("bad", "b.xsnap")
        self.assertEqual(r.returncode, 1)
        self.assertFalse((self.d / "b.xsnap").exists() or (self.d / "b.xsnap.part").exists())

    def test_catalog_url_needs_pin_and_never_falls_back(self):
        r = self.run_tool("list", "--catalog", "http://127.0.0.1:1/c", "--network", "apothem")
        self.assertEqual(r.returncode, 2)
        r = self.run_tool("list", "--catalog", "http://127.0.0.1:1/c", "--catalog-sha256", "0" * 64, "--network", "apothem")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no other source", r.stderr)


if __name__ == "__main__":
    unittest.main()
