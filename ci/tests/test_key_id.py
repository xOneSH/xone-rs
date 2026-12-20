"""ci/key-id.py reads the minisign key id from a public key or a signature file. The ids are the ones
minisign prints; no key is made or used (the repository's public keys and minisign's published vector)."""
import subprocess, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "ci/key-id.py"
VECTOR_SIG = ROOT / "ci/fixtures/minisign/minisign-0.12.tar.gz.minisig"
VECTOR_PUB = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"


def run(*args):
    return subprocess.run(["python3", "-I", str(TOOL), *args], capture_output=True, text=True)


class KeyId(unittest.TestCase):
    def test_pinned_keys(self):
        for f, want in (("xone-release-2026-v1.minisign.pub", "0284F88EE0FDBA19"),
                        ("xone-release.minisign.backup.pub", "FBDFDB52E30E8421")):
            r = run("pub", str(ROOT / "keys" / f))
            self.assertEqual((r.returncode, r.stdout.strip()), (0, want), f)

    def test_vector_key_and_signature_have_the_same_id(self):
        self.assertEqual(run("pub", VECTOR_PUB).stdout.strip(), "E7620F1842B4E81F")
        self.assertEqual(run("sig", str(VECTOR_SIG)).stdout.strip(), "E7620F1842B4E81F")

    def test_malformed_input_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.minisig"
            bad.write_text("untrusted comment: x\nnot base64!\n")
            self.assertEqual(run("sig", str(bad)).returncode, 1)
            bad.write_text("untrusted comment: x\n")
            self.assertEqual(run("sig", str(bad)).returncode, 1)
        self.assertEqual(run("pub", "RWQ=").returncode, 1)
        self.assertEqual(run("pub").returncode, 2)


if __name__ == "__main__":
    unittest.main()
