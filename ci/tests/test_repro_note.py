"""ci/repro-note.py: the provenance claims two-builder reproducibility only for a matching second sha256.
The repro-note block of ci/release.sh is run too, with the script's own die and warn."""
import hashlib, os, re, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/repro-note.py"
RELEASE = (ROOT / "ci/release.sh").read_text()


def run(*args):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True)


class ReproNote(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.bin = Path(self.dir.name) / "xone"
        self.bin.write_bytes(b"\x7fELF sample binary")
        self.sha = hashlib.sha256(self.bin.read_bytes()).hexdigest()

    def tearDown(self):
        self.dir.cleanup()

    def test_no_second_sha_is_single_builder(self):
        for args in ((str(self.bin),), (str(self.bin), ""), ("-",), ("-", "")):
            r = run(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("single-builder; rebuild pending", r.stdout)
            self.assertNotIn("two builders", r.stdout)

    def test_matching_second_sha_claims_two_builders(self):
        r = run(str(self.bin), self.sha.upper())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("two builders produced the same x86_64 musl sha256 " + self.sha, r.stdout)

    def test_mismatching_second_sha_is_recorded_not_claimed(self):
        other = "0" * 64
        r = run(str(self.bin), other)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertNotIn("two builders", r.stdout)
        self.assertIn("single-builder; the second builder's x86_64 musl sha256 " + other + " does not match " + self.sha, r.stdout)

    def test_malformed_second_sha_fails(self):
        for bad in ("abc", self.sha[:-1] + "g", self.sha + "0"):
            r = run(str(self.bin), bad)
            self.assertEqual(r.returncode, 2, bad)
            self.assertEqual(r.stdout, "")

    def test_second_sha_without_an_x86_64_binary_fails(self):
        r = run("-", self.sha)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no x86_64 musl binary", r.stderr)

    def test_whitespace_around_the_second_sha_is_ignored(self):
        r = run(str(self.bin), "  " + self.sha + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("two builders produced the same x86_64 musl sha256 " + self.sha, r.stdout)
        r = run(str(self.bin), " \t\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("single-builder; rebuild pending", r.stdout)

    def test_a_missing_binary_fails_without_a_traceback(self):
        r = run(str(Path(self.dir.name) / "absent"), self.sha)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        self.assertIn("repro-note: cannot read the binary", r.stderr)
        self.assertNotIn("Traceback", r.stderr)


def release_block(dist, second):
    """Run the repro-note block of ci/release.sh with its die and warn; return (exit status, note, warnings)."""
    helpers = "\n".join(l for l in RELEASE.splitlines() if l.startswith(("die()", "warns=()", "warn()")))
    m = re.search(r"# repro-note: begin[^\n]*\n(.*?)# repro-note: end\n", RELEASE, re.S)
    assert m, "the repro-note block is missing from ci/release.sh"
    body = "set -euo pipefail\n" + helpers + "\n" + m.group(1) + 'printf "%s\\n%s\\n" "$REPRO_NOTE" "${#warns[@]}"\n'
    env = {k: v for k, v in os.environ.items() if k != "XONE_SECOND_BUILDER_SHA256"}
    env.update(DIST=str(dist), VERSION="1.2.3")
    if second is not None:
        env["XONE_SECOND_BUILDER_SHA256"] = second
    r = subprocess.run(["bash", "-c", body], cwd=ROOT, env=env, capture_output=True, text=True)
    out = r.stdout.splitlines()
    return r.returncode, (out[0] if out else ""), (int(out[1]) if len(out) > 1 else None)


class ReleaseWiring(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.dist = Path(self.dir.name)
        b = self.dist / "xone-rs-v1.2.3-linux-amd64"
        b.write_bytes(b"\x7fELF release sample")
        self.sha = hashlib.sha256(b.read_bytes()).hexdigest()

    def tearDown(self):
        self.dir.cleanup()

    def test_unset_is_single_builder_without_a_warning(self):
        rc, note, warns = release_block(self.dist, None)
        self.assertEqual((rc, warns), (0, 0))
        self.assertIn("single-builder; rebuild pending", note)

    def test_match_claims_two_builders_without_a_warning(self):
        rc, note, warns = release_block(self.dist, self.sha)
        self.assertEqual((rc, warns), (0, 0))
        self.assertIn("two builders produced the same x86_64 musl sha256 " + self.sha, note)

    def test_mismatch_is_recorded_with_one_warning(self):
        rc, note, warns = release_block(self.dist, "0" * 64)
        self.assertEqual((rc, warns), (0, 1))
        self.assertIn("does not match " + self.sha, note)

    def test_malformed_or_unreadable_stops_the_release(self):
        rc, _, _ = release_block(self.dist, "abc")
        self.assertEqual(rc, 1)
        (self.dist / "xone-rs-v1.2.3-linux-amd64").unlink()
        rc, _, _ = release_block(self.dist, self.sha)
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
