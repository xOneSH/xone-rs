"""ci/publish.sh verifies dist/ (sha256sum -c, minisign -V with the pinned primary key), refuses
anything that does not verify, and uploads dist/ unchanged. No key is made here: the bad-signature
case uses minisign's published signature of another file (ci/fixtures/minisign), and the upload-plan
case uses a stub `minisign` on PATH that only records its arguments."""
import hashlib, json, os, shutil, subprocess, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/publish.sh"
VECTOR_SIG = ROOT / "ci/fixtures/minisign/minisign-0.12.tar.gz.minisig"
VECTOR_PUB = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
FILES = [
    "xone-0.2.11-linux-x86_64-musl.tar.gz",
    "xone-0.2.11-linux-aarch64-musl.tar.gz",
    "xone-rs-v0.2.11-linux-amd64",
    "xone-rs-v0.2.11-linux-arm64",
    "xone-0.2.11.cdx.json",
    "xone-0.2.11.provenance.json",
]


def tree(d: Path) -> dict:
    return {p.relative_to(d).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(d.rglob("*")) if p.is_file()}


class Publish(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.dist = self.dir / "dist"
        self.dist.mkdir()
        for f in FILES:
            (self.dist / f).write_bytes(b"fake " + f.encode() + b"\n")
        sums = subprocess.check_output(["sha256sum", *FILES], cwd=self.dist, text=True)
        (self.dist / "SHA256SUMS").write_text(sums)
        shutil.copy(VECTOR_SIG, self.dist / "SHA256SUMS.minisig")
        self.env = dict(os.environ)
        self.env["XONE_DIST"] = str(self.dist)
        self.env["XONE_MINISIGN_PUBKEY"] = VECTOR_PUB
        # A leaked host credential must not make a dry run talk to the network.
        for k in ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET", "R2_ENDPOINT",
                  "DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME", "CLOUDFLARE_API_TOKEN", "XONE_UNSIGNED"):
            self.env.pop(k, None)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def stub_minisign(self, rc=0):
        """A stand-in that records its arguments; it verifies nothing."""
        b = self.dir / "bin"
        b.mkdir(exist_ok=True)
        s = b / "minisign"
        s.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{self.dir}/minisign.args"\nexit {rc}\n')
        s.chmod(0o755)
        env = dict(self.env)
        env["PATH"] = f"{b}:{env['PATH']}"
        return env

    def run_pub(self, *args, env=None):
        return subprocess.run(["bash", str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True,
                              env=env or self.env)

    def test_verified_dist_is_uploaded_unchanged(self):
        before = tree(self.dist)
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(tree(self.dist), before, "publish.sh changed dist/")
        args = (self.dir / "minisign.args").read_text().split("\n")
        self.assertEqual(args[:3], ["-V", "-q", "-P"])
        self.assertEqual(args[3], VECTOR_PUB)
        self.assertIn(str(self.dist / "SHA256SUMS"), args)
        self.assertIn(str(self.dist / "SHA256SUMS.minisig"), args)
        for f in [*FILES, "SHA256SUMS", "SHA256SUMS.minisig", "latest.json"]:
            self.assertIn(f"xone/v0.2.11/{f}\n", r.stdout)
        self.assertNotIn("SHA256SUMS.sig\n", r.stdout)
        self.assertIn("dry-run: skip R2 upload", r.stdout)
        self.assertIn("dry-run: skip docker buildx", r.stdout)
        self.assertIn("org.opencontainers.image.revision=", r.stdout)
        self.assertIn("-t docker.io/xonesh/xone:0.2.11 -t docker.io/xonesh/xone:latest --push", r.stdout)

    def test_prerelease_gets_no_latest_and_no_commit_tag(self):
        r = self.run_pub("v0.2.11-rc.1", "--dry-run", env=self.stub_minisign())
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        line = next(l for l in r.stdout.splitlines() if "skip docker buildx" in l)
        tags = [a for a in line.split() if a.startswith("docker.io/xonesh/xone:")]
        self.assertEqual(tags, ["docker.io/xonesh/xone:0.2.11-rc.1"])

    def test_tampered_file_refused(self):
        with open(self.dist / "xone-rs-v0.2.11-linux-amd64", "ab") as f:
            f.write(b"x")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not verify", r.stderr)

    def test_tampered_sums_line_refused(self):
        s = (self.dist / "SHA256SUMS").read_text().replace("  xone-0.2.11.cdx.json", "  ../xone-0.2.11.cdx.json")
        (self.dist / "SHA256SUMS").write_text(s)
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not a plain file name", r.stderr)

    @unittest.skipUnless(shutil.which("minisign"), "minisign is not installed")
    def test_bad_signature_refused(self):
        before = tree(self.dist)
        r = self.run_pub("v0.2.11", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS.minisig does not verify with the pinned primary public key", r.stderr)
        self.assertEqual(tree(self.dist), before)

    def test_stub_reporting_failure_refused(self):
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign(rc=1))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not verify with the pinned primary public key", r.stderr)

    def test_missing_signature_refused(self):
        (self.dist / "SHA256SUMS.minisig").unlink()
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS.minisig does not verify: it is missing", r.stderr)

    def test_unsigned_is_not_an_option(self):
        (self.dist / "SHA256SUMS.minisig").unlink()
        env = self.stub_minisign()
        env["XONE_UNSIGNED"] = "1"
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)

    def test_no_pinned_key_refused(self):
        env = self.stub_minisign()
        env.pop("XONE_MINISIGN_PUBKEY")
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no pinned primary public key", r.stderr)

    def test_dry_run_marker_refused(self):
        (self.dist / "DRY-RUN-NOT-FOR-RELEASE").write_text("dry run\n")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DRY-RUN-NOT-FOR-RELEASE", r.stderr)

    def test_missing_sums_refused(self):
        (self.dist / "SHA256SUMS").unlink()
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not verify", r.stderr)

    def test_dry_run_does_not_need_credentials(self):
        r = self.run_pub("v0.2.11", "--dry-run", "--skip-docker", "--skip-r2", env=self.stub_minisign())
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertNotIn("R2_ACCESS_KEY_ID is not set", r.stderr)

    def test_bad_version_rejected(self):
        r = self.run_pub("nightly", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not vMAJOR.MINOR.PATCH", r.stderr)


if __name__ == "__main__":
    unittest.main()
