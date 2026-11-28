"""#3031: ci/publish.sh --dry-run prepares raw binaries, SHA256SUMS and latest.json from a fake dist/."""
import json, os, shutil, subprocess, tarfile, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/publish.sh"


def make_tarball(dest: Path, inner: str) -> None:
    tmp = dest.parent / f"src-{inner}"
    (tmp / inner).mkdir(parents=True)
    bin_path = tmp / inner / "xone"
    bin_path.write_bytes(b"#!/bin/sh\necho fake-" + inner.encode() + b"\n")
    bin_path.chmod(0o755)
    with tarfile.open(dest, "w:gz") as tar:
        tar.add(tmp / inner, arcname=inner)
    shutil.rmtree(tmp)


class PublishDryRun(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.dist = self.dir / "dist"
        self.dist.mkdir()
        make_tarball(self.dist / "xone-0.2.8-linux-x86_64-musl.tar.gz", "xone-0.2.8-linux-x86_64-musl")
        make_tarball(self.dist / "xone-0.2.8-linux-aarch64-musl.tar.gz", "xone-0.2.8-linux-aarch64-musl")
        (self.dist / "xone-0.2.8.cdx.json").write_text("{}\n")
        sums = subprocess.check_output(
            ["sha256sum", "xone-0.2.8-linux-x86_64-musl.tar.gz", "xone-0.2.8-linux-aarch64-musl.tar.gz", "xone-0.2.8.cdx.json"],
            cwd=self.dist, text=True,
        )
        (self.dist / "SHA256SUMS").write_text(sums)
        self.env = dict(os.environ)
        self.env["XONE_DIST"] = str(self.dist)
        self.env["XONE_UNSIGNED"] = "1"
        # Ensure a leaked host credential cannot make the dry-run talk to the network.
        for k in ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET", "R2_ENDPOINT",
                  "DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME", "CLOUDFLARE_API_TOKEN"):
            self.env.pop(k, None)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_pub(self, *args, env=None):
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=ROOT, capture_output=True, text=True, env=env or self.env,
        )

    def test_dry_run_writes_raw_binaries_sums_and_latest_json(self):
        r = self.run_pub("v0.2.8", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("XONE_UNSIGNED=1", r.stderr)
        self.assertIn("dry-run: skip R2 upload", r.stdout)
        self.assertIn("dry-run: skip docker buildx", r.stdout)
        self.assertTrue((self.dist / "xone-rs-v0.2.8-linux-amd64").is_file())
        self.assertTrue((self.dist / "xone-rs-v0.2.8-linux-arm64").is_file())
        self.assertFalse((self.dist / "xone-rs-v0.2.8-darwin-arm64").exists())
        sums = (self.dist / "SHA256SUMS").read_text()
        self.assertIn("xone-rs-v0.2.8-linux-amd64", sums)
        self.assertIn("xone-rs-v0.2.8-linux-arm64", sums)
        self.assertIn("xone-0.2.8-linux-x86_64-musl.tar.gz", sums)
        self.assertIn("xone-0.2.8-linux-aarch64-musl.tar.gz", sums)
        check = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=self.dist, capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        latest = json.loads((self.dist / "latest.json").read_text())
        self.assertEqual(latest["version"], "0.2.8")
        self.assertEqual(latest["tag"], "v0.2.8")
        self.assertEqual(latest["base"], "https://dl.xone.sh/xone/v0.2.8")
        names = {f["name"] for f in latest["files"]}
        self.assertIn("xone-rs-v0.2.8-linux-amd64", names)
        self.assertIn("xone-rs-v0.2.8-linux-arm64", names)
        self.assertNotIn("latest.json", names)
        self.assertFalse((self.dist / "SHA256SUMS.sig").exists())

    def test_version_without_v_prefix(self):
        r = self.run_pub("0.2.8", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue((self.dist / "xone-rs-v0.2.8-linux-amd64").is_file())

    def test_darwin_included_when_tarball_present(self):
        make_tarball(self.dist / "xone-0.2.8-darwin-arm64.tar.gz", "xone-0.2.8-darwin-arm64")
        r = self.run_pub("v0.2.8", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue((self.dist / "xone-rs-v0.2.8-darwin-arm64").is_file())
        self.assertIn("xone-rs-v0.2.8-darwin-arm64", (self.dist / "SHA256SUMS").read_text())

    def test_missing_tarball_fails(self):
        (self.dist / "xone-0.2.8-linux-aarch64-musl.tar.gz").unlink()
        r = self.run_pub("v0.2.8", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("missing", r.stderr)

    def test_signed_sums_refuse_rewrite_without_unsigned(self):
        (self.dist / "SHA256SUMS.sig").write_text("not-a-real-signature\n")
        env = dict(self.env)
        env.pop("XONE_UNSIGNED", None)
        r = self.run_pub("v0.2.8", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS.sig is present", r.stderr)
        self.assertIn("XONE_UNSIGNED=1", r.stderr)

    def test_dry_run_does_not_need_credentials(self):
        r = self.run_pub("v0.2.8", "--dry-run", "--skip-docker", "--skip-r2")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertNotIn("R2_ACCESS_KEY_ID is not set", r.stderr)

    def test_bad_version_rejected(self):
        r = self.run_pub("nightly", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not vMAJOR.MINOR.PATCH", r.stderr)


if __name__ == "__main__":
    unittest.main()
