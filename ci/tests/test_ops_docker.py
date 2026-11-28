"""File-content checks of the multi-arch image build (#1514); docker cannot run in CI here."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class MultiArchImage(unittest.TestCase):
    dockerfile = (ROOT / "Dockerfile").read_text()
    makefile = (ROOT / "Makefile").read_text()
    release = (ROOT / "ci/release.sh").read_text()

    def test_each_platform_takes_its_own_tarball(self):
        self.assertIn("ARG TARGETARCH=amd64", self.dockerfile)
        self.assertRegex(self.dockerfile, r"amd64\) arch=x86_64")
        self.assertRegex(self.dockerfile, r"arm64\) arch=aarch64")
        self.assertIn('sha256sum -c -', self.dockerfile)

    def test_release_builds_both_tarballs(self):
        self.assertRegex(self.release, r"x86_64-unknown-linux-musl aarch64-unknown-linux-musl")

    def test_index_covers_both_platforms_and_records_the_digest(self):
        self.assertIn("docker-multiarch:", self.makefile)
        self.assertIn("PLATFORMS ?= linux/amd64,linux/arm64", self.makefile)
        self.assertIn("--metadata-file dist/image-metadata.json", self.makefile)
        self.assertRegex(self.makefile, r"\$\(if \$\(PUSH\),--push,\)")

    def test_base_is_pinned_by_digest(self):
        self.assertRegex(self.dockerfile, r"ARG BASE=ubuntu:[0-9.]+@sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
