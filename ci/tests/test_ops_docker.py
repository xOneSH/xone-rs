"""File-content checks of the multi-arch image build; docker cannot run in CI here."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class MultiArchImage(unittest.TestCase):
    dockerfile = (ROOT / "Dockerfile").read_text()
    makefile = (ROOT / "Makefile").read_text()
    release = (ROOT / "ci/release.sh").read_text()

    def test_each_platform_takes_its_own_tarball(self):
        # a default on the ARG line wins over the platform's value under BuildKit
        self.assertRegex(self.dockerfile, r"(?m)^ARG TARGETARCH$")
        self.assertIn('case "${TARGETARCH:-amd64}" in', self.dockerfile)
        self.assertRegex(self.dockerfile, r"amd64\) arch=x86_64")
        self.assertRegex(self.dockerfile, r"arm64\) arch=aarch64")
        self.assertIn('sha256sum -c -', self.dockerfile)

    def test_release_builds_both_tarballs(self):
        self.assertRegex(self.release, r"x86_64-unknown-linux-musl aarch64-unknown-linux-musl")

    def test_image_is_built_by_make_image_and_pushed_only_by_make_publish(self):
        # one checked build path (ci/build-image.sh) and one signed push path (ci/publish.sh);
        # no bare `docker buildx build --push` target
        self.assertRegex(self.makefile, r"(?m)^image:\n\tci/build-image\.sh ")
        self.assertRegex(self.makefile, r"(?m)^publish:")
        self.assertIn("ci/publish.sh", self.makefile)
        self.assertNotIn("docker-multiarch", self.makefile)
        self.assertNotRegex(self.makefile, r"docker buildx build[^\n]*--push|\$\(IMAGE\)")

    def test_final_stage_only_copies_so_arm64_needs_no_qemu(self):
        stages = re.split(r"(?m)^FROM ", self.dockerfile)
        self.assertTrue(stages[1].startswith("--platform=$BUILDPLATFORM "))
        self.assertNotRegex(stages[-1], r"(?m)^RUN ")
        self.assertRegex(stages[-1], r"(?m)^USER 10001:10001$")

    def test_labels_name_xonesh_and_the_repo_licence_without_a_source(self):
        cargo = (ROOT / "Cargo.toml").read_text()
        self.assertIn('license = "AGPL-3.0-or-later"', cargo)
        for label in ('org.opencontainers.image.vendor="xOneSH"',
                      'org.opencontainers.image.url="https://xone.sh"',
                      'org.opencontainers.image.licenses="AGPL-3.0-or-later AND LGPL-3.0-or-later"',
                      'org.opencontainers.image.revision="${REVISION}"'):
            self.assertIn(label, self.dockerfile)
        self.assertNotIn("org.opencontainers.image.source", self.dockerfile)

    def test_build_image_never_pushes(self):
        script = (ROOT / "ci/build-image.sh").read_text()
        self.assertNotRegex(script, r"buildx build[^\n]*--push")
        self.assertIn("type=oci,dest=", script)
        self.assertIn("ci/verify-image.sh", script)
        self.assertIn("ci/build-image.sh", self.release)

    def test_base_is_pinned_by_digest(self):
        self.assertRegex(self.dockerfile, r"ARG BASE=ubuntu:[0-9.]+@sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
