"""The public text of a release (SBOM, CBOM, provenance) names no builder path and no private repository.
ci/release.sh is not run here (it builds); its SBOM path rewrite is run on a sample, and the source of the
script is checked for the public repository URL, the public RUSTFLAGS record, the reproducibility wording
and the text gate. ci/gen-cbom.py is run on a one-line tree."""
import json, re, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = (ROOT / "ci/release.sh").read_text()
LEAK_RE = re.compile(r"github\.com[/:][A-Za-z0-9_.-]+/xOneRS|XDCIndia|/mnt/|/root/|/home/|/var/tmp/|/workspace/|/tmp/")


class ReleasePublicText(unittest.TestCase):
    def test_sbom_paths_are_rewritten_to_build(self):
        m = re.search(r"python3 -I - \"bin/xone/xone-sbom.json\" \"\$DIST/\$sbom\" \"\$root\" <<'PY'\n(.*?)\nPY\n", RELEASE, re.S)
        self.assertIsNotNone(m, "the SBOM rewrite step is missing from ci/release.sh")
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            src, dst = d / "in.json", d / "out.json"
            root = "/srv/builder/checkout"
            src.write_text(json.dumps({"components": [{"bom-ref": f"path+file://{root}/crates/xone-net#0.2.20"},
                                                      {"bom-ref": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0"}]}))
            subprocess.run([sys.executable, "-I", "-c", m.group(1), str(src), str(dst), root], check=True)
            text = dst.read_text()
            self.assertIn("path+file:///build/crates/xone-net#0.2.20", text)
            self.assertNotIn(root, text)
            self.assertIn("crates.io-index", text)

    def test_provenance_names_the_public_repository_and_a_public_rustflags(self):
        self.assertNotIn("git remote get-url origin", RELEASE)
        self.assertIn("REPO_URI=${XONE_SOURCE_URI:-https://github.com/xOneSH/xone-rs}", RELEASE)
        self.assertIn('"RUSTFLAGS": e["RUSTFLAGS_PUBLIC"]', RELEASE)
        self.assertNotIn('"RUSTFLAGS": e["RUSTFLAGS"]', RELEASE)
        self.assertIn("RUSTFLAGS changed since the build step", RELEASE)

    def test_reproducibility_is_not_claimed_without_a_recorded_comparison(self):
        self.assertNotIn("two builders produced the same", RELEASE)
        self.assertNotIn("XONE_REPRO_NOTE", RELEASE)
        self.assertIn('"xone:reproducible": e["REPRO_NOTE"]', RELEASE)
        self.assertIn('ci/repro-note.py "$repro_bin" "${XONE_SECOND_BUILDER_SHA256:-}"', RELEASE)

    def test_text_gate_runs_on_sbom_cbom_and_provenance_before_sha256sums(self):
        i = RELEASE.index("leak_re=")
        j = RELEASE.index("sha256sum \"${tarballs[@]}\"")
        self.assertLess(i, j)
        gate = RELEASE[i:j]
        for name in ('"$sbom"', '"$cbom"', 'provenance.json'):
            self.assertIn(name, gate)
        m = re.search(r"leak_re='([^']*)'", gate)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), LEAK_RE.pattern.replace("\\.", "\\."))
        gh = "https://github.com/"   # the private names are joined here so this file holds no private repository URL
        for bad in (gh + "XDCIndia" + "/xOneRS.git", "git+" + gh + "xOne" + "SH/xOne" + "RS.git@v0.2.19",
                    "/mnt/data/xone-wt-rel0219", "--remap-path-prefix=/root/.cargo=/cargo", "/var/tmp/xr-build"):
            self.assertTrue(LEAK_RE.search(bad), bad)
        for good in ("https://github.com/xOneSH/xone-rs", "path+file:///build/crates/xone-net#0.2.20", "xOneRS/v0.2.20 stamp"):
            self.assertFalse(LEAK_RE.search(good), good)

    def cbom(self, *extra):
        with tempfile.TemporaryDirectory() as d:
            tree = Path(d) / "tree.txt"
            tree.write_text("xone v0.2.20 (/x)\n")
            out = subprocess.run([sys.executable, "-I", str(ROOT / "ci/gen-cbom.py"), "--tree", str(tree), *extra],
                                 cwd=ROOT, capture_output=True, text=True, check=True).stdout
        return json.loads(out)["metadata"]["properties"][0]["value"]

    def test_cbom_scope_names_the_pq_tree_only_when_asked(self):
        plain = self.cbom("--target", "x86_64-unknown-linux-musl")
        pq = self.cbom("--target", "x86_64-unknown-linux-musl", "--pq-features", "pq-devnet,rlpx-pq")
        self.assertEqual(plain, "cargo tree --locked -p xone -e normal --target x86_64-unknown-linux-musl")
        self.assertEqual(pq, plain + "; and the same with --features pq-devnet,rlpx-pq")

    def test_release_passes_the_pq_features_to_the_cbom(self):
        self.assertIn('--pq-features "$PQ_FEATURES" > "$DIST/$cbom"', RELEASE)


if __name__ == "__main__":
    unittest.main()
