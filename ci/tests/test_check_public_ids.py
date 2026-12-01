"""Fixtures of ci/check-public-ids.py: each private reference in a throwaway tree must exit 1."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci" / "check-public-ids.py"


FIXED = {"GIT_AUTHOR_DATE": "2026-11-30T12:00:00+0000", "GIT_COMMITTER_DATE": "2026-11-30T12:00:00+0000",
         "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tempfile.gettempdir()}


def git(d, *args):
    """git with fixed dates, so the fixture commit (and its hex digits) is the same on every run."""
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True, check=True,
                          env=FIXED).stdout.strip()


def tree(pages):
    """A git repository with one commit; returns (dir, sha of that commit)."""
    d = Path(tempfile.mkdtemp())
    git(d, "init", "-q")
    (d / "README.md").write_text("# fixture\n")
    git(d, "add", "-A")
    git(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init")
    for name, text in pages.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text)
    return d, git(d, "rev-parse", "HEAD")


def run(d, *extra):
    return subprocess.run(["python3", "-I", str(SCRIPT), "--root", str(d), *extra], capture_output=True, text=True)


class PublicIds(unittest.TestCase):
    def assert_fails(self, pages, needle):
        d, _ = tree(pages)
        r = run(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(needle, r.stdout)

    def test_plain_words_pass(self):
        d, _ = tree({"docs/a.md": "# Snap sync\nFixed by the bounded heal change. See [b](b.md#2-steps).\n",
                     "docs/cli/xone.fish": "complete -c xone -l cache -d 'Megabytes of cache'\n"})
        r = run(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_issue_number_fails(self):
        self.assert_fails({"docs/a.md": "Snap heal (#12) keeps subtree roots.\n"}, "#12")

    def test_word_issue_number_fails(self):
        self.assert_fails({"docs/a.md": "Measured from PR 34.\n"}, "PR 34")

    def test_tracker_prefixes_fail(self):
        for t in ("GAP-1", "SEC-2", "PERF-3", "XSC-4", "XB-5", "XA-6", "XOR-AUD-7", "XOR-INT-8"):
            self.assert_fails({"docs/ops/a.md": f"Done in {t}.\n"}, t)

    def test_help_output_and_schema_are_scanned(self):
        self.assert_fails({"docs/config/schema.json": '{"description": "keep (#56)"}\n'}, "#56")
        self.assert_fails({"docs/cli/completions/_xone": "'--cache[issue #78]'\n"}, "#78")

    def test_ops_markdown_is_scanned_but_not_ops_scripts(self):
        self.assert_fails({"ops/README.md": "Setup steps (#90)\n"}, "#90")
        d, _ = tree({"ops/run.sh": "# resumable (#90)\n", "crates/a/src/lib.rs": "// #90\n"})
        self.assertEqual(run(d).returncode, 0)

    def test_unpublished_dirs_are_skipped(self):
        d, _ = tree({"docs/plans/p.md": "#12\n", "docs/prompts/p.md": "XB-1\n"})
        self.assertEqual(run(d).returncode, 0)

    def test_private_repo_refs_fail(self):
        self.assert_fails({"docs/a.md": "Proof in xOneFixture#80.\n"}, "xOneFixture#80")
        self.assert_fails({"docs/a.md": "[plan](https://github.com/XDCIndia/xOneFixture/issues/1)\n"}, "XDCIndia/xOneFixture")

    def test_private_repo_urls_and_slugs_fail(self):
        for text in ("git clone --bare --filter=blob:none https://github.com/XDCIndia/xOneFixture.git xg",
                     "git clone git@github.com:XDCIndia/xOneFixture.git",
                     "git clone ssh://git@github.com/xOneSH/xOneFixture.git",
                     "see http://github.com/XDCIndia/xOne.Fixture/tree/main",
                     "gh pr list -R XDCIndia/xOneFixture --state all",
                     "a branch of `xOneSH/xOneFixture`"):
            self.assert_fails({"docs/transition.md": text + "\n"}, "private repo")

    def test_public_repo_url_passes(self):
        d, _ = tree({"docs/a.md": "Source: https://github.com/xOneSH/xone-rs and git clone https://github.com/xOneSH/xone-rs.git\n"})
        r = run(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_private_commit_fails_and_other_hex_passes(self):
        d, sha = tree({})
        (d / "docs").mkdir()
        short = next(sha[:n] for n in range(8, 41) if not sha[:n].isdigit() and not sha[:n].isalpha())
        (d / "docs" / "a.md").write_text(f"Measured at `{short}`.\n")
        r = run(d)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(f"private commit: {short}", r.stdout)
        (d / "docs" / "a.md").write_text("Public tag commit `ba5f5fb7`, digest `0d608b64`, fork id 0x3ae0b2e6.\n")
        self.assertEqual(run(d).returncode, 0, run(d).stdout)

    def test_allowlist(self):
        d, _ = tree({"CHANGELOG.md": "As in Besu #12058 and geth #36247; ethereum/go-ethereum#1975; PQAI #1.\n",
                     "docs/ops/first-mint-local.md": "xone --dev --dev.seed 'cold598-#598'\n"})
        r = run(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        d, _ = tree({"docs/ops/other.md": "xone --dev --dev.seed 'cold598-#598'\n"})
        self.assertEqual(run(d).returncode, 1)

    def test_no_commit_is_allowlisted(self):
        self.assertIn("\nALLOW_COMMITS = set()", SCRIPT.read_text())

    def test_full_mode_scans_every_text_file(self):
        pages = {"ops/run.sh": "# resumable (#90)\n", "crates/a/src/lib.rs": "// GAP-9: x\n",
                 "Dockerfile": "# see XB-3\n", "crates/a/Cargo.toml": "# (#91)\n",
                 "conformance/x/go.mod": "module github.com/XDCIndia/xOneFixture/x\n"}
        d, _ = tree(pages)
        self.assertEqual(run(d).returncode, 0)  # default mode: docs and help output only
        r = run(d, "--full")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        for path in pages:
            self.assertIn(path + ":1:", r.stdout)

    def test_full_mode_skips_binary_files_and_excludes(self):
        d, _ = tree({"docs/a.md": "plain\n"})
        (d / "bench").mkdir()
        (d / "bench" / "blob.bin").write_bytes(b"\x00\x01#12 GAP-1\x00")
        (d / "bench" / "latin1.txt").write_bytes("caf\xe9 #12\n".encode("latin-1"))
        (d / "raw").mkdir()
        (d / "raw" / "run.json").write_text('{"note": "#12"}\n')
        (d / "raw.txt").write_text("XB-1\n")
        r = run(d, "--full", "--exclude", "raw", "--exclude", "raw.txt/")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(run(d, "--full", "--exclude", "raw").returncode, 1)

    def test_full_mode_allowlists(self):
        d, _ = tree({"ci/test-check-commits.sh": "mk a $'XOR-INT-01: audit finding\\n\\nRefs #1'\n",
                     "ci/check-public-ids.py": "# fails on GAP-1 and #12\n",
                     "ops/x.html": "<style>.bad{color:#b00}.ok{color:#070}</style>\n",
                     "crates/a/tests/t.rs": "// headers #6 x24, block #130\n"})
        r = run(d, "--full")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        d, _ = tree({"ci/other.sh": "# XOR-INT-01\n"})
        self.assertEqual(run(d, "--full").returncode, 1)

    def test_no_git_history_refuses(self):
        d = Path(tempfile.mkdtemp())
        (d / "README.md").write_text("plain\n")
        self.assertEqual(run(d).returncode, 2)

    def test_git_dir_option_scans_an_archived_tree(self):
        repo, sha = tree({})
        out = Path(tempfile.mkdtemp())
        (out / "README.md").write_text(f"Built from {sha}.\n")
        r = run(out, "--git-dir", str(repo / ".git"))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
