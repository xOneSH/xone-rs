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
    (d / "ci").mkdir()
    (d / "ci" / "public-snapshot-exclude.txt").write_text("docs/plans/\ndocs/prompts/\n")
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

    def test_exclude_list_file_drives_default_scope(self):
        pages = {"docs/evm2/p.md": "#12\n", "ci/public-snapshot-exclude.txt": "# c\ndocs/evm2/\n"}
        d, _ = tree(pages)
        self.assertEqual(run(d).returncode, 0)
        (d / "ci/public-snapshot-exclude.txt").write_text("docs/other/\n")
        self.assertEqual(run(d).returncode, 1)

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

    def test_upstream_pull_request_citations_are_allowed_only_in_their_file(self):
        d, _ = tree({"docs/pq/hybrid-kem.md": "Draft in bnb-chain/BEPs PR 708, still open.\n"})
        self.assertEqual(run(d).returncode, 0, run(d).stdout)
        d, _ = tree({"docs/pq/other.md": "Draft in bnb-chain/BEPs PR 708, still open.\n"})
        self.assertEqual(run(d).returncode, 1)
        d, _ = tree({"docs/pq/hybrid-kem.md": "Our own PR 708 and the draft in bnb-chain/BEPs PR 708.\n"})
        r = run(d)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("PR 708", r.stdout)

    def test_a_single_file_in_the_exclude_list_is_left_out(self):
        d, _ = tree({"docs/audit/inv.md": "Quotes #12 from a plan.\n", "docs/b.md": "Quotes #13.\n"})
        (d / "ci" / "public-snapshot-exclude.txt").write_text("docs/plans/\ndocs/audit/inv.md\n")
        r = run(d)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("docs/b.md:1", r.stdout)
        self.assertNotIn("docs/audit/inv.md", r.stdout)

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



def q(*octets):
    """A dotted quad built from its parts, so no address is written in this file."""
    return ".".join(str(o) for o in octets)


DOMAIN = "xdc" + "india.com"  # the project's own domain
LAB = "xdc" + "02"  # a numbered lab host token


class NetworkIdentities(unittest.TestCase):
    """IPv4 literals and internal host names: the default scope and --full."""

    def assert_hit(self, pages, kind, needle, *extra):
        d, _ = tree(pages)
        r = run(d, *extra)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(f"{kind}: {needle}", r.stdout)

    def assert_clean(self, pages, *extra):
        d, _ = tree(pages)
        r = run(d, *extra)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_public_looking_address_fails_in_both_modes(self):
        ip = q(52, 17, 9, 200)
        self.assert_hit({"docs/ops/a.md": f"Connect to {ip}:30303.\n"}, "ipv4 literal", ip)
        self.assert_hit({"docs/ops/a.md": f"Connect to {ip}:30303.\n"}, "ipv4 literal", ip, "--full")
        self.assert_hit({"crates/a/src/lib.rs": f'let h = "{ip}"; // lab\n'}, "ipv4 literal", ip, "--full")
        self.assert_hit({"ops/run.sh": f"HOST={ip}\n"}, "ipv4 literal", ip, "--full")

    def test_special_purpose_blocks_pass(self):
        for oct_ in ((127, 0, 0, 1), (127, 3, 4, 5), (0, 0, 0, 0), (0, 1, 2, 3), (255, 255, 255, 255), (10, 1, 2, 3),
                     (172, 16, 0, 1), (172, 31, 255, 254), (192, 168, 1, 1), (169, 254, 1, 1), (100, 64, 0, 1),
                     (100, 127, 255, 254), (192, 0, 0, 8), (192, 0, 2, 1), (198, 18, 0, 1), (198, 19, 255, 1),
                     (198, 51, 100, 7), (203, 0, 113, 9), (224, 0, 0, 251), (239, 255, 255, 250), (240, 0, 0, 1)):
            self.assert_clean({"docs/a.md": f"listen on {q(*oct_)}:8545\n"})

    def test_blocks_next_to_the_special_ones_fail(self):
        for oct_ in ((172, 15, 0, 1), (172, 32, 0, 1), (100, 128, 0, 1), (198, 20, 0, 1), (192, 0, 1, 1),
                     (203, 0, 114, 7), (223, 255, 255, 255), (11, 0, 0, 1), (169, 253, 1, 1)):
            self.assert_hit({"docs/a.md": f"node {q(*oct_)}\n"}, "ipv4 literal", q(*oct_))

    def test_known_resolvers_and_the_placeholder_block_pass(self):
        self.assert_clean({"docs/a.md": f"nameserver {q(1, 1, 1, 1)}, {q(8, 8, 8, 8)}, peer {q(1, 2, 3, 4)}\n"})
        self.assert_hit({"docs/a.md": f"nameserver {q(8, 8, 4, 4)}\n"}, "ipv4 literal", q(8, 8, 4, 4))

    def test_not_an_address_passes(self):
        for text in (f"oid {q(1, 3, 6, 1)}.4.1", f"version v{q(52, 1, 2, 3)}", f"x{q(52, 1, 2, 3)}", f"{q(52, 1, 2, 3)}.5",
                     "256.1.1.1", "52.1.2.300", "052.1.2.3", "52.01.2.3", "52.1.2", "a.52.1.2.3", f"1{q(52, 1, 2, 3)}x"):
            self.assert_clean({"docs/a.md": text + "\n"})

    def test_address_at_the_edge_of_text_is_found(self):
        ip = q(52, 17, 9, 200)
        for text in (f"({ip})", f"[{ip}]:80", f"{ip}/24", f"at {ip}.", f"::ffff:{ip}", f"a,{ip},b", f"enode://zz@{ip}:1"):
            self.assert_hit({"docs/a.md": text + "\n"}, "ipv4 literal", ip)

    def test_file_keyed_allowance_covers_that_file_only(self):
        self.assert_clean({"docs/pq/standards.md": "BSI section 5.3.4.1 and Table 5.6.\n"}, "--full")
        self.assert_hit({"docs/pq/other.md": "BSI section 5.3.4.1 and Table 5.6.\n"}, "ipv4 literal", "5.3.4.1")
        self.assert_hit({"docs/pq/standards.md": f"and {q(5, 3, 4, 2)}\n"}, "ipv4 literal", q(5, 3, 4, 2))

    def test_lock_files_are_not_scanned_for_addresses_but_other_files_are(self):
        ip = q(52, 17, 9, 200)
        self.assert_clean({"Cargo.lock": f'version = "{ip}"\n', "fuzz/Cargo.lock": f'version = "{ip}"\n'}, "--full")
        self.assert_hit({"Cargo.toml": f'version = "{ip}"\n'}, "ipv4 literal", ip, "--full")

    def test_bootnode_lists_carry_addresses_only_in_enode_urls(self):
        ip, key = q(52, 17, 9, 200), "ab" * 64
        for path in ("ops/bootnodes/net.txt", "crates/xone-node/src/bootnodes/ethereum/net.txt"):
            self.assert_clean({path: f"# a list\nenode://{key}@{ip}:30303\n"}, "--full")
            self.assert_hit({path: f"# the gateway is {ip}\nenode://{key}@{ip}:30303\n"}, "ipv4 literal", ip, "--full")
            self.assert_hit({path: f"enode://{key[:-2]}@{ip}:30303\n"}, "ipv4 literal", ip, "--full")
        self.assert_hit({"ops/other.txt": f"enode://{key}@{ip}:30303\n"}, "ipv4 literal", ip, "--full")

    def test_lab_host_token_fails(self):
        for text in (f"ssh {LAB}", f"on {LAB}.", f"{LAB}:30303", f"({LAB})", f"{LAB}-b", f"'{LAB}'", f"{LAB.upper()} box"):
            self.assert_hit({"docs/ops/a.md": text + "\n"}, "internal host name", LAB.upper() if LAB.upper() in text else LAB)
        self.assert_hit({"crates/a/src/lib.rs": f"// {LAB}\n"}, "internal host name", LAB, "--full")

    def test_account_addresses_and_longer_words_are_not_hosts(self):
        acct = "xdc" + "0" * 39 + "1"
        self.assert_clean({"docs/a.md": f"{acct} and xdc0{'a' * 39} and {LAB}a and {LAB}_1 and a{LAB} and xdc1 and xdc0222\n"})

    def test_hosts_under_the_project_domain_fail(self):
        for host in (f"lab.{DOMAIN}", f"a.b.{DOMAIN}", f"x-1.{DOMAIN}"):
            self.assert_hit({"docs/a.md": f"see https://{host}/page\n"}, "internal host name", host)
        self.assert_hit({"docs/a.md": f"see LAB.{DOMAIN.upper()}\n"}, "internal host name", f"LAB.{DOMAIN.upper()}")
        self.assert_hit({"docs/a.md": f"--x name:secret@lab.{DOMAIN}:443\n"}, "internal host name", f"lab.{DOMAIN}")
        self.assert_hit({"docs/a.md": f"mail me at a@lab.{DOMAIN}:25 (a port)\n"}, "internal host name", f"lab.{DOMAIN}")
        self.assert_hit({"docs/a.md": f"<{DOMAIN}-x> then box-b.{DOMAIN}.\n"}, "internal host name", f"box-b.{DOMAIN}")

    def test_bare_domain_and_mail_addresses_pass(self):
        self.assert_clean({"docs/a.md": f"Contact anil@{DOMAIN}, see https://{DOMAIN}/ or www{DOMAIN}.\n",
                           "CODEOWNERS": f"* anil@{DOMAIN}\n", "crates/a/Cargo.toml": f'authors = ["A <anil@{DOMAIN}>"]\n',
                           "crates/a/src/lib.rs": f"// Copyright A <anil@{DOMAIN}>\n",
                           "docs/b.md": f"Write to ops@mail.{DOMAIN} for access.\n"}, "--full")

    def test_public_services_are_allowed_and_other_hosts_are_not(self):
        sh = 'H="$' + "{H:-stats." + DOMAIN + ':443}"\n'
        self.assert_clean({"docs/a.md": f"ethstats default stats.{DOMAIN}:443, monitor https://skynet.{DOMAIN}/x\n",
                           "ops/run.sh": sh}, "--full")
        self.assert_hit({"docs/a.md": f"see statsx.{DOMAIN} and stats.{DOMAIN}.example\n"}, "internal host name", f"statsx.{DOMAIN}")
        self.assert_clean({"ops/integrations/stereum/xone-follower.yaml": f"apiVersion: xone.{DOMAIN}/v1\n"}, "--full")
        self.assert_hit({"ops/integrations/other.yaml": f"apiVersion: xone.{DOMAIN}/v1\n"}, "internal host name", f"xone.{DOMAIN}", "--full")

    def test_lock_files_are_still_scanned_for_host_names(self):
        self.assert_hit({"Cargo.lock": f'source = "https://lab.{DOMAIN}/index"\n'}, "internal host name", f"lab.{DOMAIN}", "--full")

    def test_excluded_paths_are_not_scanned(self):
        d, _ = tree({"labs/pq/signet/README.md": f"{q(52, 17, 9, 200)} {LAB}\n", "labs/other/README.md": f"{LAB}\n"})
        (d / "ci" / "public-snapshot-exclude.txt").write_text("docs/plans/\nlabs/pq/signet/\n")
        r = run(d, "--full", "--exclude", "labs/pq/signet")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("labs/other/README.md:1", r.stdout)
        self.assertNotIn("labs/pq/signet", r.stdout)

    def test_shipped_exclude_list_leaves_out_the_signet_lab(self):
        listed = [l.split("#")[0].strip() for l in (ROOT / "ci" / "public-snapshot-exclude.txt").read_text().splitlines()]
        self.assertIn("labs/pq/signet/", listed)

    def test_file_named_with_an_issue_number_fails(self):
        for name in ("docs/decisions/5235.md", "docs/notes/issue-12.md", "docs/notes/PR-34-plan.md"):
            d, _ = tree({name: "# a topic\n"})
            r = run(d)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(name + ":0: file name: ", r.stdout)

    def test_file_named_with_a_lab_host_fails(self):
        d, _ = tree({"docs/notes/run-" + "xd" + "c04.md": "# a topic\n"})
        r = run(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(":0: file name: internal host name", r.stdout)

    def test_topic_and_record_number_names_pass(self):
        d, _ = tree({"docs/decisions/0135-storage-architecture.md": "# a\n", "docs/decisions/pq-peer-discovery.md": "# b\n",
                     "docs/research/binary-tree-7864.md": "# c\n", "docs/spec/eip-8408.md": "# d\n"})
        r = run(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_file_name_is_checked_in_the_full_tree_too(self):
        d, _ = tree({"conformance/receipts/GAP-123-run.json": "{}\n"})
        r = run(d, "--full")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("conformance/receipts/GAP-123-run.json:0: file name: tracker id", r.stdout)

    def test_tracker_shorthand_fails(self):
        for text, needle in (("Property (I#3332): any block.\n", "I#3332"), ("P#3688: a capped field count.\n", "P#3688")):
            d, _ = tree({"docs/a.md": text})
            r = run(d)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("issue ref: " + needle, r.stdout)
        d, _ = tree({"crates/a/src/lib.rs": "/// I#3316: any raw transaction.\n"})
        r = run(d, "--full")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/a/src/lib.rs:1: issue ref: I#3316", r.stdout)

    def test_qualified_upstream_refs_and_hex_are_not_tracker_shorthand(self):
        d, _ = tree({"docs/a.md": "See ethereum/execution-apis#907 and XinFinOrg/XDPoSChain#2532, color 0xAP#1 is not one.\n"
                                  "Upstream geth #33445 and leanEthereum/leanVM#1182; IP#1234 and API#555 are words.\n"})
        r = run(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_default_mode_without_an_exclude_file_scans_everything(self):
        d, _ = tree({"docs/a.md": "# Plain words\n"})
        (d / "ci" / "public-snapshot-exclude.txt").unlink()
        r = run(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        (d / "docs" / "plans").mkdir(parents=True)
        (d / "docs" / "plans" / "b.md").write_text("Fixed in P#3101.\n")
        r = run(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("docs/plans/b.md:1: issue ref: P#3101", r.stdout)


if __name__ == "__main__":
    unittest.main()
