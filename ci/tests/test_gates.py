"""Black-box failure-path checks for CI orchestration; no Rust toolchain required.

The fixture runner test stubs successful compiler/layering dependencies and injects
one failing globals check. It checks the runner's final result, not Rust lint behavior.
"""
from datetime import date
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
RULE_CRATES = (
    "chainspec consensus evm xdcx-precompiles state primitives signer net executor sync snap builder rpc"
).split()


def pinned_toolchain_env(env):
    """These tests run cargo in a throwaway directory, which does not see the repository's rust-toolchain.toml;
    on a host with rustup and no default toolchain cargo then fails there. Run it on the pinned one."""
    if shutil.which("rustup") and "RUSTUP_TOOLCHAIN" not in env:
        pin = tomllib.loads((Path(__file__).resolve().parents[2] / "rust-toolchain.toml").read_text())
        env["RUSTUP_TOOLCHAIN"] = pin["toolchain"]["channel"]
    return env


def executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


class GlobalsGate(unittest.TestCase):
    def run_scan(self, *paths):
        return subprocess.run(
            ["bash", str(ROOT / "ci/check-globals.sh"), *map(str, paths)],
            capture_output=True, text=True, check=False,
        )

    def test_clean_source_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lib.rs"
            path.write_text("pub const VALUE: u8 = 1;\n")
            self.assertEqual(self.run_scan(path).returncode, 0)

    def test_forbidden_global_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lib.rs"
            path.write_text("static mut VALUE: u8 = 0;\n")
            self.assertNotEqual(self.run_scan(path).returncode, 0)

    def test_missing_input_is_not_a_clean_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_scan(Path(directory) / "absent.rs")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("scan failed", result.stderr)

    def test_default_scope_includes_executor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ci").mkdir()
            shutil.copy2(ROOT / "ci/check-globals.sh", root / "ci/check-globals.sh")
            for name in RULE_CRATES:
                path = root / "crates" / ("xone-" + name)
                path.mkdir(parents=True)
                (path / "lib.rs").write_text("pub const VALUE: u8 = 1;\n")
            (root / "crates/xone-executor/lib.rs").write_text("static mut VALUE: u8 = 0;\n")
            result = subprocess.run(
                ["bash", str(root / "ci/check-globals.sh")],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("xone-executor", result.stdout)


class FixtureRunnerGate(unittest.TestCase):
    def run_runner(self, globals_fail):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ci/fixtures/as-conversions").mkdir(parents=True)
            (root / "ci/fixtures/globals-grep").mkdir()
            shutil.copy2(ROOT / "ci/check-fixtures.sh", root / "ci/check-fixtures.sh")
            shutil.copy2(ROOT / "ci/lints-ok.py", root / "ci/lints-ok.py")
            (root / "ci/fixtures/as-conversions/lib.rs").write_text("// expect: as_conversions\n")
            (root / "ci/fixtures/globals-grep/global.rs").write_text("static mut X: u8 = 0;\n")
            (root / "ci/rule2.clippy.toml").write_text("")
            (root / "Cargo.toml").write_text("[workspace.lints.rust]\nunsafe_code = 'forbid'\n")
            for name in RULE_CRATES:
                path = root / "crates" / ("xone-" + name)
                path.mkdir(parents=True)
                (path / "clippy.toml").write_text("")
                (path / "Cargo.toml").write_text("[lints]\nworkspace = true\n")
            executable(root / "ci/check-layering.sh", "#!/usr/bin/env bash\nexit 0\n")
            executable(root / "ci/check-globals.sh", "#!/usr/bin/env bash\n"
                       "if [ $# -gt 0 ]; then exit 1; fi\n"
                       "exit " + ("1" if globals_fail else "0") + "\n")
            executable(root / "tools/cargo", "#!/usr/bin/env bash\n"
                       "for arg in \"$@\"; do\n"
                       "  case \"$arg\" in\n"
                       "    */_control/Cargo.toml) exit 0 ;;\n"
                       "    */as-conversions/Cargo.toml) echo as_conversions >&2; exit 1 ;;\n"
                       "  esac\n"
                       "done\nexit 0\n")
            env = os.environ.copy()
            env["PATH"] = str(root / "tools") + os.pathsep + env["PATH"]
            return subprocess.run(
                ["bash", str(root / "ci/check-fixtures.sh")],
                env=env, capture_output=True, text=True, check=False,
            )

    def test_positive_control(self):
        result = self.run_runner(False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_real_globals_failure_fails_runner(self):
        result = self.run_runner(True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("FAIL  check-globals", result.stdout)


class DependencyPolicyGate(unittest.TestCase):
    def test_premerge_runs_dependency_advisories(self):
        result = subprocess.run(
            ["make", "-n", "premerge", "PYTHON=python3"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn(
            "cargo deny --locked check advisories licenses sources bans",
            result.stdout.splitlines(),
        )
        self.assertIn("python3 -I ci/check-advisory-review-dates.py", result.stdout.splitlines())

    def review_errors(self, date_entries, today):
        check = runpy.run_path(str(ROOT / "ci/check-advisory-review-dates.py"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ci").mkdir()
            (root / ".cargo").mkdir()
            (root / "deny.toml").write_text(
                '[advisories]\nignore = [{ id = "RUSTSEC-2000-0001", reason = "fixture" }]\n'
            )
            (root / ".cargo/audit.toml").write_text(
                '[advisories]\nignore = ["RUSTSEC-2000-0001", "RUSTSEC-2000-0002"]\n'
            )
            (root / "ci/advisory-review-dates.toml").write_text(date_entries)
            return check["review_errors"](root, today)

    def test_expired_review_dates_fail_once_per_advisory(self):
        entries = "RUSTSEC-2000-0001 = 2000-01-01\nRUSTSEC-2000-0002 = 2000-01-02\n"
        self.assertEqual(self.review_errors(entries, date(2000, 1, 1)), [])
        self.assertEqual(self.review_errors(entries, date(2000, 1, 2)), [
            "RUSTSEC-2000-0001: review date 2000-01-01 has passed",
        ])

    def test_missing_review_date_fails_for_audit_only_ignore(self):
        errors = self.review_errors("RUSTSEC-2000-0001 = 2000-01-01\n", date(2000, 1, 1))
        self.assertEqual(errors, [
            "RUSTSEC-2000-0002: missing or invalid review date in advisory-review-dates.toml",
        ])


class UnsafeAuditDrift(unittest.TestCase):
    def run_drift(self, fresh_extra=""):
        table = ("| crate | version | unsafe count | FFI | reason | owner review |\n"
                 "|---|---|---|---|---|---|\n| aes | 0.8.4 | 110 | no | via x | pending |\n")
        with tempfile.TemporaryDirectory() as d:
            fresh, kept = Path(d) / "fresh.md", Path(d) / "kept.md"
            fresh.write_text(table + fresh_extra)
            kept.write_text(table)
            return subprocess.run(["python3", "-I", str(ROOT / "ci/unsafe-audit-drift.py"), str(fresh), str(kept)],
                                  capture_output=True, text=True, check=False)

    def test_same_table_passes(self):
        self.assertEqual(self.run_drift().returncode, 0)

    def test_new_package_fails(self):
        r = self.run_drift("| evil | 1.0.0 | 5 | no | via y | pending |\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("evil", r.stderr)


class ReleaseTreeFeatureCheck(unittest.TestCase):
    """Exercise the tree checks before the stub build stops the run."""
    def run_check(self, tree, target_tree=None):
        with tempfile.TemporaryDirectory() as d:
            executable(Path(d) / "cargo", """#!/bin/sh
[ "$1" = tree ] || exit 1
case " $* " in
    *" --target x86_64-unknown-linux-musl "*) printf '%s\\n' "$TEST_RELEASE_TARGET_TREE" ;;
    *) printf '%s\\n' "$TEST_RELEASE_TREE" ;;
esac
""")
            env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}", TEST_RELEASE_TREE=tree,
                       TEST_RELEASE_TARGET_TREE=tree if target_tree is None else target_tree)
            return subprocess.run(["bash", str(ROOT / "ci/check-release-tree.sh")], env=env,
                                  capture_output=True, text=True, check=False)

    def test_mutants_feature_fails(self):
        r = self.run_check('xone v0.1.0\nxone-db v0.1.0\nxone-db feature "mutants"')
        self.assertIn("FAIL (a)", r.stdout)
        self.assertNotEqual(r.returncode, 0)

    def test_fault_injection_feature_fails(self):
        r = self.run_check('xone-db feature "fault-injection"')
        self.assertIn("FAIL (a)", r.stdout)

    def test_proptest_in_the_normal_tree_fails(self):
        for crate in ("proptest v1.5.0", "arbitrary v1.3.2", "quickcheck v1.0.3"):
            r = self.run_check(crate)
            self.assertIn("FAIL (e)", r.stdout, crate)
            self.assertNotEqual(r.returncode, 0)

    def test_clean_tree_passes_check_a(self):
        r = self.run_check('xone v0.1.0\nxone-db feature "default"')
        self.assertIn("ok   (a)", r.stdout)
        self.assertIn("ok   (e)", r.stdout)

    def test_pq_devnet_feature_fails(self):
        r = self.run_check('xone v0.1.0\nxone-evm feature "pq-devnet"')
        self.assertIn("FAIL (a): forbidden feature or crate in the release tree:", r.stdout.splitlines())

    def test_pq_libraries_fail(self):
        for name in (
            "ml-dsa", "ml-dsa-SIMD", "ml-kem", "slh-dsa", "fips203", "fips204",
            "fips205", "pqcrypto", "oqs", "libcrux", "pqc_", "lean_xmss",
            "lean_vm", "lean_sphincs", "leansig", "xmss",
        ):
            with self.subTest(name=name):
                r = self.run_check(f"xone v0.1.0\n{name} v0.1.0")
                self.assertIn(f"FAIL (g): PQ library in the host release tree: {name} v0.1.0",
                              r.stdout.splitlines())
                self.assertIn(f"FAIL (g): PQ library in the x86_64-unknown-linux-musl release tree: {name} v0.1.0",
                              r.stdout.splitlines())

    def test_pq_library_in_target_tree_only_fails(self):
        host = "xone v0.1.0\ntikv-jemallocator v0.6.0"
        r = self.run_check(host, f"{host}\nml-dsa v0.1.0")
        self.assertIn("ok   (g) host release tree: no PQ libraries", r.stdout.splitlines())
        self.assertIn("FAIL (g): PQ library in the x86_64-unknown-linux-musl release tree: ml-dsa v0.1.0",
                      r.stdout.splitlines())

    def test_empty_pq_tree_fails(self):
        r = self.run_check("")
        self.assertIn("FAIL (g): host release tree has no xone root", r.stdout.splitlines())

    def test_clean_tree_passes_pq_gate(self):
        r = self.run_check("xone v0.1.0\ntikv-jemallocator v0.6.0")
        self.assertIn("ok   (g) host release tree: no PQ libraries", r.stdout.splitlines())
        self.assertIn("ok   (g) x86_64-unknown-linux-musl release tree: no PQ libraries",
                      r.stdout.splitlines())


class ReleaseTreeMissingBinary(unittest.TestCase):
    """Step (b) fails when the build leaves no binary, and reads the binary from CARGO_TARGET_DIR."""
    def run_check(self, binary):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            executable(root / "bin" / "cargo", """#!/bin/sh
case "$1" in
    tree) printf 'xone v0.1.0\\ntikv-jemallocator v0.6.0\\n' ;;
    build) exit 0 ;;
    *) exit 1 ;;
esac
""")
            target = root / "target"
            (target / "release").mkdir(parents=True)
            if binary:
                executable(target / "release" / "xone", "#!/bin/sh\necho 'xone 0.1.0 (abc1234)'\n")
            env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", CARGO_TARGET_DIR=str(target))
            return subprocess.run(["bash", str(ROOT / "ci/check-release-tree.sh")], env=env,
                                  capture_output=True, text=True, check=False)

    def test_missing_binary_fails_step_b(self):
        r = self.run_check(False)
        self.assertIn("FAIL (b): release binary", r.stdout)
        self.assertNotIn("ok   (b)", r.stdout)
        self.assertNotEqual(r.returncode, 0)

    def test_binary_in_cargo_target_dir_passes_step_b(self):
        r = self.run_check(True)
        self.assertIn("ok   (b)", r.stdout)
        self.assertNotIn("FAIL (b)", r.stdout)


class LocBudgetGate(unittest.TestCase):
    def run_loc(self, lines, ceiling):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/xone-consensus"]\n')
            crate = root / "crates/xone-consensus"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text('[package]\nname = "xone-consensus"\nversion = "0.0.0"\nedition = "2021"\n')
            (crate / "src/lib.rs").write_text("// comment\n\n" + "pub fn f() {}\n" * lines
                                              + "#[cfg(test)]\nmod t {\n    fn x() {}\n}\n")
            budget = root / "budget.toml"
            budget.write_text(f"[ceiling]\nxone-consensus = {ceiling}\n")
            return subprocess.run(
                ["python3", "-I", str(ROOT / "ci/loc.py"), "--root", str(root), "--budget", str(budget)],
                capture_output=True, text=True, check=False, env=pinned_toolchain_env(dict(os.environ)))

    def test_at_ceiling_passes(self):
        r = self.run_loc(10, 10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("| xone-consensus | 10 |", r.stdout)

    def test_feature_gated_test_support_is_not_prod(self):
        gated = '#[cfg(any(test, feature = "testkit"))]\n/// doc\npub fn a(\n    x: u8,\n) -> u8 {\n    x\n}\n'
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "lib.rs"
            f.write_text("pub fn p() {}\n" + gated + "pub fn q() {}\n")
            r = subprocess.run(["python3", "-I", "-c",
                                f"import sys; sys.argv=['x','--root','/nonexistent']; "
                                f"src=open('{ROOT}/ci/loc.py').read().rsplit('main(sys.argv',1)[0]; exec(src); "
                                f"print(count('{f}'))"], capture_output=True, text=True, check=False)
        self.assertEqual(r.stdout.strip(), "(2, 5)", r.stdout + r.stderr)

    def test_over_ceiling_fails(self):
        r = self.run_loc(11, 10)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("OVER BUDGET xone-consensus", r.stderr)


class OracleAccessGate(unittest.TestCase):
    def run_check(self, key):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "out"
            env = {k: v for k, v in os.environ.items() if k != "GETH_XDC_DEPLOY_KEY"}
            env["GITHUB_OUTPUT"] = str(out)
            if key:
                env["GETH_XDC_DEPLOY_KEY"] = key
            r = subprocess.run(["bash", str(ROOT / "ci/check-oracle-access.sh")],
                               env=env, capture_output=True, text=True, check=False)
            return r, out.read_text()

    def test_missing_key_is_not_qualified_and_green(self):
        r, out = self.run_check(None)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not qualified", r.stdout)
        self.assertEqual(out.strip(), "available=false")

    def test_key_present_qualifies_without_printing_it(self):
        r, out = self.run_check("SECRET-VALUE")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(out.strip(), "available=true")
        self.assertNotIn("SECRET-VALUE", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()


class PqProfileDepReceipts(unittest.TestCase):
    """ci/pq-profile-dep-receipts.sh against a throwaway repository and a stub cargo (no Rust toolchain)."""
    LAB = ("keccak256 v0.1.0 (https://github.com/leanEthereum/leanVM?rev=c61a17c4#c61a17c4)\n"
           "lean_xmss v0.1.0 (https://github.com/leanEthereum/leanVM?rev=c61a17c4#c61a17c4)\n"
           "xone-pq-profile v0.1.0 (@ROOT/crates/xone-pq-profile)")
    LEAK = "lean_xmss v0.1.0 (https://github.com/leanEthereum/leanVM?rev=c61a17c4#c61a17c4)"
    CARGO = """#!/bin/sh
case "$1" in -V) echo "cargo 0.0.0 (stub)"; exit 0 ;; tree) ;; *) exit 1 ;; esac
case " $* " in
    *" --offline "*) echo "error: failed to get lean_xmss: unable to update leanVM" >&2; exit 101 ;;
    *" -p xone-pq-profile "*|*" pq-profiles-lab "*) printf '%s\\n' "$TEST_LAB_TREE" | sed "s#@ROOT#$PWD#g" ;;
    *) printf 'xone v0.1.0 (%s/bin/xone)\\nserde v1.0.0\\n' "$PWD"
       if [ -n "$TEST_LEAK" ]; then case " $* " in *"$TEST_LEAK"*) printf '%s\\n' "$TEST_LEAK_LINE" ;; esac; fi ;;
esac
"""

    def run_receipts(self, parent, lab_tree=LAB, leak="", dirty=False, allow_dirty=False, out=None, extra_tool=None):
        root = Path(parent) / "repo"
        (root / "ci").mkdir(parents=True)
        shutil.copy2(ROOT / "ci/pq-profile-dep-receipts.sh", root / "ci/pq-profile-dep-receipts.sh")
        (root / "Cargo.lock").write_text('[[package]]\nname = "lean_xmss"\nversion = "0.1.0"\n'
                                         'source = "git+https://github.com/leanEthereum/leanVM?rev=c61a17c4#c61a17c4"\n')
        (root / ".gitignore").write_text("target\n")
        git = ["git", "-C", str(root), "-c", "user.name=fixture", "-c", "user.email=fixture@example.com"]
        subprocess.run(git + ["init", "-q"], check=True)
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-qm", "fixture"], check=True)
        if dirty:
            (root / "untracked").write_text("x\n")
        tools, tmp = Path(parent) / "tools", Path(parent) / "tmp"
        tmp.mkdir()
        executable(tools / "cargo", self.CARGO)
        executable(tools / "rustc", "#!/bin/sh\necho 'rustc 0.0.0 (stub)'\n")
        if extra_tool:
            executable(tools / extra_tool[0], extra_tool[1])
        env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", TMPDIR=str(tmp),
                   CARGO_HOME=str(Path(parent) / "cargo-home"), TEST_LAB_TREE=lab_tree,
                   TEST_LEAK=leak, TEST_LEAK_LINE=self.LEAK)
        for name in ("PQ_RECEIPTS_ALLOW_DIRTY", "XONE_TARGETS", "BASE"):
            env.pop(name, None)
        if allow_dirty:
            env["PQ_RECEIPTS_ALLOW_DIRTY"] = "1"
        args = ["bash", str(root / "ci/pq-profile-dep-receipts.sh")] + ([out] if out else [])
        r = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
        return r, list(tmp.iterdir())

    def test_clean_tree_passes_with_every_release_variant(self):
        with tempfile.TemporaryDirectory() as d:
            r, left = self.run_receipts(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        lines = r.stdout.splitlines()
        self.assertIn("dirty\tno", lines)
        self.assertIn("pq-profile-dep-receipts: PASS", lines)
        for t in ("host", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"):
            self.assertIn(f"## xone, -pq release, {t}: cargo tree --locked -p xone -e normal,build "
                          f"--features pq-devnet,rlpx-pq{'' if t == 'host' else ' --target ' + t}", lines)
        self.assertNotIn("no release profile", r.stdout)
        self.assertIn("result\tfails: a locked release resolution needs a git checkout that is not cached", lines)
        self.assertEqual(left, [], "temporary CARGO_HOME left behind")

    def test_tree_digest_is_the_same_from_any_checkout(self):
        digests = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as d:
                r, _left = self.run_receipts(d)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertNotIn(d, r.stdout)
                digests.append([l for l in r.stdout.splitlines() if l.startswith("tree sha256")])
        self.assertEqual(len(digests[0]), 9)
        self.assertEqual(digests[0], digests[1])

    def test_lab_crate_in_a_release_tree_fails(self):
        for leak in (" -p xone ", "pq-devnet,rlpx-pq", "--target aarch64-unknown-linux-musl"):
            with self.subTest(leak=leak), tempfile.TemporaryDirectory() as d:
                r, left = self.run_receipts(d, leak=leak)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("FAIL: lab crates in this tree:", r.stdout.splitlines())
                self.assertIn("pq-profile-dep-receipts: FAIL", r.stdout.splitlines())
                self.assertEqual(left, [])

    def test_lab_feature_must_resolve_only_the_allowed_crates(self):
        cases = {"FAIL: a lab crate other than lean_xmss and keccak256:":
                 self.LAB + "\nlean_vm v0.1.0 (https://github.com/leanEthereum/leanVM?rev=c61a17c4#c61a17c4)",
                 "FAIL: the lab feature resolves no lab crate": "xone-pq-profile v0.1.0 (@ROOT/crates/xone-pq-profile)"}
        for message, lab in cases.items():
            with self.subTest(message=message), tempfile.TemporaryDirectory() as d:
                r, _left = self.run_receipts(d, lab_tree=lab)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(message, r.stdout.splitlines())

    def test_dirty_tree_fails_unless_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            r, _left = self.run_receipts(d, dirty=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("dirty tree", r.stderr)
            self.assertFalse((Path(d) / "repo/target/pq-receipts").exists())
        with tempfile.TemporaryDirectory() as d:
            r, _left = self.run_receipts(d, dirty=True, allow_dirty=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("dirty\tyes", r.stdout.splitlines())

    def test_output_inside_the_repository_does_not_dirty_the_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            r, _left = self.run_receipts(d, out=str(Path(d) / "repo/receipts"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("dirty\tno", r.stdout.splitlines())

    def test_temporary_cargo_home_is_removed_on_error(self):
        with tempfile.TemporaryDirectory() as d:
            r, left = self.run_receipts(d, extra_tool=("ln", "#!/bin/sh\nexit 1\n"))
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(left, [])
