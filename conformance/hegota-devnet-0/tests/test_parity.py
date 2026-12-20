"""Run: cd conformance/hegota-devnet-0 && python3 -m unittest discover -s tests"""
import contextlib, copy, hashlib, io, json, os, stat, subprocess, sys, tempfile, tomllib, unittest
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import parity  # noqa: E402

DOC = tomllib.loads((HERE / "manifest.toml").read_text())
RUNTIME = bytes(range(1, 40))
INIT = b"\x60\x00" + RUNTIME


def sources(tmp, doc):
    """Fake upstream copies whose digests the manifest copy below is rewritten to match."""
    root = Path(tmp)
    fdir = doc["fixtures"]["source_dir"]
    fork = "".join(f"{c['address']}\n    type: ClassVar[int] = {c['request_type']}\n" for c in doc["contract"]).encode()
    eip = f"runtime {RUNTIME.hex()}".encode()
    files = {"eip/EIPS/eip-8483.md": eip, f"eels/{doc['spec']['eels_fork_file']}": fork}
    for c in doc["contract"]:
        files[f"sysasm/{c['sysasm_runtime']}"] = RUNTIME.hex().encode()
        files[f"sysasm/{c['sysasm_initcode']}"] = INIT.hex().encode()
        files[f"eels/{fdir}/{c['eels_deploy']}"] = json.dumps({"initcode": "0x" + INIT.hex()}).encode()
        c.update(runtime_len=len(RUNTIME), runtime_sha256=hashlib.sha256(RUNTIME).hexdigest(),
                 initcode_len=len(INIT), initcode_sha256=hashlib.sha256(INIT).hexdigest())
    for f in doc["fixture"]:
        body = "".join(f"def {t}(\n" for t in f["tests"]).encode()
        files[f"eels/{fdir}/{f['file']}"] = body
        f["sha256"] = hashlib.sha256(body).hexdigest()
    doc["spec"]["eip8483_sha256"] = hashlib.sha256(eip).hexdigest()
    doc["spec"]["eels_fork_file_sha256"] = hashlib.sha256(fork).hexdigest()
    for p, b in files.items():
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_bytes(b)
    return parity.Sources(root, doc["spec"], fetch=False)


class Parity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.doc = copy.deepcopy(DOC)
        self.src = sources(self.tmp.name, self.doc)

    def tearDown(self):
        self.tmp.cleanup()

    def test_manifest_keeps_eip8355_out_of_ethereum_mode(self):
        self.assertNotIn(8355, DOC["meta"]["ethereum_mode_eips"])
        self.assertIn(8355, DOC["meta"]["forbidden_in_ethereum_mode"])
        self.assertEqual(DOC["meta"]["mode"], "ethereum")

    def test_eip8355_in_ethereum_mode_is_refused(self):
        self.doc["meta"]["ethereum_mode_eips"].append(8355)
        with self.assertRaises(SystemExit):
            parity.check_mode(self.doc)

    def test_runner_exits_2_on_refused_manifest(self):
        text = (HERE / "manifest.toml").read_text().replace("8141, 7851, 8151]", "8141, 7851, 8151, 8355]")
        m = Path(self.tmp.name) / "m.toml"
        m.write_text(text)
        self.assertEqual(parity.main(["run", "--out", self.tmp.name + "/o", "--manifest", str(m), "--offline"]), 2)

    def test_agreeing_contract_bytes_are_source_read_not_pass(self):
        rows = parity.contract_rows(self.doc, self.src)
        self.assertEqual({r["status"] for r in rows}, {"source-read"})

    def test_changed_runtime_bytes_fail(self):
        self.doc["contract"][0]["runtime_sha256"] = "00" * 32
        self.assertEqual(parity.contract_rows(self.doc, self.src)[0]["status"], "fail")

    def test_missing_source_is_blocked(self):
        os.remove(Path(self.tmp.name) / "eip/EIPS/eip-8483.md")
        self.assertEqual({r["status"] for r in parity.contract_rows(self.doc, self.src)}, {"blocked"})

    def test_every_fixture_counted_and_blocked_without_release(self):
        rows = parity.fixture_rows(self.doc, self.src)
        self.assertEqual(len(rows), sum(len(f["tests"]) for f in DOC["fixture"]))
        self.assertTrue(all(r["status"] == "blocked" for r in rows))

    def test_fixture_source_drift_fails(self):
        self.doc["fixture"][0]["sha256"] = "00" * 32
        rows = parity.fixture_rows(self.doc, self.src)
        self.assertEqual({r["status"] for r in rows[:len(self.doc['fixture'][0]['tests'])]}, {"fail"})

    def fake_xone(self, passed):
        p = Path(self.tmp.name) / "xone"
        p.write_text(f"#!/bin/sh\necho '1 case(s) run, {1 if passed else 0} passed, {0 if passed else 1} failed' >&2\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
        return str(p)

    def released(self, passed):
        self.doc["fixtures"]["release_tag"] = "tests-hegota-devnet@v0"
        self.doc["meta"]["xoners_eip8483"] = True
        fx = Path(self.tmp.name) / "fx"
        fx.mkdir()
        for f in self.doc["fixture"]:
            for t in f["tests"]:
                (fx / f"{t}.json").write_text("{}")
        return parity.fixture_rows(self.doc, self.src, self.fake_xone(passed), fx)

    def test_executed_fixture_passes_only_when_xone_passes(self):
        self.assertEqual({r["status"] for r in self.released(True)}, {"pass"})

    def test_executed_fixture_failure_is_fail(self):
        self.assertEqual({r["status"] for r in self.released(False)}, {"fail"})

    def test_comparison_never_passes_without_a_paired_run(self):
        rows = parity.comparison_rows(self.doc, docker="")
        self.assertEqual({r["status"] for r in rows}, {"blocked"})
        self.assertTrue(all("no container runtime" in r["detail"] for r in rows))
        self.assertEqual(len(rows), 4)

    def test_pins_keep_previous_values_and_new_cases_are_counted(self):
        sp = DOC["spec"]
        self.assertEqual(sp["eip8483_commit"][:8], "c589aaac")
        self.assertEqual(sp["eip8483_commit_previous"][:8], "03b1c726")
        self.assertEqual(sp["eip7851_commit"][:8], "7620737a")
        self.assertEqual(sp["eip7851_commit_previous"][:8], "3e077bf4")
        rows = parity.case_rows(DOC)
        self.assertEqual([r["name"] for r in rows], [c["id"] for c in DOC["case"]])
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(r["expected"] for r in rows))
        st = {r["name"]: r["status"] for r in rows}
        self.assertEqual(st["H0-8483-BAL-03"], "source-read")
        detail = {r["name"]: r["detail"] for r in rows}
        for wired in ("H0-8483-BAL-01", "H0-8483-BAL-02", "H0-7851-01", "H0-7851-02", "H0-7851-03"):
            self.assertEqual(st[wired], "blocked")
            self.assertIn("pass --run-cases", detail[wired])
        # every case runs a test or records a finding: none is a blocked row with no test behind it
        self.assertTrue(all(c.get("test") or c.get("finding") for c in DOC["case"]))

    def test_wired_case_reports_pass_or_fail(self):
        for code, want in ((0, "pass"), (1, "fail")):
            doc = {"case": [{"id": "X", "eip": 1, "title": "t", "expected": "e", "test": "cargo test x"}]}
            with mock.patch.object(parity.subprocess, "run", return_value=mock.Mock(returncode=code)):
                self.assertEqual(parity.case_rows(doc, run=True)[0]["status"], want)
        self.assertEqual(parity.engine_api_rows(DOC)[0]["status"], "blocked")

    def test_unpublished_client_is_blocked(self):
        rows = {r["name"]: r["status"] for r in parity.client_rows(self.doc)}
        self.assertEqual(rows["lighthouse"], "blocked")
        self.assertEqual(rows["geth"], "source-read")


def stub_xone(tmp, stderr, code=0):
    """A stand-in for `xone evm blocktest` that prints `stderr` and exits with `code`."""
    p = Path(tmp) / "xone-stub"
    p.write_text(f"#!/bin/sh\ncat >&2 <<'EOF'\n{stderr}\nEOF\nexit {code}\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


PASSING = "blocktest: 1 file(s), 1 case(s) run, 1 passed, 0 failed, 0 unreadable file(s)"


class ModeGuard(unittest.TestCase):
    """The EIP-8355 refusal must not depend on the manifest it validates."""

    def setUp(self):
        self.doc = copy.deepcopy(DOC)
        self.doc["meta"]["ethereum_mode_eips"].append(8355)

    def refused(self):
        with self.assertRaises(SystemExit):
            parity.check_mode(self.doc)

    def test_shipped_manifest_is_accepted(self):
        self.assertIsNone(parity.check_mode(copy.deepcopy(DOC)))

    def test_emptied_forbidden_list_does_not_turn_the_guard_off(self):
        self.doc["meta"]["forbidden_in_ethereum_mode"] = []
        self.refused()

    def test_other_mode_does_not_turn_the_guard_off(self):
        self.doc["meta"]["mode"] = "xdc"
        self.refused()

    def test_other_mode_is_refused_even_without_a_forbidden_eip(self):
        self.doc["meta"]["ethereum_mode_eips"].remove(8355)
        self.doc["meta"]["mode"] = "xdc"
        self.refused()

    def test_missing_or_scalar_eip_list_is_refused_not_a_traceback(self):
        del self.doc["meta"]["forbidden_in_ethereum_mode"]
        self.refused()
        self.doc["meta"]["forbidden_in_ethereum_mode"] = 8355
        self.refused()

    def test_missing_mode_is_refused(self):
        del self.doc["meta"]["mode"]
        self.refused()

    def test_string_entry_is_refused(self):
        self.doc["meta"]["ethereum_mode_eips"] = [8483, "8355"]
        self.refused()

    def test_bool_entry_is_refused(self):
        self.doc["meta"]["ethereum_mode_eips"] = [True]
        self.refused()

    def test_forbidden_list_that_is_not_a_list_is_refused(self):
        self.doc["meta"]["ethereum_mode_eips"] = [8483]
        self.doc["meta"]["forbidden_in_ethereum_mode"] = "8355"
        self.refused()

    def test_manifest_can_add_to_the_forbidden_set(self):
        self.doc["meta"]["ethereum_mode_eips"] = [8483, 9999]
        self.doc["meta"]["forbidden_in_ethereum_mode"] = [8355, 9999]
        self.refused()

    def test_runner_exits_2_on_each_bypass(self):
        text = (HERE / "manifest.toml").read_text()
        on = text.replace("8141, 7851, 8151]", "8141, 7851, 8151, 8355]")
        bypasses = [on.replace("forbidden_in_ethereum_mode = [8355]", "forbidden_in_ethereum_mode = []"),
                    on.replace('mode = "ethereum"', 'mode = "xdc"'),
                    text.replace("8141, 7851, 8151]", '8141, 7851, 8151, "8355"]')]
        with tempfile.TemporaryDirectory() as tmp:
            for n, body in enumerate(bypasses):
                m = Path(tmp) / f"m{n}.toml"
                m.write_text(body)
                self.assertNotEqual(body, text)
                self.assertNotEqual(body, on)
                rc = parity.main(["run", "--out", f"{tmp}/o{n}", "--manifest", str(m), "--sources", tmp, "--offline"])
                self.assertEqual(rc, 2, f"bypass {n}")


class RunFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_stub(self, stderr, code=0):
        return parity.run_fixture(stub_xone(self.tmp.name, stderr, code), "x.json")

    def test_clean_run_passes(self):
        self.assertEqual(self.run_stub(PASSING)[0], "pass")

    def test_failed_case_fails(self):
        self.assertEqual(self.run_stub("2 case(s) run, 1 passed, 1 failed")[0], "fail")

    def test_no_case_ran_is_a_fail(self):
        status, why = self.run_stub("0 case(s) run, 0 passed, 0 failed")
        self.assertEqual(status, "fail")
        self.assertIn("no case ran", why)

    def test_no_summary_is_a_fail(self):
        status, why = self.run_stub("something else")
        self.assertEqual((status, "no case ran" in why), ("fail", True))

    def test_skip_and_unreadable_lines_are_summed(self):
        status, why = self.run_stub(PASSING + "\nblocktest: skipped 2 x a\nblocktest: skipped 3 x b"
                                    + "\n1 case(s) run, 1 passed, 0 failed, 4 unreadable file(s)"
                                    + "\n1 case(s) run, 1 passed, 0 failed, 5 unreadable file(s)")
        self.assertEqual(status, "fail")
        self.assertIn("5 skipped, 9 unreadable", why)

    def test_non_utf8_stderr_gives_a_row_not_a_traceback(self):
        p = Path(self.tmp.name) / "xone-bytes"
        p.write_text("#!/bin/sh\nprintf 'bad \\377\\376 bytes\\n2 case(s) run, 1 passed, 1 failed\\n' >&2\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
        status, why = parity.run_fixture(str(p), "x.json")
        self.assertEqual((status, why), ("fail", "2 run, 1 passed, 1 failed"))

    def test_unreadable_files_are_a_fail(self):
        status, why = self.run_stub("1 case(s) run, 1 passed, 0 failed, 3 unreadable file(s)")
        self.assertEqual(status, "fail")
        self.assertIn("3 unreadable", why)

    def test_skipped_cases_are_a_fail(self):
        status, why = self.run_stub(PASSING + "\nblocktest: skipped 40 x header decode failed")
        self.assertEqual(status, "fail")
        self.assertIn("40 skipped", why)

    def test_nonzero_exit_is_a_fail(self):
        for code in (1, 2, 3):
            with self.subTest(code=code):
                status, why = self.run_stub(PASSING, code=code)
                self.assertEqual(status, "fail")
                self.assertIn(f"exited {code}", why)

    def test_timeout_is_a_fail_not_a_traceback(self):
        boom = subprocess.TimeoutExpired(cmd="xone", timeout=300)
        with mock.patch.object(parity.subprocess, "run", side_effect=boom):
            self.assertEqual(parity.run_fixture("xone", "x.json"), ("fail", "timeout 300s"))

    def test_missing_binary_is_a_fail_not_a_traceback(self):
        status, why = parity.run_fixture(str(Path(self.tmp.name) / "absent"), "x.json")
        self.assertEqual(status, "fail")
        self.assertIn("cannot run xone", why)


class Checks(unittest.TestCase):
    """Each contract sub-check can turn a row into fail on its own, and a fail row makes the run exit 1."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.doc = copy.deepcopy(DOC)
        self.src = sources(self.tmp.name, self.doc)
        self.c = self.doc["contract"][0]

    def put(self, rel, data):
        (Path(self.tmp.name) / rel).write_bytes(data)

    def only_failing(self):
        row = parity.contract_rows(self.doc, self.src)[0]
        return row["status"], sorted(k for k, v in row["checks"].items() if not v)

    def test_baseline_has_no_failing_check(self):
        self.assertEqual(self.only_failing(), ("source-read", []))

    def test_runtime_sha256(self):
        self.c["runtime_sha256"] = "00" * 32
        self.assertEqual(self.only_failing(), ("fail", ["runtime_sha256"]))

    def test_initcode_sha256(self):
        self.c["initcode_sha256"] = "00" * 32
        self.assertEqual(self.only_failing(), ("fail", ["initcode_sha256"]))

    def test_eip_sha256(self):
        self.doc["spec"]["eip8483_sha256"] = "00" * 32
        self.assertEqual(self.only_failing(), ("fail", ["eip_sha256"]))

    def test_eels_fork_file_sha256(self):
        self.doc["spec"]["eels_fork_file_sha256"] = "00" * 32
        self.assertEqual(self.only_failing(), ("fail", ["eels_fork_file_sha256"]))

    def test_eels_address(self):
        self.c["address"] = "0x" + "ab" * 20
        self.assertEqual(self.only_failing(), ("fail", ["eels_address"]))

    def test_eels_request_type(self):
        self.c["request_type"] = 99
        self.assertEqual(self.only_failing(), ("fail", ["eels_request_type"]))

    def test_eip_text_carries_runtime(self):
        eip = b"no runtime here"
        self.put("eip/EIPS/eip-8483.md", eip)
        self.doc["spec"]["eip8483_sha256"] = hashlib.sha256(eip).hexdigest()
        self.assertEqual(self.only_failing(), ("fail", ["eip_text_carries_runtime"]))

    def test_eels_initcode_equals_sysasm(self):
        self.put(f"eels/{self.doc['fixtures']['source_dir']}/{self.c['eels_deploy']}",
                 json.dumps({"initcode": "0x" + (INIT + b"\x00").hex()}).encode())
        self.assertEqual(self.only_failing(), ("fail", ["eels_initcode_equals_sysasm"]))

    def test_runtime_inside_initcode(self):
        other = b"\x60\x01" + bytes(range(100, 139))
        self.put(f"sysasm/{self.c['sysasm_initcode']}", other.hex().encode())
        self.put(f"eels/{self.doc['fixtures']['source_dir']}/{self.c['eels_deploy']}",
                 json.dumps({"initcode": "0x" + other.hex()}).encode())
        self.c.update(initcode_len=len(other), initcode_sha256=hashlib.sha256(other).hexdigest())
        self.assertEqual(self.only_failing(), ("fail", ["runtime_inside_initcode"]))

    def test_function_absent_at_the_pinned_commit_is_a_fail(self):
        self.doc["fixture"][0]["tests"].append("test_not_in_the_source")
        rows = parity.fixture_rows(self.doc, self.src)
        absent = [r for r in rows if r["name"].endswith("::test_not_in_the_source")]
        self.assertEqual([(r["status"], r["detail"]) for r in absent],
                         [("fail", "test function absent at the pinned commit")])

    def test_a_fail_row_makes_the_run_exit_1(self):
        fail = {"kind": "contract", "name": "x", "status": "fail", "checks": {}, "missing": [],
                "runtime_sha256": "", "address": ""}
        with mock.patch.object(parity, "contract_rows", return_value=[fail]):
            self.assertEqual(self.run_main(), 1)

    def test_no_fail_row_exits_0(self):
        self.assertEqual(self.run_main(), 0)
        receipt = json.loads((Path(self.tmp.name) / "o" / "receipt.json").read_text())
        self.assertEqual(receipt["counts"]["dependency"]["pass"], 1)

    def test_a_leanvm_dependency_failure_makes_the_run_exit_1(self):
        result = subprocess.CompletedProcess(
            [], 1, stdout="Cargo.lock: package field comes from leanVM\n", stderr="",
        )
        with mock.patch.object(parity.subprocess, "run", return_value=result) as run:
            failure = parity.leanvm_dependency_row(parity.HERE.parent.parent)
            self.assertEqual(run.call_args.args[0][0], sys.executable)
        self.assertEqual(failure["status"], "fail")
        self.assertIn("package field comes from leanVM", failure["detail"])
        with mock.patch.object(parity, "leanvm_dependency_row", return_value=failure):
            self.assertEqual(self.run_main(), 1)

    def run_main(self):
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            return parity.main(["run", "--out", f"{self.tmp.name}/o", "--sources", str(empty), "--offline"])


if __name__ == "__main__":
    unittest.main()
