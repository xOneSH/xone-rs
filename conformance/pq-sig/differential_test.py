#!/usr/bin/env python3
"""Checks for the shared-corpus differential. No client runner is invoked here."""

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import differential as diff

HERE = Path(__file__).resolve().parent


def corpus():
    return diff.load_corpus(HERE)


def runner(name, coverage, cells):
    item = diff.Runner(name, "abc", ["cmd"], coverage)
    for (file, row, col), verdict in cells.items():
        item.put(file, row, col, verdict)
    return item


class CorpusPins(unittest.TestCase):
    def test_pinned_files_match(self):
        lines = diff.check_directory(HERE)
        self.assertEqual(len(lines), 2)
        loaded = corpus()
        self.assertEqual(len(loaded["mldsa65.tsv"]), 24)
        self.assertEqual(len(loaded["leanxmss.tsv"]), 21)
        self.assertEqual(loaded["mldsa65.tsv"]["V01-vote"]["pq"], "accept")
        self.assertEqual(loaded["mldsa65.tsv"]["V01-vote"]["hybrid"], "accept")
        self.assertEqual(loaded["leanxmss.tsv"]["V01-vote"]["prim"], "accept")

    def test_a_changed_copy_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in diff.FILES:
                data = bytearray((HERE / name).read_bytes())
                data[-1] ^= 0x01
                (folder / name).write_bytes(data)
            with self.assertRaises(diff.DiffError):
                diff.check_directory(folder)


class Tallies(unittest.TestCase):
    def test_unsupported_row_is_not_a_pass(self):
        loaded = corpus()
        cells = {}
        for row, fields in loaded["mldsa65.tsv"].items():
            cells[("mldsa65.tsv", row, "pq")] = "unsupported"
            cells[("mldsa65.tsv", row, "hybrid")] = fields["hybrid"]
        item = runner("partial", diff.FULL_COVERAGE, cells)
        lines = diff.tally_lines(item, loaded)
        row_line = next(line for line in lines if line.startswith("row\tmldsa65.tsv"))
        cell_line = next(line for line in lines if line.startswith("cell\tmldsa65.tsv"))
        self.assertIn("\tpass\t0\t", row_line)
        self.assertIn("\tpartial\t24\t", row_line)
        self.assertIn("\tunsupported\t24\t", cell_line)
        self.assertNotIn("\tunsupported\t0\t", cell_line)
        self.assertEqual(diff.disagreements([item], loaded), [])

    def test_skipped_row_fails_the_runner(self):
        loaded = corpus()
        item = diff.Runner("gap", "abc", ["cmd"], {"mldsa65.tsv": ("pq",)})
        diff.complete_coverage(item, loaded)
        self.assertTrue(diff.runner_failed(item, loaded))
        row_line = next(line for line in diff.tally_lines(item, loaded) if line.startswith("row\t"))
        self.assertIn("\tpass\t0\t", row_line)
        self.assertTrue(row_line.endswith("\tskipped\t24"))

    def test_unpinned_ecdsa_is_not_a_pass(self):
        loaded = corpus()
        cells = {}
        for row, fields in loaded["mldsa65.tsv"].items():
            for col, verdict in fields.items():
                cells[("mldsa65.tsv", row, col)] = verdict
            cells[("mldsa65.tsv", row, "ecdsa")] = "unpinned"
        item = runner("chain", {"mldsa65.tsv": ("pq", "hybrid")}, cells)
        lines = diff.tally_lines(item, loaded)
        ecdsa = next(line for line in lines if line.startswith("ecdsa\t"))
        self.assertIn("\tpass\t0\t", ecdsa)
        self.assertIn("\tunpinned\t24\t", ecdsa)
        row_line = next(line for line in lines if line.startswith("row\tmldsa65.tsv"))
        self.assertIn("\tpass\t24\t", row_line)

    def test_ecdsa_accept_with_no_expected_value_is_unpinned(self):
        loaded = corpus()
        cells = {}
        for row, fields in loaded["mldsa65.tsv"].items():
            for col, verdict in fields.items():
                cells[("mldsa65.tsv", row, col)] = verdict
            cells[("mldsa65.tsv", row, "ecdsa")] = "accept"
        item = runner("chain", {"mldsa65.tsv": ("pq", "hybrid")}, cells)
        ecdsa = next(line for line in diff.tally_lines(item, loaded) if line.startswith("ecdsa\t"))
        self.assertIn("\tpass\t0\t", ecdsa)
        self.assertIn("\tunpinned\t24\t", ecdsa)
        self.assertFalse(diff.runner_failed(item, loaded))

    def test_zero_decided_scheme_cells_fail(self):
        loaded = corpus()
        item = diff.Runner("empty", "abc", ["cmd"], {})
        item.put("mldsa65.tsv", "V01-vote", "ecdsa", "accept")
        self.assertEqual(diff.decided_scheme_cells(item), 0)
        self.assertTrue(diff.runner_failed(item, loaded))
        ecdsa = next(line for line in diff.tally_lines(item, loaded) if line.startswith("ecdsa\t"))
        self.assertIn("\tpass\t0\t", ecdsa)
        self.assertIn("\tunpinned\t1\t", ecdsa)

    def test_two_clients_disagree(self):
        loaded = corpus()
        left = {}
        right = {}
        for file, rows in loaded.items():
            for row, fields in rows.items():
                for col, verdict in fields.items():
                    left[(file, row, col)] = verdict
                    right[(file, row, col)] = verdict
        right[("mldsa65.tsv", "V01-vote", "pq")] = "reject"
        a = runner("xOneRS-b0", diff.FULL_COVERAGE, left)
        b = runner("other", diff.FULL_COVERAGE, right)
        found = diff.disagreements([a, b], loaded)
        self.assertEqual(len(found), 1)
        self.assertIn("V01-vote", found[0])
        self.assertIn("file=accept", found[0])
        self.assertIn("other=reject", found[0])
        self.assertTrue(diff.runner_failed(b, loaded))
        self.assertFalse(diff.runner_failed(a, loaded))

    def test_unsupported_does_not_disagree_with_accept(self):
        loaded = corpus()
        left = {
            (file, row, col): verdict
            for file, rows in loaded.items()
            for row, fields in rows.items()
            for col, verdict in fields.items()
        }
        right = {key: "unsupported" for key in left}
        a = runner("xOneRS-b0", diff.FULL_COVERAGE, left)
        b = runner("other", diff.FULL_COVERAGE, right)
        self.assertEqual(diff.disagreements([a, b], loaded), [])
        row_line = next(
            line for line in diff.tally_lines(b, loaded) if line.startswith("row\tmldsa65.tsv")
        )
        self.assertIn("\tpass\t0\t", row_line)
        self.assertIn("\tunsupported\t24\t", row_line)
        self.assertTrue(diff.runner_failed(b, loaded))


class Parsers(unittest.TestCase):
    def test_summary_pass_uses_the_file(self):
        loaded = corpus()
        item = diff.Runner("xOneC", "abc", ["cmd"], diff.FULL_COVERAGE)
        text = "mldsa65.tsv pass=24 fail=0 unsupported=0\nleanxmss.tsv pass=21 fail=0 unsupported=0\n"
        diff.apply_summary(item, text, loaded, diff.FULL_COVERAGE)
        self.assertEqual(item.cells[("mldsa65.tsv", "V01-vote", "hybrid")], "accept")
        self.assertFalse(diff.runner_failed(item, loaded))

    def test_summary_all_unsupported_is_not_a_pass(self):
        loaded = corpus()
        item = diff.Runner("xOneC", "abc", ["cmd"], diff.FULL_COVERAGE)
        text = (
            "unsupported scheme ML-DSA-65: 24 rows\n"
            "mldsa65.tsv pass=0 fail=0 unsupported=24\n"
            "leanxmss.tsv pass=0 fail=0 unsupported=21\n"
        )
        diff.apply_summary(item, text, loaded, diff.FULL_COVERAGE)
        self.assertEqual(item.cells[("mldsa65.tsv", "V01-vote", "pq")], "unsupported")
        row_line = next(
            line for line in diff.tally_lines(item, loaded) if line.startswith("row\tmldsa65.tsv")
        )
        self.assertIn("\tpass\t0\t", row_line)
        self.assertEqual(diff.decided_scheme_cells(item), 0)
        self.assertTrue(diff.runner_failed(item, loaded))

    def test_mixed_unsupported_without_names_is_rejected(self):
        loaded = corpus()
        item = diff.Runner("xOneGo", "abc", ["cmd"], diff.FULL_COVERAGE)
        text = "mldsa65.tsv rows=24 pass=20 fail=0 unsupported=4\nleanxmss.tsv rows=21 pass=21 fail=0 unsupported=0\n"
        with self.assertRaises(diff.DiffError):
            diff.apply_summary(item, text, loaded, diff.FULL_COVERAGE)

    def test_named_unsupported_rows_stay_out_of_pass(self):
        loaded = corpus()
        item = diff.Runner("xOneGo", "abc", ["cmd"], diff.FULL_COVERAGE)
        names = list(loaded["mldsa65.tsv"])[:4]
        notes = "".join(f"mldsa65.tsv {row}: unsupported, no ML-DSA-65 verifier\n" for row in names)
        text = notes + "mldsa65.tsv rows=24 pass=20 fail=0 unsupported=4\nleanxmss.tsv rows=21 pass=21 fail=0 unsupported=0\n"
        diff.apply_summary(item, text, loaded, diff.FULL_COVERAGE)
        for row in names:
            self.assertEqual(item.cells[("mldsa65.tsv", row, "pq")], "unsupported")
        row_line = next(
            line for line in diff.tally_lines(item, loaded) if line.startswith("row\tmldsa65.tsv")
        )
        self.assertIn("\tpass\t20\t", row_line)
        self.assertIn("\tunsupported\t4\t", row_line)

    def test_go_client_checks_do_not_make_an_unsupported_row_a_pass(self):
        loaded = {
            "mldsa65.tsv": {
                "V01": {"pq": "accept", "hybrid": "accept"},
                "V02": {"pq": "reject", "hybrid": "reject"},
            },
            "leanxmss.tsv": {
                "L01": {"prim": "reject", "pq": "reject", "hybrid": "reject"},
            },
        }
        # Two ML-DSA rows are four checks. One check is unsupported, three match.
        # The lean row's three checks are unsupported.
        text = textwrap.dedent(
            """
            mldsa65.tsv rows=2 pass=3 fail=0 unsupported=1
            mldsa65.tsv V02 pq unsupported
            leanxmss.tsv rows=1 pass=0 fail=0 unsupported=3
            leanxmss.tsv L01 prim unsupported
            leanxmss.tsv L01 pq unsupported
            leanxmss.tsv L01 hybrid unsupported
            """
        )
        item = diff.Runner("go-ethereum", "abc", ["cmd"], diff.FULL_COVERAGE)
        diff.apply_go_ethereum(item, text, loaded)
        self.assertEqual(item.cells[("mldsa65.tsv", "V02", "pq")], "unsupported")
        self.assertEqual(item.cells[("mldsa65.tsv", "V02", "hybrid")], "reject")
        self.assertEqual(item.cells[("mldsa65.tsv", "V01", "pq")], "accept")
        lines = diff.tally_lines(item, loaded)
        mldsa = next(line for line in lines if line.startswith("row\tmldsa65.tsv"))
        lean = next(line for line in lines if line.startswith("row\tleanxmss.tsv"))
        self.assertIn("\tpass\t1\t", mldsa)
        self.assertIn("\tpartial\t1\t", mldsa)
        self.assertIn("\tpass\t0\t", lean)
        self.assertIn("\tunsupported\t1\t", lean)
        self.assertIn("unit=check", "\n".join(item.reported))

    def test_go_client_failure_is_a_disagreement(self):
        loaded = {
            "mldsa65.tsv": {"V01": {"pq": "accept", "hybrid": "accept"}},
            "leanxmss.tsv": {"L01": {"prim": "reject", "pq": "reject", "hybrid": "reject"}},
        }
        text = textwrap.dedent(
            """
            mldsa65.tsv rows=1 pass=1 fail=1 unsupported=0
            mldsa65.tsv V01 pq: got reject, want accept (note)
            leanxmss.tsv rows=1 pass=3 fail=0 unsupported=0
            """
        )
        item = diff.Runner("go-ethereum", "abc", ["cmd"], diff.FULL_COVERAGE)
        diff.apply_go_ethereum(item, text, loaded)
        self.assertEqual(item.cells[("mldsa65.tsv", "V01", "pq")], "fail:reject")
        self.assertTrue(diff.disagreements([item], loaded))

    def test_xdposchain_log(self):
        loaded = corpus()
        rows = []
        for row, fields in loaded["mldsa65.tsv"].items():
            ecdsa = "ran:reject" if fields["pq"] == "reject" and fields["hybrid"] == "reject" else "pass:accept"
            pq = "unsupported" if fields["pq"] == "accept" else "pass:reject"
            hybrid = "pass:" + fields["hybrid"]
            rows.append(f"mldsa65.tsv {row} ecdsa={ecdsa} pq={pq} hybrid={hybrid}")
        for row, fields in loaded["leanxmss.tsv"].items():
            rows.append(
                f"leanxmss.tsv {row} ecdsa=ran:accept pq=unsupported "
                f"hybrid=pass:{fields['hybrid']} prim=unsupported"
            )
        # One explicit failure with spaces in the token, replacing the first lean row.
        first = next(iter(loaded["leanxmss.tsv"]))
        rows = [row for row in rows if not row.startswith(f"leanxmss.tsv {first} ")]
        rows.append(
            f"leanxmss.tsv {first} ecdsa=fail:got accept want reject "
            f"pq=fail:got accept want reject hybrid=unsupported prim=pass:{loaded['leanxmss.tsv'][first]['prim']}"
        )
        text = "\n".join(rows) + "\n"
        text += "mldsa65.tsv rows=24 ecdsa_pass=7 ecdsa_fail=0 ecdsa_unpinned=17 pq_pass=3 pq_fail=0 pq_unsupported=21 hybrid_pass=8 hybrid_fail=0 hybrid_unsupported=16\n"
        item = diff.Runner("XDPoSChain", "abc", ["cmd"], diff.FULL_COVERAGE)
        diff.apply_xdposchain(item, text, loaded)
        self.assertEqual(item.cells[("leanxmss.tsv", first, "pq")], "fail:accept")
        self.assertEqual(item.cells[("leanxmss.tsv", first, "ecdsa")], "fail:accept")
        ecdsa_lines = [line for line in diff.tally_lines(item, loaded) if line.startswith("ecdsa\tmldsa65.tsv")]
        self.assertTrue(ecdsa_lines)
        # pass: and ran: have no expected ECDSA value, so neither is a pass.
        self.assertIn("\tpass\t0\t", ecdsa_lines[0])
        self.assertIn("\tunpinned\t24\t", ecdsa_lines[0])
        self.assertTrue(any(line.startswith("disagreement\t") for line in diff.disagreements([item], loaded)))
        # The ECDSA failure is not counted as an ECDSA pass.
        lean_ecdsa = next(line for line in diff.tally_lines(item, loaded) if line.startswith("ecdsa\tleanxmss.tsv"))
        self.assertIn("\tpass\t0\t", lean_ecdsa)
        self.assertIn("\tfail\t1\t", lean_ecdsa)
        self.assertIn("\tunpinned\t20\t", lean_ecdsa)

    def test_node_cargo_output_checks_pq_only(self):
        loaded = corpus()
        text = textwrap.dedent(
            """
            running 2 tests
            test every_corpus_row_has_its_expected_pq_verdict_in_both_libraries ... ok
            test every_leanxmss_corpus_row_has_its_expected_verdicts_on_the_node_path ... ok

            test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.25s
            """
        )
        item = diff.Runner("xOneRS-node", "abc", ["cmd"], diff.NODE_COVERAGE)
        diff.apply_cargo_ok(item, text, loaded, diff.NODE_TESTS)
        self.assertIn(("mldsa65.tsv", "V01-vote", "pq"), item.cells)
        self.assertNotIn(("mldsa65.tsv", "V01-vote", "hybrid"), item.cells)
        self.assertIn(("leanxmss.tsv", "V01-vote", "prim"), item.cells)
        self.assertNotIn(("leanxmss.tsv", "V01-vote", "hybrid"), item.cells)

    def test_b0_print_splits_the_ok_line(self):
        loaded = corpus()
        text = textwrap.dedent(
            """
            running 1 test
            test b0_mldsa65_shared_corpus ... B0 mldsa65 shared corpus:
            corpus	conformance/pq-sig/mldsa65.tsv
            rows	24
            accept	5
            reject	19
            ok

            test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out; finished in 0.04s
            """
        )
        item = diff.Runner("xOneRS-b0", "abc", ["cmd"], diff.FULL_COVERAGE)
        diff.apply_cargo_ok(
            item, text, loaded, {"b0_mldsa65_shared_corpus": diff.B0_TESTS["b0_mldsa65_shared_corpus"]}
        )
        self.assertEqual(item.cells[("mldsa65.tsv", "V01-vote", "pq")], "accept")
        self.assertEqual(item.cells[("mldsa65.tsv", "V01-vote", "hybrid")], "accept")
        self.assertTrue(any(line.startswith("note\taccept\t5") for line in item.reported))

    def test_verdict_lines(self):
        loaded = corpus()
        lines = ["VERDICT\tmldsa65.tsv\tV01-vote\tpq\treject"]
        item = diff.Runner("built", "unavailable", ["cmd"], {})
        coverage = diff.apply_verdicts(item, "\n".join(lines) + "\n", loaded)
        item.coverage = coverage
        diff.complete_coverage(item, loaded)
        self.assertTrue(diff.runner_failed(item, loaded))
        self.assertTrue(diff.disagreements([item], loaded))


class Command(unittest.TestCase):
    def test_hash_mismatch_does_not_invent_a_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in diff.FILES:
                data = bytearray((HERE / name).read_bytes())
                data[0] ^= 0x01
                (folder / name).write_bytes(data)
            receipt = folder / "receipt.txt"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "differential.py"),
                    "--corpus",
                    str(folder),
                    "--no-xone-rs",
                    "--no-b0",
                    "--receipt",
                    str(receipt),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("result\tfail", proc.stdout)
        self.assertNotIn("runner\t", proc.stdout)
        self.assertIn("sha256", proc.stdout)

    def test_absent_client_is_not_given_a_result(self):
        script = HERE / "differential_test_emit.py"
        # Built inside the test so the emitter reads the pinned files.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            emitter = folder / "emit.py"
            emitter.write_text(
                "import os, sys\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, os.environ['DIFF_HERE'])\n"
                "import differential as diff\n"
                "corpus = diff.load_corpus(Path(os.environ['PQSIG_CORPUS']))\n"
                "flip = os.environ.get('FLIP')\n"
                "for file, rows in corpus.items():\n"
                "    for row, fields in rows.items():\n"
                "        for col, verdict in fields.items():\n"
                "            if flip and file == 'mldsa65.tsv' and row == 'V01-vote' and col == 'pq':\n"
                "                verdict = 'reject'\n"
                "            print(f'VERDICT\\t{file}\\t{row}\\t{col}\\t{verdict}')\n"
            )
            env = os_env(folder)
            agree = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "differential.py"),
                    "--no-xone-rs",
                    "--no-b0",
                    "--runner",
                    f"built@verdict={sys.executable} {emitter}",
                ],
                check=False,
                capture_output=True,
                text=True,
                env=env,
                cwd=HERE,
            )
            self.assertEqual(agree.returncode, 0, agree.stdout + agree.stderr)
            self.assertIn("result\tpass", agree.stdout)
            self.assertIn("absent\txOneGo\t", agree.stdout)
            self.assertNotIn("runner\txOneGo\t", agree.stdout)
            self.assertIn("count\tbuilt\trow\tmldsa65.tsv\tpass\t24\t", agree.stdout)
            env["FLIP"] = "1"
            clash = subprocess.run(
                [
                    sys.executable,
                    str(HERE / "differential.py"),
                    "--no-xone-rs",
                    "--no-b0",
                    "--runner",
                    f"built@verdict={sys.executable} {emitter}",
                ],
                check=False,
                capture_output=True,
                text=True,
                env=env,
                cwd=HERE,
            )
            self.assertNotEqual(clash.returncode, 0)
            self.assertIn("disagreement\tmldsa65.tsv\tV01-vote\tpq", clash.stdout)
            self.assertIn("result\tfail", clash.stdout)

    def test_mldsa_only_verdict_is_not_a_pass(self):
        proc = run_verdict("mldsa")
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("result\tfail", proc.stdout)
        self.assertNotIn("result\tpass", proc.stdout)
        self.assertIn("fields\tprobe\tmldsa65.tsv:pq,hybrid leanxmss.tsv:prim,pq,hybrid", proc.stdout)
        lean = next(line for line in proc.stdout.splitlines() if line.startswith("count\tprobe\trow\tleanxmss.tsv"))
        self.assertIn("\tpass\t0\t", lean)
        self.assertTrue(lean.endswith("\tskipped\t21"))

    def test_ecdsa_only_verdict_is_not_a_pass(self):
        proc = run_verdict("ecdsa")
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("result\tfail", proc.stdout)
        self.assertNotIn("result\tpass", proc.stdout)
        for name, rows in (("mldsa65.tsv", "24"), ("leanxmss.tsv", "21")):
            row = next(line for line in proc.stdout.splitlines() if line.startswith(f"count\tprobe\trow\t{name}"))
            ecdsa = next(line for line in proc.stdout.splitlines() if line.startswith(f"count\tprobe\tecdsa\t{name}"))
            self.assertIn("\tpass\t0\t", row)
            self.assertTrue(row.endswith(f"\tskipped\t{rows}"))
            self.assertIn("\tpass\t0\t", ecdsa)
            self.assertIn(f"\tunpinned\t{rows}\t", ecdsa)

    def test_nonzero_exit_is_a_failure(self):
        proc = run_verdict("full", "1")
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("result\tfail", proc.stdout)
        self.assertIn("error\tprobe\texit 1", proc.stdout)
        rows = [line for line in proc.stdout.splitlines() if line.startswith("count\tprobe\trow\t")]
        self.assertTrue(rows)
        for line in rows:
            self.assertIn("\tpass\t0\t", line)

    def test_runner_error_fails_a_matching_corpus(self):
        loaded = corpus()
        cells = {
            (file, row, col): verdict
            for file, rows in loaded.items()
            for row, fields in rows.items()
            for col, verdict in fields.items()
        }
        item = runner("built", diff.FULL_COVERAGE, cells)
        self.assertFalse(diff.runner_failed(item, loaded))
        item.error = "exit 1"
        self.assertTrue(diff.runner_failed(item, loaded))
        text = diff.receipt_body([], [item], loaded, [], [])
        self.assertTrue(text.endswith("result\tfail\n"))

    def test_no_runner_is_a_failure(self):
        proc = subprocess.run(
            [sys.executable, str(HERE / "differential.py"), "--no-xone-rs", "--no-b0"],
            check=False,
            capture_output=True,
            text=True,
            cwd=HERE,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error\tno client runner was run", proc.stdout)
        self.assertIn("result\tfail", proc.stdout)
        self.assertNotIn("runner\t", proc.stdout)

    def test_nightly_fails_when_a_client_is_absent(self):
        script = (HERE / "nightly.sh").read_text(encoding="utf-8")
        self.assertNotIn("git clone", script)
        self.assertNotIn("git fetch", script)
        self.assertNotIn("curl ", script)
        self.assertNotIn("https://", script)
        with tempfile.TemporaryDirectory() as tmp:
            emitter = write_emitter(Path(tmp))
            env = os_env(Path(tmp))
            env["MODE"] = "full"
            proc = subprocess.run(
                [
                    "bash",
                    str(HERE / "nightly.sh"),
                    "--no-xone-rs",
                    "--no-b0",
                    "--runner",
                    f"probe@verdict={sys.executable} {emitter}",
                ],
                check=False,
                capture_output=True,
                text=True,
                env=env,
                cwd=HERE,
            )
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("nightly: a client is absent", proc.stderr)
        self.assertIn("absent\txOneGo\t", proc.stdout)
        self.assertIn("result\tpass", proc.stdout)

    def test_nightly_caller_receipt_fails_when_absent_or_differential_fails(self):
        script = (HERE / "nightly.sh").read_text(encoding="utf-8")
        for banned in ("git clone", "git fetch", "curl ", "https://"):
            self.assertNotIn(banned, script)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            emitter = write_emitter(folder)
            probe = f"probe@verdict={sys.executable} {emitter}"

            def run(extra: list[str], exit_code: str, receipt: Path, flag: list[str]):
                env = os_env(folder)
                env["MODE"] = "full"
                env["EXIT"] = exit_code
                receipt.write_text("stale\n", encoding="utf-8")
                proc = subprocess.run(
                    [
                        "bash",
                        str(HERE / "nightly.sh"),
                        "--no-xone-rs",
                        "--no-b0",
                        *extra,
                        *flag,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                    cwd=HERE,
                )
                self.assertTrue(receipt.is_file(), proc.stderr)
                return proc, receipt.read_text(encoding="utf-8")

            def absent_client(flag: list[str], receipt: Path):
                proc, kept = run(["--runner", probe], "0", receipt, flag)
                detail = proc.stdout + proc.stderr + kept
                self.assertEqual(proc.returncode, 1, detail)
                self.assertIn("nightly: a client is absent", proc.stderr)
                self.assertIn("absent\txOneGo\t", kept)
                self.assertIn("result\tpass", kept)
                self.assertNotIn("stale", kept)

            kept_path = folder / "kept.txt"
            absent_client(["--receipt", str(kept_path)], kept_path)
            equals_path = folder / "kept-equals.txt"
            absent_client([f"--receipt={equals_path}"], equals_path)

            names = [name for name, _reason in diff.known_absent()]
            names += ["xOneRS-node", "xOneRS-b0"]
            present = []
            for name in names:
                present.extend(["--runner", f"{name}@verdict={sys.executable} {emitter}"])
            failed, kept = run(present, "1", kept_path, ["--receipt", str(kept_path)])
            detail = failed.stdout + failed.stderr + kept
            self.assertNotEqual(failed.returncode, 0, detail)
            self.assertNotIn("nightly: a client is absent", failed.stderr)
            self.assertFalse(any(line.startswith("absent\t") for line in kept.splitlines()), kept)
            self.assertIn("result\tfail", kept)
            self.assertIn("error\t", kept)
            self.assertNotIn("stale", kept)
            clean, kept = run(present, "0", kept_path, ["--receipt", str(kept_path)])
            detail = clean.stdout + clean.stderr + kept
            self.assertEqual(clean.returncode, 0, detail)
            self.assertIn("result\tpass", kept)
            self.assertFalse(any(line.startswith("absent\t") for line in kept.splitlines()), kept)

    def test_nightly_short_receipt_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            emitter = write_emitter(folder)
            env = os_env(folder)
            env["MODE"] = "full"
            probe = f"probe@verdict={sys.executable} {emitter}"
            base = [
                "bash",
                str(HERE / "nightly.sh"),
                "--no-xone-rs",
                "--no-b0",
                "--runner",
                probe,
            ]

            def invoke(flag: list[str]) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [*base, *flag],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                    cwd=HERE,
                )

            for flag in (
                ["--rece", str(folder / "short.txt")],
                [f"--re={folder / 'eq.txt'}"],
            ):
                proc = invoke(flag)
                detail = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 2, detail)
                self.assertNotIn("result\tpass", proc.stdout)
                self.assertNotIn("nightly: a client is absent", proc.stderr)

            for flag, path in (
                (["--receipt", str(folder / "full.txt")], folder / "full.txt"),
                ([f"--receipt={folder / 'full-eq.txt'}"], folder / "full-eq.txt"),
            ):
                proc = invoke(flag)
                kept = path.read_text(encoding="utf-8")
                detail = proc.stdout + proc.stderr + kept
                self.assertEqual(proc.returncode, 1, detail)
                self.assertIn("nightly: a client is absent", proc.stderr)
                self.assertIn("absent\txOneGo\t", kept)
                self.assertIn("result\tpass", kept)


def write_emitter(folder: Path) -> Path:
    """A verdict program. MODE is mldsa, ecdsa or full. EXIT is the process status."""
    path = folder / "emit.py"
    path.write_text(
        "import os, sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, os.environ['DIFF_HERE'])\n"
        "import differential as diff\n"
        "corpus = diff.load_corpus(Path(os.environ['PQSIG_CORPUS']))\n"
        "mode = os.environ.get('MODE', 'full')\n"
        "for file, rows in corpus.items():\n"
        "    if mode == 'mldsa' and file != 'mldsa65.tsv':\n"
        "        continue\n"
        "    for row, fields in rows.items():\n"
        "        if mode == 'ecdsa':\n"
        "            print(f'VERDICT\\t{file}\\t{row}\\tecdsa\\taccept')\n"
        "            continue\n"
        "        for col, verdict in fields.items():\n"
        "            print(f'VERDICT\\t{file}\\t{row}\\t{col}\\t{verdict}')\n"
        "raise SystemExit(int(os.environ.get('EXIT', '0')))\n",
        encoding="utf-8",
    )
    return path


def run_verdict(mode: str, exit_code: str = "0") -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        emitter = write_emitter(folder)
        env = os_env(folder)
        env["MODE"] = mode
        env["EXIT"] = exit_code
        return subprocess.run(
            [
                sys.executable,
                str(HERE / "differential.py"),
                "--no-xone-rs",
                "--no-b0",
                "--runner",
                f"probe@verdict={sys.executable} {emitter}",
            ],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            cwd=HERE,
        )


def os_env(folder: Path) -> dict[str, str]:
    import os

    env = os.environ.copy()
    env["DIFF_HERE"] = str(HERE)
    env["PQSIG_CORPUS"] = str(HERE)
    env.pop("B0_UPDATE_KAT", None)
    return env


if __name__ == "__main__":
    unittest.main()
