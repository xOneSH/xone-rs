"""#709: bench/report/report.py groups only comparable runs and reports true percentiles."""
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIX = ROOT / "bench" / "report" / "fixtures"
spec = importlib.util.spec_from_file_location("report", ROOT / "bench" / "report" / "report.py")
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)
RUNS = [str(FIX / f"run-{x}.json") for x in "abc"]


class ReportTest(unittest.TestCase):
    def test_percentiles_histogram_missing_stage(self):
        s = report.build(RUNS)
        a, b = s["runs"][0], s["runs"][1]
        self.assertEqual((a["total"]["n"], a["total"]["p50"], a["total"]["p99"], a["total"]["max"]), (10, 5.0, 100.0, 100.0))
        self.assertEqual(sum(a["total"]["histogram"]), 10)
        self.assertEqual(b["total"]["histogram"][0], 3)  # three samples <= 1 ms
        self.assertIsNone(b["stages"]["commit_ms"])  # absent column is missing, not zero
        self.assertEqual(a["stages"]["commit_ms"]["n"], 10)

    def test_incompatible_groups_not_ranked_together(self):
        s = report.build(RUNS)
        self.assertEqual(s["incompatible_fields"], ["hardware tier"])
        self.assertEqual(len(s["groups"]), 2)
        ranked = [g for g in s["groups"] if "ranking_by_p50" in g]
        self.assertEqual(ranked[0]["ranking_by_p50"], ["b", "a"])
        self.assertNotIn("c", ranked[0]["runs"])

    def test_version_and_run_selection(self):
        s = report.build(RUNS, versions=["v0.2.0"])
        self.assertEqual([r["run_id"] for r in s["runs"]], ["b", "c"])
        self.assertEqual([r["run_id"] for r in report.build(RUNS, run_ids=["a"])["runs"]], ["a"])
        with self.assertRaises(ValueError):
            report.build(RUNS, versions=["nope"])

    def test_cli_writes_linked_html(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([sys.executable, "-I", str(ROOT / "bench/report/report.py"), *RUNS, "--out", d], check=True, capture_output=True)
            page = pathlib.Path(d, "report.html").read_text()
            self.assertIn("SYNTHETIC", page)
            self.assertIn("run-a.json", page)
            self.assertIn("11" * 32, page)
            self.assertNotIn("http", page.lower().replace("http-equiv", ""))
            self.assertEqual(json.loads(pathlib.Path(d, "summary.json").read_text())["version"], 1)


if __name__ == "__main__":
    unittest.main()
