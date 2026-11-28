"""nightly.py helpers (#3027): index update, load skip, regression rule, sha256 pins.
Run: python3 -m unittest discover -s bench/xbench/tests"""
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import nightly  # noqa: E402


def night(date, bn=0.08, call=0.12, rss=43.0, skip=None):
    if skip:
        return {"date": date, "skip": skip}
    return {"date": date, "clients": {"xone": {"blockNumber_p50_ms": bn, "call_p50_ms": call,
                                               "idle_rss_mb": rss}}}


class Index(unittest.TestCase):
    def test_update_inserts_sorted_and_replaces_the_same_date(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "index.json")
            nightly.update_index(p, night("2026-12-02"))
            nightly.update_index(p, night("2026-12-01"))
            idx = nightly.update_index(p, night("2026-12-02", bn=0.09))
            self.assertEqual([e["date"] for e in idx], ["2026-12-01", "2026-12-02"])
            self.assertEqual(idx[1]["clients"]["xone"]["blockNumber_p50_ms"], 0.09)
            with open(p) as f:
                self.assertEqual(json.load(f), idx)

    def test_a_broken_index_starts_over(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "index.json")
            with open(p, "w") as f:
                f.write("{not json")
            self.assertEqual(len(nightly.update_index(p, night("2026-12-01"))), 1)

    def test_summary_keeps_the_error_of_a_client_without_median(self):
        s = nightly.summary({"results": [{"client": "xone", "median": {"call_p50_ms": 1}},
                                         {"client": "nethermind", "error": "no RPC answer"}]})
        self.assertEqual(s["nethermind"], {"error": "no RPC answer"})


class LoadGuard(unittest.TestCase):
    def test_skip_above_the_limit_only(self):
        self.assertIsNone(nightly.load_skip(0.4, 1.0))
        self.assertIsNone(nightly.load_skip(1.0, 1.0))
        self.assertIn("1.50", nightly.load_skip(1.5, 1.0))

    def test_a_busy_host_records_a_skip_and_runs_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            xone = os.path.join(d, "xone")
            open(xone, "w").close()
            empty = os.path.join(d, "clients.toml")
            open(empty, "w").close()
            rc = nightly.main(["run", "--xone", xone, "--clients", empty, "--results", d,
                               "--cache", d, "--load", "3.2", "--date", "2026-12-01"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(os.path.join(d, "2026-12-01", "skip.json")))
            self.assertFalse(os.path.exists(os.path.join(d, "2026-12-01", "local.json")))
            with open(os.path.join(d, "index.json")) as f:
                self.assertIn("3.20", json.load(f)[0]["skip"])


class Regression(unittest.TestCase):
    def test_more_than_20_percent_above_the_7_night_median_is_flagged(self):
        idx = [night(f"2026-12-0{i}") for i in range(1, 8)] + [night("2026-12-08", call=0.15)]
        r = nightly.regressions(idx, "2026-12-08")
        self.assertEqual([x["metric"] for x in r], ["call_p50_ms"])
        self.assertEqual(r[0]["change_pct"], 25.0)

    def test_20_percent_or_less_and_improvements_pass(self):
        idx = [night("2026-12-01"), night("2026-12-02", bn=0.096, call=0.05, rss=51.6)]
        self.assertEqual(nightly.regressions(idx, "2026-12-02"), [])

    def test_only_the_last_7_measured_nights_count_and_skips_are_ignored(self):
        old = [night(f"2026-11-{d:02d}", rss=100.0) for d in range(20, 25)]
        recent = [night(f"2026-12-0{i}") for i in range(1, 8)]
        idx = old + recent + [night("2026-12-08", skip="busy"), night("2026-12-09", rss=60.0)]
        r = nightly.regressions(idx, "2026-12-09")
        self.assertEqual([x["metric"] for x in r], ["idle_rss_mb"])
        self.assertEqual(r[0]["median_7"], 43.0)

    def test_no_history_or_a_skipped_night_is_no_regression(self):
        self.assertEqual(nightly.regressions([night("2026-12-01", call=9)], "2026-12-01"), [])
        idx = [night("2026-12-01"), night("2026-12-02", skip="busy")]
        self.assertEqual(nightly.regressions(idx, "2026-12-02"), [])


class Pins(unittest.TestCase):
    def archive(self, d, payload):
        path = os.path.join(d, "tool.tar.gz")
        with tarfile.open(path, "w:gz") as t:
            info = tarfile.TarInfo("tool")
            info.size = len(payload)
            info.mode = 0o755
            t.addfile(info, io.BytesIO(payload))
        with open(path, "rb") as f:
            return path, hashlib.sha256(f.read()).hexdigest()

    def pin(self, path, archive_sha, binary_sha):
        return {"version": "1", "url": "file://" + path, "archive_sha256": archive_sha,
                "binary": "tool", "binary_sha256": binary_sha}

    def test_a_verified_pin_unpacks_and_is_reused(self):
        with tempfile.TemporaryDirectory() as d:
            path, a = self.archive(d, b"#!/bin/sh\n")
            b = hashlib.sha256(b"#!/bin/sh\n").hexdigest()
            got = nightly.fetch("tool", self.pin(path, a, b), os.path.join(d, "cache"))
            self.assertEqual(nightly.sha256(got), b)
            os.remove(path)  # cached: no second download
            self.assertEqual(nightly.fetch("tool", self.pin(path, a, b), os.path.join(d, "cache")), got)

    def test_a_wrong_archive_or_binary_sha256_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path, a = self.archive(d, b"x")
            with self.assertRaisesRegex(nightly.PinError, "archive sha256"):
                nightly.fetch("tool", self.pin(path, "0" * 64, "0" * 64), os.path.join(d, "c1"))
            with self.assertRaisesRegex(nightly.PinError, "binary sha256"):
                nightly.fetch("tool", self.pin(path, a, "0" * 64), os.path.join(d, "c2"))

    def test_the_repo_pins_are_complete(self):
        pins = nightly.load_clients()
        self.assertEqual(set(pins), {"geth", "reth", "nethermind"})
        for name, p in pins.items():
            with self.subTest(name=name):
                self.assertTrue(p["url"].startswith("https://"))
                self.assertEqual(len(p["archive_sha256"]), 64)
                self.assertEqual(len(p["binary_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
