"""ops/bench/el_compare.py (#1498): the pure parts (histogram quantiles, summary, projection, report)."""
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "el_compare", Path(__file__).resolve().parents[2] / "ops/bench/el_compare.py")
ec = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ec)

METRICS = """# TYPE xone_rpc_request_duration_seconds histogram
xone_rpc_request_duration_seconds_bucket{method="engine_newPayloadV4",le="0.1"} 50
xone_rpc_request_duration_seconds_bucket{method="engine_newPayloadV4",le="0.5"} 90
xone_rpc_request_duration_seconds_bucket{method="engine_newPayloadV4",le="+Inf"} 100
xone_rpc_request_duration_seconds_bucket{method="eth_call",le="0.1"} 1000
xone_rpc_request_duration_seconds_bucket{method="eth_call",le="+Inf"} 1000
"""


class Histogram(unittest.TestCase):
    def test_only_new_payload_rows_are_summed(self):
        h = ec.parse_histogram(METRICS, *ec.NEW_PAYLOAD)
        self.assertEqual(h, [(0.1, 50.0), (0.5, 90.0), (float("inf"), 100.0)])

    def test_quantiles_interpolate_and_the_window_is_a_delta(self):
        h = ec.parse_histogram(METRICS, *ec.NEW_PAYLOAD)
        self.assertAlmostEqual(ec.quantile_from_histogram(h, 0.5), 0.1)
        self.assertAlmostEqual(ec.quantile_from_histogram(h, 0.7), 0.3)
        self.assertEqual(ec.quantile_from_histogram(h, 0.99), 0.5)  # +Inf bucket: its lower bound
        before = [(0.1, 50.0), (0.5, 50.0), (float("inf"), 50.0)]
        self.assertEqual(ec.histogram_delta(h, before), [(0.1, 0.0), (0.5, 40.0), (float("inf"), 50.0)])
        self.assertIsNone(ec.quantile_from_histogram([], 0.5))


class Report(unittest.TestCase):
    def test_summary_rates_and_mainnet_projection(self):
        s = ec.summarize("xone", [(10, 30_000_000), (11, 60_000_000)], 1.0, [100, None, 300], 2**30, 2**31)
        self.assertEqual((s["blocks"], s["first"], s["last"], s["gas"]), (2, 10, 11, 90_000_000))
        self.assertAlmostEqual(s["mgas_per_s"], 90.0)
        self.assertEqual(s["rss_kib_max"], 300)
        # 2.6e15 gas at 100 Mgas/s is 2.6e7 s, about 301 days
        self.assertAlmostEqual(ec.projection_days(2.6e15, 100.0), 2.6e7 / 86400)
        self.assertIsNone(ec.projection_days(2.6e15, 0.0))
        md = ec.report_md([s], 2.6e15)
        self.assertIn("| xone | 2 (10..11) | 90.0 |", md)
        self.assertIn("| 1.00 |", md)  # datadir growth in GiB

    def test_an_empty_window_reports_dashes(self):
        s = ec.summarize("reth", [], 60.0, [None], None, None)
        md = ec.report_md([s], 2.6e15)
        self.assertIn("| reth | 0 (-..-) | 0.0 |", md)


if __name__ == "__main__":
    unittest.main()
