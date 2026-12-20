"""ops/devnet/test-guard.py stops test runs before devnet ELs starve."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("guard", ROOT / "ops/devnet/test-guard.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

# The 6 Dec host: load 38-45 on 12 CPUs, 56 of 62 GB used, swap 8 of 8 GB used.
INCIDENT = ("40.0 39.0 38.0 9/900 1\n",
            "MemTotal: 65011712 kB\nMemAvailable: 6291456 kB\nSwapTotal: 8388608 kB\nSwapFree: 0 kB\n")
QUIET = ("3.0 3.0 3.0 2/400 1\n",
         "MemTotal: 65011712 kB\nMemAvailable: 40000000 kB\nSwapTotal: 8388608 kB\nSwapFree: 8000000 kB\n")


def proc(d, loadavg, meminfo):
    Path(d, "loadavg").write_text(loadavg)
    Path(d, "meminfo").write_text(meminfo)
    return d


class Guard(unittest.TestCase):
    def test_the_incident_host_is_over_on_every_limit(self):
        with tempfile.TemporaryDirectory() as d:
            proc(d, *INCIDENT)
            load1, mem = guard.sample(d)
            r = guard.reasons(load1, 12, mem, guard.argparse.Namespace(load=1.5, mem_free=0.15, swap=0.25))
            self.assertEqual([x.split()[0] for x in r], ["load", "MemAvailable", "swap"])
            self.assertEqual(guard.main(["check", "--proc", d, "--cpus", "12"]), 1)

    def test_a_quiet_host_has_room(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(guard.main(["check", "--proc", proc(d, *QUIET), "--cpus", "12"]), 0)

    def test_no_swap_configured_is_not_over(self):
        with tempfile.TemporaryDirectory() as d:
            proc(d, "1.0 1 1 1/1 1\n", "MemTotal: 100 kB\nMemAvailable: 90 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
            self.assertEqual(guard.main(["check", "--proc", d, "--cpus", "4"]), 0)

    def test_watch_stops_only_after_bad_polls_in_a_row(self):
        with tempfile.TemporaryDirectory() as d:
            mark = Path(d, "stopped")
            proc(d, *INCIDENT)
            args = ["watch", "--proc", d, "--cpus", "12", "--interval", "0", "--stop", f"touch {mark}"]
            guard.main(args + ["--polls", "2", "--max-polls", "1"])
            self.assertFalse(mark.exists())
            guard.main(args + ["--polls", "2", "--max-polls", "2"])
            self.assertTrue(mark.exists())

    def test_unreadable_proc_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(guard.main(["check", "--proc", d]), 2)


if __name__ == "__main__":
    unittest.main()
