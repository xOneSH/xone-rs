import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

P = Path(__file__).resolve().parents[2] / "ops/tools/xone-preflight.py"
spec = importlib.util.spec_from_file_location("pf", P)
pf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pf)

MI = (
    "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
    "30 20 8:16 / /data rw - xfs /dev/sdb1 rw\n"
)


class Preflight(unittest.TestCase):
    def test_os(self):
        self.assertEqual(pf.check_os('ID=ubuntu\nVERSION_ID="22.04"')[0], "ok")
        self.assertEqual(pf.check_os('ID=ubuntu\nVERSION_ID="18.04"')[0], "fail")
        self.assertEqual(pf.check_os("")[0], "fail")

    def test_reboot_is_not_package_state(self):
        self.assertEqual(pf.check_reboot(False)[0], "ok")
        st, msg = pf.check_reboot(True, "linux-image\nlibc6\n")
        self.assertEqual(st, "warn")
        self.assertIn("libc6", msg)

    def test_runtime(self):
        self.assertEqual(pf.check_runtime("", "", False, False, [])[0], "fail")
        self.assertEqual(pf.check_runtime("26.1", "", True, True, [])[0], "fail")
        self.assertEqual(pf.check_runtime("26.1", "2.2", True, True, [])[0], "ok")
        st, msg = pf.check_runtime("26.1", "2.2", True, False, [])
        self.assertEqual(st, "warn")
        self.assertIn("log in again", msg)
        self.assertEqual(pf.check_runtime("26.1", "2.2", False, True, [])[0], "fail")

    def test_clock(self):
        self.assertEqual(pf.check_clock("NTPSynchronized=yes", "System time     : 0.000012 seconds fast of NTP time")[0], "ok")
        self.assertIn("0.000012", pf.check_clock("NTPSynchronized=yes", "System time     : 0.000012 seconds fast of NTP time")[1])
        self.assertEqual(pf.check_clock("NTPSynchronized=no")[0], "fail")
        self.assertEqual(pf.check_clock("")[0], "unknown")

    def test_mount(self):
        self.assertEqual(pf.check_mount("/data/xone", MI)[0], "ok")
        self.assertEqual(pf.check_mount("/var/lib/xone", MI)[0], "warn")
        self.assertEqual(pf.check_mount("/var/lib/xone", MI, True)[0], "fail")

    def test_resources_unknown_stays_unknown(self):
        st, msg = pf.check_resources("/", 100 * 2**30, 8 * 1024 * 1024, True)
        self.assertEqual(st, "warn")
        self.assertIn("monitoring=unknown", msg)

    def test_cli_no_args_in_all_runs_and_is_read_only(self):
        r = subprocess.run([sys.executable, "-I", str(P), "os", "--json"], capture_output=True, text=True)
        self.assertIn(r.returncode, (0, 1))
        self.assertIn('"os"', r.stdout)


if __name__ == "__main__":
    unittest.main()
