"""ci/check-added-tests.py refuses an added test dir named from temp_dir() and the pid, the pattern
behind the snapstate and builder test collisions, and leaves other lines alone."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_added_tests", ROOT / "ci/check-added-tests.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

SNAPSTATE = '    let d = std::env::temp_dir().join(format!("xone-snapstate-{tag}-{}", std::process::id()));'


class CheckAddedTestsTest(unittest.TestCase):
    def test_the_snapstate_dir_helper_is_refused(self):
        bad = list(mod.offences({"crates/xone-sync/tests/snapstate.rs": [(19, SNAPSTATE)]}))
        self.assertEqual(len(bad), 1)
        self.assertIn("tempfile::tempdir()", bad[0])

    def test_a_split_format_call_is_refused(self):
        lines = [(10, "    let dir = std::env::temp_dir().join(format!("),
                 (11, '        "xone-builder-{tag}-{}",'),
                 (12, "        std::process::id()"),
                 (13, "    ));")]
        self.assertEqual(len(list(mod.offences({"crates/x/tests/a.rs": lines}))), 1)

    def test_production_code_and_other_pid_uses_pass(self):
        self.assertEqual(list(mod.offences({"crates/xone-node/src/pidfile_prod_only.rs": [(5, SNAPSTATE)]})), [])
        self.assertEqual(list(mod.offences({"crates/x/tests/a.rs": [(3, 'let pid = std::process::id();')]})), [])
        self.assertEqual(list(mod.offences({"crates/x/tests/a.rs": [(3, "// " + SNAPSTATE.strip())]})), [])


if __name__ == "__main__":
    unittest.main()
