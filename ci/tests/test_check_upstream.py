"""ci/check-upstream.py: the real tree passes; an unpinned or drifted upstream fails."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_upstream", ROOT / "ci" / "check-upstream.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

HEAD = "| Upstream | Pin | Source of truth | Read | Used by | Owner |\n|---|---|---|---|---|---|\n"
HIVE = "| `ethereum/hive` | `{pin}` | `.github/workflows/hive.yml:HIVE_COMMIT` | 2026-12-12 | hive.yml | conformance owner |\n"
GETH = "| `XDCIndia/go-ethereum` | `abcdef0123456` | `conformance/PIN` | 2026-12-12 | replay | conformance owner |\n"
NETS = "| `sigp/lighthouse` | one per network | `conformance/x/networks.toml` | 2026-12-12 | head-watch | conformance owner |\n"


class UpstreamLedger(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        (self.d / ".github" / "workflows").mkdir(parents=True)
        (self.d / "conformance" / "x").mkdir(parents=True)
        (self.d / "ci").mkdir()
        (self.d / ".github" / "workflows" / "hive.yml").write_text(
            "env:\n  HIVE_COMMIT: 9a8517a3a0d97123806bfed57890d81d658145d8\n"
            "steps:\n  - run: git clone https://github.com/ethereum/hive \"$T/hive\"\n")
        (self.d / "conformance" / "PIN").write_text("abcdef0123456\n")
        (self.d / "conformance" / "x" / "networks.toml").write_text(
            '[[network]]\nhead_sha = "1111111"\n[[network]]\nhead_sha = "2222222"\n')

    def tearDown(self):
        shutil.rmtree(self.d)

    def ledger(self, rows, extra=""):
        (self.d / "conformance" / "UPSTREAM.md").write_text("# Upstream ledger\n\n## Pins\n\n" + HEAD + rows + extra)
        return mod.check(self.d)

    def test_real_tree_passes(self):
        self.assertEqual(mod.check(ROOT), [])

    def test_a_complete_ledger_passes(self):
        self.assertEqual(self.ledger(HIVE.format(pin="9a8517a3a0d97123806bfed57890d81d658145d8") + GETH + NETS), [])

    def test_a_row_that_differs_from_its_source_fails(self):
        bad = self.ledger(HIVE.format(pin="0000000000000000000000000000000000000000") + GETH + NETS)
        self.assertEqual(len(bad), 1)
        self.assertIn("but .github/workflows/hive.yml:HIVE_COMMIT has 9a8517a3", bad[0])

    def test_a_pin_file_with_no_row_fails(self):
        bad = self.ledger(HIVE.format(pin="9a8517a3a0d97123806bfed57890d81d658145d8") + NETS)
        self.assertEqual(bad, ["conformance/PIN: pin file named by no row of conformance/UPSTREAM.md"])

    def test_a_gate_pin_or_fetch_with_no_row_fails(self):
        (self.d / "ci" / "soak.sh").write_text(
            "TXFUZZ_COMMIT=${TXFUZZ_COMMIT:-486fa7f13d78980e84a9b8cd3d1d480a4ef624bd}\n"
            'go install "github.com/MariusVanDerWijden/tx-fuzz/cmd/livefuzzer@$TXFUZZ_COMMIT"\n'
            'echo "${TXFUZZ_COMMIT:0:12}"\n')
        bad = self.ledger(HIVE.format(pin="9a8517a3a0d97123806bfed57890d81d658145d8") + GETH + NETS)
        self.assertEqual(len(bad), 2, bad)
        self.assertIn("ci/soak.sh:1: TXFUZZ_COMMIT=486fa7f1", bad[0])
        self.assertIn("ci/soak.sh:2: fetches MariusVanDerWijden/tx-fuzz", bad[1])

    def test_a_not_tracked_tool_passes(self):
        (self.d / "ci" / "check-workflows.sh").write_text("ACTIONLINT_VERSION=1.7.7\n")
        (self.d / ".github" / "workflows" / "ci.yml").write_text(
            "  - run: go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.7\n")
        rows = HIVE.format(pin="9a8517a3a0d97123806bfed57890d81d658145d8") + GETH + NETS
        skip = ("\n## Not tracked\n\n| Tool | Where | Why not here |\n|---|---|---|\n"
                "| `rhysd/actionlint` | `ci/check-workflows.sh:ACTIONLINT_VERSION` | linter |\n")
        self.assertEqual(self.ledger(rows, skip), [])
        self.assertEqual(len(self.ledger(rows)), 2)

    def test_a_missing_source_or_key_fails(self):
        rows = (HIVE.format(pin="9a8517a3a0d97123806bfed57890d81d658145d8") + GETH + NETS
                + "| `ethereum/tests` | `c67e485` | `conformance/ethtests/PIN:tests_commit` | 2026-12-12 | ethtests | conformance owner |\n"
                + "| `holiman/goevmlab` | `2a17055` | `conformance/PIN:GOEVMLAB_COMMIT` | 2026-12-12 | evmlab | conformance owner |\n")
        bad = self.ledger(rows)
        self.assertEqual(len(bad), 2, bad)
        self.assertIn("source conformance/ethtests/PIN does not exist", bad[0])
        self.assertIn("conformance/PIN sets GOEVMLAB_COMMIT not exactly once", bad[1])

    def test_values_are_read_in_each_format(self):
        self.assertEqual(mod.value_of("# c\ntag: tests@v21.0.3\n", "tag"), "tests@v21.0.3")
        self.assertEqual(mod.value_of("X_COMMIT=${X_COMMIT:-abc1234}\n", "X_COMMIT"), "abc1234")
        self.assertEqual(mod.value_of('eels_commit = "a8fb5d4"  # head\n', "eels_commit"), "a8fb5d4")
        self.assertEqual(mod.value_of("  HIVE_COMMIT: 9a8517a\n", "HIVE_COMMIT"), "9a8517a")
        self.assertEqual(mod.value_of("6fc8e8c2\n", None), "6fc8e8c2")
        self.assertIsNone(mod.value_of("a = 1\nb = 2\n", None))


if __name__ == "__main__":
    unittest.main()
