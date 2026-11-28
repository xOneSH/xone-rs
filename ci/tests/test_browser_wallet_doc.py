"""#727: the browser-wallet guide only uses real flags, no wildcard origin, no admin/debug, loopback only."""
import re, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = (ROOT / "docs/developers/browser-wallet.md").read_text()
FLAGS = (ROOT / "docs/cli/flags.md").read_text()


class BrowserWalletDoc(unittest.TestCase):
    def commands(self):
        return [l for b in re.findall(r"```sh\n(.*?)```", DOC, re.S) for l in b.splitlines()]

    def test_flags_exist(self):
        for line in self.commands():
            for f in re.findall(r"(--[a-z][a-z0-9.-]*)", line):
                self.assertIn(f"`{f}", FLAGS, f"{f} is not a documented flag")

    def test_safe_happy_path(self):
        cmd = " ".join(self.commands())
        self.assertNotIn("*", cmd)
        self.assertNotRegex(cmd, r"admin|debug|0\.0\.0\.0")
        self.assertIn("--http.corsdomain https://remix.ethereum.org", cmd)
        self.assertIn('"chainId": "0x539"', DOC)
        self.assertIn("development only", DOC)


if __name__ == "__main__":
    unittest.main()
