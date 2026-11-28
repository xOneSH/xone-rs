import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("ri", Path(__file__).resolve().parents[2] / "ops/tools/xone-runtime-install.py")
ri = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ri)


class Plan(unittest.TestCase):
    def test_healthy_install_is_unchanged(self):
        self.assertEqual(ri.plan("ubuntu", "24.04", True, True, ["docker.io"]), ("ok", ["docker and the compose plugin answer; nothing to do"], []))

    def test_missing_compose_is_diagnosed_and_planned(self):
        st, lines, cmds = ri.plan("ubuntu", "22.04", True, False, [])
        self.assertEqual(st, "install")
        self.assertIn("compose plugin", lines[0])
        self.assertTrue(any("log in again" in l for l in lines))
        self.assertEqual(cmds[0], "apt-get update")
        self.assertFalse(any("usermod" in c for c in cmds))  # group change is never run

    def test_conflicts_and_unsupported_systems_refuse_without_commands(self):
        for args in (("ubuntu", "24.04", False, False, ["podman-docker"]), ("ubuntu", "24.04", False, False, ["docker.io", "docker-ce"]),
                     ("fedora", "40", False, False, []), ("ubuntu", "18.04", False, False, [])):
            st, _, cmds = ri.plan(*args)
            self.assertEqual((st, cmds), ("refuse", []))


if __name__ == "__main__":
    unittest.main()
