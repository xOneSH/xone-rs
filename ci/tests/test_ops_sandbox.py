import os
import unittest

import ops_sandbox


class Sandbox(unittest.TestCase):
    def test_a_run_sees_only_the_sandbox(self):
        with ops_sandbox.Sandbox() as sb:
            script = sb.root / "probe.sh"
            script.write_text('echo "$PATH|$HOME|$TMPDIR|${XONE_PROBE_LEAK-none}"; mktemp; mktemp -d\n')
            os.environ["XONE_PROBE_LEAK"] = "leak"
            try:
                r = sb.run(script)
            finally:
                del os.environ["XONE_PROBE_LEAK"]
            self.assertEqual(r.returncode, 0, r.stderr)
            first, *made = r.stdout.splitlines()
            self.assertEqual(first, f"{sb.bin}|{sb.home}|{sb.tmp}|none")
            self.assertEqual(len(made), 2)
            self.assertFalse([m for m in made if not m.startswith(f"{sb.tmp}/")], made)
            root = sb.root
        self.assertFalse(root.exists(), "the sandbox is removed when it closes")

    def test_a_system_changing_command_is_recorded_and_fails(self):
        with ops_sandbox.Sandbox() as sb:
            script = sb.root / "svc.sh"
            script.write_text("systemctl restart xone; iptables -F; echo after $?\n")
            r = sb.run(script)
            self.assertIn(f"after {ops_sandbox.FORBIDDEN_EXIT}", r.stdout)
            self.assertEqual(sb.forbidden_calls(), ["systemctl restart xone", "iptables -F"])

    def test_flock_refuses_a_held_lock_and_takes_a_free_one(self):
        import fcntl
        with ops_sandbox.Sandbox() as sb:
            lock = sb.root / "lock"
            lock.write_text("")
            script = sb.root / "lock.sh"
            script.write_text(f'flock -n "{lock}" true && echo free || echo held\n')
            self.assertEqual(sb.run(script).stdout, "free\n")
            with open(lock) as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                self.assertEqual(sb.run(script).stdout, "held\n")


if __name__ == "__main__":
    unittest.main()
