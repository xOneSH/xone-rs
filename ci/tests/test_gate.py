"""ci/gate.sh: a disk guard around a local cargo gate. A disk stop exits 75 with one
"GATE STOPPED: disk guard" line, never a test failure code, and the command's own code passes."""
import os
import shutil
import signal
import subprocess
import tempfile
import time
import tomllib
import unittest
from pathlib import Path

GATE = os.path.join(os.path.dirname(__file__), "..", "gate.sh")


def pinned_toolchain_env(env):
    """These tests run cargo in a throwaway directory, which does not see the repository's rust-toolchain.toml;
    on a host with rustup and no default toolchain cargo then fails there. Run it on the pinned one."""
    if shutil.which("rustup") and "RUSTUP_TOOLCHAIN" not in env:
        pin = tomllib.loads((Path(__file__).resolve().parents[2] / "rust-toolchain.toml").read_text())
        env["RUSTUP_TOOLCHAIN"] = pin["toolchain"]["channel"]
    return env


def gate_env(tgt, **limits):
    env = dict(os.environ, CARGO_TARGET_DIR=tgt, GATE_POLL_S="1", GATE_ROOT_MIN_FREE_G="0",
               GATE_ROOT_START_FREE_G="0", GATE_WS_MAX_PCT="101", GATE_ROOT_PATH=tgt, GATE_GRACE_S="1")
    env.pop("CARGO_BUILD_TARGET_DIR", None)
    pinned_toolchain_env(env)
    for k, v in limits.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = str(v)
    return env


def run(cmd, tgt, cwd=None, **limits):
    return subprocess.run(["bash", GATE, "--", "bash", "-c", cmd], env=gate_env(tgt, **limits), cwd=cwd,
                          capture_output=True, text=True, timeout=120)


def gone(pid, within=10.0):
    end = time.time() + within
    while time.time() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.1)
    return False


def default_signals():
    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, signal.SIG_DFL)


def read(path):
    with open(path) as f:
        return f.read().strip()


def free_g(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize / 2**30


class GateTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tgt = os.path.join(self.dir.name, "tgt")
        os.mkdir(self.tgt)

    def tearDown(self):
        self.dir.cleanup()

    def test_the_command_exit_code_passes_through(self):
        r = run("echo hi; exit 3", self.tgt)
        self.assertEqual((r.returncode, r.stdout), (3, "hi\n"), r.stderr)

    def test_too_little_free_space_refuses_to_start(self):
        marker = os.path.join(self.dir.name, "ran")
        r = run(f"touch {marker}", self.tgt, GATE_ROOT_START_FREE_G=10**7)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn("GATE STOPPED: disk guard", r.stderr)
        self.assertIn("floor", r.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_a_full_workspace_refuses_to_start(self):
        r = run("true", self.tgt, GATE_WS_PATH=self.dir.name, GATE_WS_MAX_PCT=0)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn(">= 0%", r.stderr)

    def test_a_target_dir_over_its_cap_is_stopped(self):
        # writes 1 MiB every 0.2 s up to 60 MiB; the cap is 3 MiB
        cmd = f"for i in $(seq 60); do head -c 1048576 /dev/zero > {self.tgt}/f$i; sleep 0.2; done"
        r = run(cmd, self.tgt, GATE_TGT_CAP_G=3 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn("GATE STOPPED: disk guard (target", r.stderr)
        self.assertIn("Not a test failure.", r.stderr)
        self.assertLess(len(os.listdir(self.tgt)), 60)

    def test_a_target_dir_over_its_cap_refuses_to_start(self):
        with open(os.path.join(self.tgt, "big"), "wb") as f:
            f.write(b"\0" * 2 * 2**20)
        marker = os.path.join(self.dir.name, "ran")
        r = run(f"touch {marker}", self.tgt, GATE_TGT_CAP_G=1 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn("> 0.0009765625G cap", r.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_the_run_floor_and_workspace_limit_stop_a_running_command(self):
        # start passes (floor 0, limit 101%); the run floor is only reachable mid-run
        r = run("sleep 30", self.tgt, GATE_ROOT_MIN_FREE_G=10**7)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn("G floor", r.stderr)
        flag = os.path.join(self.dir.name, "full")
        # GATE_WS_PATH appears mid-run: the start check skips a missing path, the run check does not
        r = run(f"sleep 1.5; mkdir {flag}; sleep 30", self.tgt, GATE_WS_PATH=flag, GATE_WS_MAX_PCT=0)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn(">= 0%", r.stderr)

    def test_cargo_defaults_are_set_and_an_env_value_wins(self):
        r = run("echo $CARGO_INCREMENTAL $CARGO_PROFILE_DEV_DEBUG $CARGO_PROFILE_TEST_DEBUG", self.tgt,
                CARGO_INCREMENTAL=None, CARGO_PROFILE_DEV_DEBUG="1", CARGO_PROFILE_TEST_DEBUG=None)
        self.assertEqual(r.stdout, "0 1 0\n", r.stderr)

    def test_a_killed_wrapper_takes_the_command_with_it(self):
        pidfile = os.path.join(self.dir.name, "pid")
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(sig=sig):
                if os.path.exists(pidfile):
                    os.remove(pidfile)
                # a run started under nohup or as a background job inherits ignored INT/HUP, which
                # the wrapper cannot trap; reset them so the test checks the wrapper, not its parent
                p = subprocess.Popen(["bash", GATE, "--", "bash", "-c", f"echo $$ > {pidfile}; exec sleep 60"],
                                     env=gate_env(self.tgt), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                     preexec_fn=default_signals)
                end = time.time() + 10
                while not (os.path.exists(pidfile) and read(pidfile)) and time.time() < end:
                    time.sleep(0.05)
                child = int(read(pidfile))
                p.send_signal(sig)
                p.communicate(timeout=20)
                self.assertNotEqual(p.returncode, 0)
                self.assertTrue(gone(child), f"command {child} still runs after the wrapper got {sig}")

    def test_a_command_that_ignores_int_and_term_is_killed(self):
        cmd = (f"trap '' INT TERM; for i in $(seq 120); do head -c 1048576 /dev/zero > {self.tgt}/f$i;"
               " sleep 0.2; done")
        t = time.time()
        r = run(cmd, self.tgt, GATE_TGT_CAP_G=3 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertLess(time.time() - t, 15)
        self.assertLess(len(os.listdir(self.tgt)), 60)

    def test_bad_limits_and_failed_readings_fail_closed(self):
        marker = os.path.join(self.dir.name, "ran")
        for limit in ("GATE_ROOT_START_FREE_G", "GATE_TGT_CAP_G", "GATE_WS_MAX_PCT", "GATE_POLL_S"):
            with self.subTest(limit=limit):
                r = run(f"touch {marker}", self.tgt, **{limit: "x"})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(f"{limit}=x is not", r.stderr)
        r = run(f"touch {marker}", self.tgt, GATE_ROOT_PATH="/nonexistent/gate")
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn("df failed on /nonexistent/gate", r.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_a_symlinked_target_dir_is_measured_where_it_points(self):
        with open(os.path.join(self.tgt, "big"), "wb") as f:
            f.write(b"\0" * 2 * 2**20)
        link = os.path.join(self.dir.name, "link")
        os.symlink(self.tgt, link)
        marker = os.path.join(self.dir.name, "ran")
        r = run(f"touch {marker}", link, GATE_TGT_CAP_G=1 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn(f"target {link} =", r.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_a_failed_du_reading_refuses_to_start(self):
        fake = os.path.join(self.dir.name, "bin")
        os.mkdir(fake)
        with open(os.path.join(fake, "du"), "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(fake, "du"), 0o755)
        marker = os.path.join(self.dir.name, "ran")
        r = run(f"touch {marker}", self.tgt, PATH=fake + os.pathsep + os.environ["PATH"])
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn(f"du failed on target {self.tgt}", r.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_cargo_build_target_dir_is_measured(self):
        with open(os.path.join(self.tgt, "big"), "wb") as f:
            f.write(b"\0" * 2 * 2**20)
        r = run("true", self.tgt, cwd=self.dir.name, CARGO_TARGET_DIR=None, CARGO_BUILD_TARGET_DIR=self.tgt,
                GATE_TGT_CAP_G=1 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn(f"target {self.tgt} =", r.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "needs cargo")
    def test_build_target_dir_from_cargo_config_is_measured(self):
        crate = os.path.join(self.dir.name, "crate")
        os.makedirs(os.path.join(crate, "src"))
        os.makedirs(os.path.join(crate, ".cargo"))
        with open(os.path.join(crate, "Cargo.toml"), "w") as f:
            f.write('[package]\nname = "demo"\nversion = "0.0.0"\nedition = "2021"\n\n[workspace]\n')
        open(os.path.join(crate, "src", "lib.rs"), "w").close()
        with open(os.path.join(crate, ".cargo", "config.toml"), "w") as f:
            f.write(f'[build]\ntarget-dir = "{self.tgt}"\n')
        with open(os.path.join(self.tgt, "big"), "wb") as f:
            f.write(b"\0" * 2 * 2**20)
        r = run("true", self.tgt, cwd=crate, CARGO_TARGET_DIR=None, GATE_TGT_CAP_G=1 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertIn(f"target {self.tgt} =", r.stderr)

    def test_the_target_dir_mount_has_its_own_floor(self):
        shm = "/dev/shm"
        if not os.path.isdir(shm) or os.stat(shm).st_dev == os.stat(self.dir.name).st_dev:
            self.skipTest("needs /dev/shm on its own mount")
        lo, hi = sorted((free_g(shm), free_g(self.dir.name)))
        if hi - lo < 2 or free_g(shm) > lo:
            self.skipTest("needs /dev/shm to have at least 2G less free space than the temp dir")
        tgt = tempfile.mkdtemp(dir=shm)
        try:
            r = run("true", tgt, GATE_ROOT_PATH=self.dir.name, GATE_ROOT_START_FREE_G=round((lo + hi) / 2, 1))
            self.assertEqual(r.returncode, 75, r.stderr)
            self.assertIn(f"{tgt} free", r.stderr)
        finally:
            shutil.rmtree(tgt)

    def test_a_symlinked_target_dir_on_another_mount_gets_that_mounts_floor(self):
        shm = "/dev/shm"
        if not os.path.isdir(shm) or os.stat(shm).st_dev == os.stat(self.dir.name).st_dev:
            self.skipTest("needs /dev/shm on its own mount")
        lo, hi = sorted((free_g(shm), free_g(self.dir.name)))
        if hi - lo < 2 or free_g(shm) > lo:
            self.skipTest("needs /dev/shm to have at least 2G less free space than the temp dir")
        real = tempfile.mkdtemp(dir=shm)
        link = os.path.join(self.dir.name, "link")
        os.symlink(real, link)
        marker = os.path.join(self.dir.name, "ran")
        try:
            r = run(f"touch {marker}", link, GATE_ROOT_PATH=self.dir.name,
                    GATE_ROOT_START_FREE_G=round((lo + hi) / 2, 1))
            self.assertEqual(r.returncode, 75, r.stderr)
            self.assertIn(f"{link} free", r.stderr)
            self.assertFalse(os.path.exists(marker))
        finally:
            shutil.rmtree(real)

    def test_a_target_dir_exactly_at_its_cap_runs_and_one_kib_under_stops(self):
        with open(os.path.join(self.tgt, "big"), "wb") as f:
            f.write(b"\1" * 2 * 2**20)
        k = int(subprocess.run(["du", "-skL", self.tgt], capture_output=True, text=True,
                               check=True).stdout.split()[0])
        marker = os.path.join(self.dir.name, "ran")
        r = run(f"touch {marker}", self.tgt, GATE_TGT_CAP_G=repr(k / 2**20))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(marker), "a target at the cap is not over it")
        os.remove(marker)
        r = run(f"touch {marker}", self.tgt, GATE_TGT_CAP_G=repr((k - 1) / 2**20))
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_a_stopped_command_gets_the_grace_after_int_before_term(self):
        # on INT the command takes 0.5 s to clean up (under the 1 s grace); TERM would cut it short.
        # The gate starts it as a background job, which ignores INT unless the gate gives it back.
        done = os.path.join(self.dir.name, "cleaned")
        cmd = (f"trap 'sleep 0.5; touch {done}; exit 1' INT; for i in $(seq 60); do"
               f" head -c 1048576 /dev/zero > {self.tgt}/f$i; sleep 0.2; done")
        r = run(cmd, self.tgt, GATE_TGT_CAP_G=3 / 1024)
        self.assertEqual(r.returncode, 75, r.stderr)
        self.assertTrue(os.path.exists(done), "TERM came before the INT grace ran out")


if __name__ == "__main__":
    unittest.main()
