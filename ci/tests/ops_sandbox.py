"""A sandbox for ops script tests: every run gets a fresh temp root with its own HOME and
TMPDIR, and a PATH that holds only the sandbox `bin/` directory. `bin/` links the plain tools a
script may use and stubs every system-changing command (systemctl, iptables, sudo, ...): a stub
records its call and fails, so a script under test never reaches the host. Nothing is written
outside the temp root, and the root is removed when the sandbox closes.

    with Sandbox() as sb:
        sb.tool("xone", "echo $* > argv")
        r = sb.run(SCRIPT, "arg", env={"NETWORK": "apothem"})
        assert not sb.forbidden_calls()

`mktemp` always gets a template under TMPDIR (BSD mktemp otherwise ignores TMPDIR). `flock` is
linked when the host has it (util-linux); else a small fcntl shim stands in for
`flock [-n] [-x] FILE CMD...`, so lock-state tests also run on a host without util-linux.
Properties draw their cases from `rng()`: set XONE_PROP_SEED to replay a run.
"""

import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# plain tools a script may run; each is linked from the host PATH when the host has it
TOOLS = (
    "awk", "basename", "bash", "cat", "chmod", "cp", "cut", "date", "diff", "dirname", "echo", "env",
    "false", "find", "grep", "head", "hostname", "id", "ln", "ls", "mkdir", "mv", "od",
    "paste", "printf", "readlink", "rm", "sed", "sh", "sha256sum", "sleep", "sort", "stat", "tail",
    "tee", "test", "touch", "tr", "true", "uname", "wc", "xargs",
)

# commands that change the host or reach the network: stubbed, recorded and failed
FORBIDDEN = (
    "apt", "apt-get", "crontab", "curl", "dnf", "docker", "ip6tables", "iptables", "journalctl",
    "mount", "nft", "reboot", "service", "shutdown", "ssh", "su", "sudo", "systemctl", "ufw",
    "useradd", "usermod", "wget", "yum",
)

FORBIDDEN_EXIT = 97

_FLOCK_SHIM = """#!{python} -I
# flock [-n] [-x|-e] FILE CMD [ARG...]: the util-linux form the ops scripts use, on fcntl.flock
import fcntl, os, subprocess, sys
args, nb = sys.argv[1:], False
while args and args[0].startswith("-"):
    nb = nb or args[0] in ("-n", "--nonblock")
    args = args[1:]
fd = os.open(args[0], os.O_RDONLY | os.O_CREAT, 0o644)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nb else 0))
except BlockingIOError:
    sys.exit(1)
sys.exit(subprocess.call(args[1:]) if len(args) > 1 else 0)
"""


def rng():
    """The case generator of a property; XONE_PROP_SEED replays a run."""
    seed = int(os.environ.get("XONE_PROP_SEED", "4630"))
    return random.Random(seed)


def bash_at_least(major, minor):
    """Whether the host bash is at least major.minor (bash before 4.4 treats an empty array as
    unset under `set -u`)."""
    out = subprocess.run(
        ["bash", "-c", 'echo "${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"'],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return (int(out[0]), int(out[1])) >= (major, minor)


class Sandbox:
    def __init__(self):
        self._t = tempfile.TemporaryDirectory(prefix="xone-ops-")
        self.root = Path(self._t.name).resolve()
        self.home, self.tmp, self.bin = (self.root / n for n in ("home", "tmp", "bin"))
        for d in (self.home, self.tmp, self.bin):
            d.mkdir()
        self.calls = self.root / "forbidden.log"
        host_path = os.environ.get("PATH", os.defpath)
        for t in TOOLS:
            real = shutil.which(t, path=host_path)
            if real:
                (self.bin / t).symlink_to(real)
        real = shutil.which("flock", path=host_path)
        if real:
            (self.bin / "flock").symlink_to(real)
        else:
            self._write("flock", _FLOCK_SHIM.format(python=sys.executable))
        # BSD mktemp ignores TMPDIR when it gets no template: give it one inside the sandbox
        real = shutil.which("mktemp", path=host_path)
        self.tool("mktemp", f'case "$*" in *X*) exec "{real}" "$@" ;; esac\n'
                            f'exec "{real}" "$@" "$TMPDIR/tmp.XXXXXXXXXX"\n')
        for t in FORBIDDEN:
            self.tool(t, f'printf "%s\\n" "{t} $*" >> "{self.calls}"\nexit {FORBIDDEN_EXIT}\n')

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._t.cleanup()

    def _write(self, name, text):
        p = self.bin / name
        if p.is_symlink() or p.exists():
            p.unlink()
        p.write_text(text)
        p.chmod(0o755)
        return p

    def tool(self, name, body):
        """Puts a `/bin/sh` script named `name` on the sandbox PATH (over a linked tool)."""
        return self._write(name, "#!/bin/sh\n" + body)

    def env(self, extra=None):
        e = {
            "PATH": str(self.bin),
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "LANG": "C",
            "LC_ALL": "C",
        }
        e.update(extra or {})
        return e

    def run(self, script, *args, env=None, timeout=60):
        """Runs `script` with the sandbox bash, PATH, HOME and TMPDIR and nothing else of the
        caller's environment, from the sandbox root."""
        return subprocess.run(
            [str(self.bin / "bash"), str(script), *map(str, args)],
            env=self.env(env), cwd=self.root, capture_output=True, text=True, timeout=timeout,
        )

    def forbidden_calls(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []
