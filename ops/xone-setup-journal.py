#!/usr/bin/env python3
"""xone-setup-journal.py (#629): run setup steps once, resume an interrupted setup, and redo a
step whose result changed.

    ops/xone-setup-journal.py run JOURNAL STEP [--artifact PATH ...] -- COMMAND [ARG ...]
    ops/xone-setup-journal.py status JOURNAL
    ops/xone-setup-journal.py forget JOURNAL STEP

JOURNAL is a JSON file (version 1) in the operator workspace, for example
/etc/xone/NAME.setup.json, never in the datadir. `run` skips STEP when the journal says it
completed AND every artifact it recorded still exists with the same SHA-256; otherwise it runs
COMMAND, and only when COMMAND exits 0 records the step with the SHA-256 of each --artifact (an
artifact the command did not create is an error). A step that failed or was interrupted is not
recorded, so the next run repeats it; steps must therefore be safe to repeat (create a user only
if absent, and so on). The journal holds step names, artifact paths and hashes, the exit time
and the command name only: never arguments, environment, passwords or keys. It is written
atomically (temporary file and rename), so an interrupt never leaves a half-written journal.
Exit status: COMMAND's own on failure, 0 when done or skipped, 2 for bad usage or a missing
artifact.
"""
import hashlib
import json
import os
import subprocess
import sys
import time


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load(path):
    try:
        with open(path) as f:
            j = json.load(f)
    except FileNotFoundError:
        return {"version": 1, "steps": {}}
    if j.get("version") != 1:
        sys.exit(f"setup-journal: {path}: unsupported journal version {j.get('version')}")
    return j


def save(path, j):
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(j, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def still_valid(step):
    for p, h in step["artifacts"].items():
        if not os.path.isfile(p):
            return f"{p} is gone"
        if sha(p) != h:
            return f"{p} changed"
    return None


def main(argv):
    if len(argv) < 2 or argv[0] not in ("run", "status", "forget"):
        print(__doc__, file=sys.stderr)
        return 2
    cmd, path = argv[0], argv[1]
    j = load(path)
    if cmd == "status":
        if not j["steps"]:
            print("no completed steps")
        for name, s in j["steps"].items():
            why = still_valid(s)
            print(f"{name:<24} {'changed: ' + why if why else 'done'}  ({s['command']}, {s['at']})")
        return 0
    if len(argv) < 3:
        print("setup-journal: STEP is required", file=sys.stderr)
        return 2
    name = argv[2]
    if cmd == "forget":
        j["steps"].pop(name, None)
        save(path, j)
        return 0
    rest = argv[3:]
    if "--" not in rest:
        print("setup-journal: run needs -- COMMAND", file=sys.stderr)
        return 2
    i = rest.index("--")
    opts, command = rest[:i], rest[i + 1:]
    if not command or len(opts) % 2 or any(o != "--artifact" for o in opts[::2]):
        print("setup-journal: usage: run JOURNAL STEP [--artifact PATH ...] -- COMMAND", file=sys.stderr)
        return 2
    arts = [os.path.abspath(p) for p in opts[1::2]]
    prev = j["steps"].get(name)
    if prev and sorted(prev["artifacts"]) == sorted(arts):
        why = still_valid(prev)
        if why is None:
            print(f"setup-journal: {name}: already done, skipped")
            return 0
        print(f"setup-journal: {name}: {why}; running it again")
    try:
        rc = subprocess.call(command)
    except KeyboardInterrupt:
        print(f"setup-journal: {name}: interrupted; not recorded, the next run repeats it", file=sys.stderr)
        return 130
    if rc != 0:
        print(f"setup-journal: {name}: exit {rc}; not recorded, the next run repeats it", file=sys.stderr)
        return rc
    missing = [p for p in arts if not os.path.isfile(p)]
    if missing:
        print(f"setup-journal: {name}: artifact not created: {', '.join(missing)}", file=sys.stderr)
        return 2
    j["steps"][name] = {"artifacts": {p: sha(p) for p in arts},
                        "command": os.path.basename(command[0]),
                        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    save(path, j)
    print(f"setup-journal: {name}: done")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
