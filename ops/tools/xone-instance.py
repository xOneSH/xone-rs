#!/usr/bin/env python3
"""Named local instances, per-instance lock and action history (#633 #707 #726).

State lives under $XONE_HOME (default /etc/xone/managed): instances.json, locks/NAME.lock, history/NAME.jsonl.

  xone-instance.py add NAME --network apothem --datadir /data/xone/a [--service xone@a]
  xone-instance.py list | show NAME | rm NAME | inventory
  xone-instance.py run NAME OP [--wait SECONDS] -- COMMAND...   run under the instance lock, record the action
  xone-instance.py history NAME

`rm` removes the registry entry only; it never touches the datadir. The registry holds no signing material:
a field named like a key, secret or password is refused.
"""
import hashlib, json, os, socket, sys, time, uuid

VERSION = 1
FORBIDDEN = ("key", "secret", "password", "mnemonic", "token")


def home():
    return os.environ.get("XONE_HOME", "/etc/xone/managed")


def load():
    try:
        return json.load(open(os.path.join(home(), "instances.json")))
    except FileNotFoundError:
        return {"version": VERSION, "instances": {}}


def save(reg):
    os.makedirs(home(), exist_ok=True)
    p = os.path.join(home(), "instances.json"); tmp = p + ".tmp"
    json.dump(reg, open(tmp, "w"), indent=1, sort_keys=True); os.replace(tmp, p)


def add(name, **f):
    for k in f:
        if any(w in k.lower() for w in FORBIDDEN):
            raise ValueError(f"refused: field {k!r} may hold signing material")
    reg = load(); ins = reg["instances"]
    f.setdefault("service", f"xone@{name}")
    if name in ins:
        raise ValueError(f"instance {name} exists")
    for n, e in ins.items():
        for k in ("datadir", "service"):
            if e.get(k) == f[k]:
                raise ValueError(f"{k} {f[k]} is already used by {n}")
    ins[name] = f; save(reg)


def remove(name):
    reg = load(); reg["instances"].pop(name); save(reg)  # the datadir is not touched


def inventory():
    return {n: os.path.isdir(e["datadir"]) for n, e in load()["instances"].items()}


def alive(pid):
    try:
        os.kill(pid, 0); return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def lock_path(name):
    return os.path.join(home(), "locks", name + ".lock")


def acquire(name, op, wait=0.0):
    os.makedirs(os.path.dirname(lock_path(name)), exist_ok=True)
    end = time.time() + wait
    while True:
        try:
            fd = os.open(lock_path(name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, json.dumps({"pid": os.getpid(), "host": socket.gethostname(), "op": op, "time": int(time.time())}).encode())
            os.close(fd); return
        except FileExistsError:
            o = json.load(open(lock_path(name))) if os.path.getsize(lock_path(name)) else {}
            # A stale owner (same host, dead pid) is reported; it is never removed silently.
            stale = o.get("host") == socket.gethostname() and not alive(o.get("pid", 0))
            if time.time() >= end:
                raise RuntimeError(f"{name} is locked by {o}" + ("; the owner is dead (stale), remove the lock file by hand after review: " + lock_path(name) if stale else ""))
            time.sleep(0.1)


def release(name):
    try:
        os.unlink(lock_path(name))
    except FileNotFoundError:
        pass


def log(name, op, op_id, outcome, before):
    os.makedirs(os.path.join(home(), "history"), exist_ok=True)
    e = load()["instances"].get(name)
    h = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()[:16]
    rec = {"ts": int(time.time()), "op_id": op_id, "op": op, "user": os.environ.get("SUDO_USER") or os.environ.get("USER", "?"),
           "outcome": outcome, "before": before, "after": h(e)}
    with open(os.path.join(home(), "history", name + ".jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")  # command arguments are never recorded: they can hold secrets


def run(name, op, cmd, wait=0.0):
    import subprocess
    e = load()["instances"].get(name)
    if e is None:
        raise ValueError(f"unknown instance {name}")
    h = hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()[:16]
    acquire(name, op, wait)
    oid = uuid.uuid4().hex[:12]
    try:
        rc = subprocess.call(cmd)
        log(name, op, oid, "ok" if rc == 0 else f"failed rc={rc}", h)
        return rc
    except BaseException as x:
        log(name, op, oid, "error " + type(x).__name__, h); raise
    finally:
        release(name)


def main(argv):
    if not argv:
        print(__doc__); return 2
    c, a = argv[0], argv[1:]
    try:
        if c == "add":
            o = dict(zip([x[2:] for x in a[1::2]], a[2::2]))
            add(a[0], **o)
        elif c == "list":
            print("\n".join(load()["instances"]))
        elif c == "show":
            print(json.dumps(load()["instances"][a[0]], indent=1))
        elif c == "rm":
            remove(a[0]); print("registry entry removed; data kept")
        elif c == "inventory":
            for n, ok in inventory().items():
                print(n, "datadir present" if ok else "datadir missing")
        elif c == "history":
            print(open(os.path.join(home(), "history", a[0] + ".jsonl")).read(), end="")
        elif c == "run":
            i = a.index("--"); w = float(a[a.index("--wait") + 1]) if "--wait" in a else 0.0
            return run(a[0], a[1], a[i + 1:], w)
        else:
            print(__doc__); return 2
    except (ValueError, RuntimeError, KeyError, FileNotFoundError) as x:
        print("xone-instance:", x, file=sys.stderr); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
