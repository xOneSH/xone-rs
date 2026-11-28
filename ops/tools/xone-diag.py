#!/usr/bin/env python3
"""Read-only diagnostics: why a unit stopped (#699) and a redacted support bundle (#713).

  xone-diag.py incident UNIT            reads `systemctl show` and `journalctl -u UNIT -n 300`
  xone-diag.py bundle UNIT OUT.tar.gz [--max-bytes N] [--config FILE]...   writes a local archive; upload is up to you

Nothing is deleted or restarted. Secrets are redacted before they reach the output or an archive.
"""
import io, json, re, subprocess, sys, tarfile, time

REDACT = [
    (re.compile(r"(--ethstats[ =][^\s:]+:)[^@\s]+(@)"), r"\1<redacted>\2"),
    (re.compile(r"(--password[ =])\S+"), r"\1<redacted>"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PRIVATE_?KEY|JWT)[A-Z0-9_]*\s*[=:]\s*)\S+"), r"\1<redacted>"),
    (re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "<redacted-hex32>"),
    (re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"), "<redacted-hex32>"),
]
# Each cause maps to a targeted, non-destructive suggestion.
CAUSES = [
    ("start-limit", re.compile(r"start-limit-hit|Start request repeated too quickly"),
     "systemd stopped retrying; fix the cause first, then `systemctl reset-failed UNIT`"),
    ("oom-kill", re.compile(r"oom-kill|Out of memory|Killed process"), "the kernel killed the node for memory; add memory or lower the cache settings"),
    ("disk-admission", re.compile(r"disk_full|disk_low|No space left"), "free disk space or move the datadir; no data was deleted"),
    ("config-refusal", re.compile(r"exit(?:ed)?,? (?:with )?(?:code|status)[ =]2\b|status=2/|usage|invalid value|unknown flag", re.I),
     "the node refused its configuration; read the line before the exit and fix the flag or env variable"),
]


def redact(text):
    for rx, sub in REDACT:
        text = rx.sub(sub, text)
    return text


def classify(show, journal):
    kv = dict(l.split("=", 1) for l in show.splitlines() if "=" in l)
    res, status = kv.get("Result", ""), kv.get("ExecMainStatus", "")
    blob = f"Result={res}\n{journal}"
    if res == "start-limit-hit":
        return "start-limit", CAUSES[0][2]
    if res == "oom-kill":
        return "oom-kill", CAUSES[1][2]
    if res == "signal":
        return f"signal {status}", "the node was ended by a signal (9 is a kill from outside, 11 a crash); read the journal before the exit"
    for name, rx, hint in CAUSES:
        if rx.search(blob):
            return name, hint
    if not journal.strip():
        return "unknown", "the journal is empty or not readable; run as a user in group systemd-journal"
    return "unknown", "no known cause matched; run `xone-diag.py bundle` and attach it"


def cmd(*a):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=30)
        return r.stdout, r.returncode
    except (OSError, subprocess.SubprocessError):
        return "", 127


def journal_text(unit):
    out, rc = cmd("journalctl", "-u", unit, "-n", "300", "--no-pager")
    return out


def bundle(out_path, members, max_bytes=2_000_000):
    """members: {name: text}. Redacts, caps the total, and records what was cut in MANIFEST.json."""
    manifest = {"version": 1, "time": int(time.time()), "max_bytes": max_bytes, "members": {}}
    used = 0
    with tarfile.open(out_path, "w:gz") as tf:
        for name, text in members.items():
            data = redact(text).encode()
            room = max(0, max_bytes - used)
            cut = len(data) > room
            data = data[:room]
            used += len(data)
            manifest["members"][name] = {"bytes": len(data), "truncated": cut}
            ti = tarfile.TarInfo(name); ti.size = len(data); ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
        m = json.dumps(manifest, indent=1).encode()
        ti = tarfile.TarInfo("MANIFEST.json"); ti.size = len(m); tf.addfile(ti, io.BytesIO(m))
    return manifest


def main(argv):
    if len(argv) < 2 or argv[0] not in ("incident", "bundle"):
        print(__doc__); return 2
    unit = argv[1]
    show, _ = cmd("systemctl", "show", unit, "-p", "Result", "-p", "ExecMainStatus", "-p", "NRestarts")
    jr = journal_text(unit)
    if argv[0] == "incident":
        c, hint = classify(show, jr)
        print(f"cause: {c}\nnext: {hint}")
        return 0
    out = argv[2]
    mx = int(argv[argv.index("--max-bytes") + 1]) if "--max-bytes" in argv else 2_000_000
    mem = {"systemctl-show.txt": show, "journal.txt": jr}
    for i, a in enumerate(argv):
        if a == "--config":
            try:
                mem["config-" + argv[i + 1].replace("/", "_")] = open(argv[i + 1]).read()
            except OSError as e:
                mem["config-missing.txt"] = str(e)
    m = bundle(out, mem, mx)
    print(json.dumps(m)); return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
