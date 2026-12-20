#!/usr/bin/env python3
"""Resumable EEST consume-engine runner, split by fork (plus the transition sets).

Usage: consume_engine.py <hive-checkout> <xone-binary> --out DIR [--forks Osaka,Amsterdam,BPO2ToAmsterdamAtTime15k] [--tag v21.0.3] [--rerun]
Hegota devnet: --forks Bogota,AmsterdamToBogotaAtTime15k --tag tests-hegota-devnet@v0.1.0
--tag takes a fixture release name or an image tag. A release name becomes the image tag of
ghcr.io/ethereum/execution-specs/hive/consume-engine as Hive documents it (tests@v21.0.3 -> v21.0.3,
tests-hegota-devnet@v0.1.0 -> hegota-devnet-v0.1.0); a pinned digest in
conformance/hive/expected-failures.json ("profiles") is appended, so the run uses that exact image.
The baseline of a profile tag is its own "profiles" entry, never the Amsterdam count.

One Hive run per fork (Osaka, Amsterdam and the BPO2ToAmsterdamAtTime15k transition set, so the union is the run.sh limit). Hive also
writes a suite file when it is stopped (SIGTERM, time limit, crash): the cases done so far, and the
running ones as failed "terminated by host". So a fork is finished only when Hive exited 0 and no case
was terminated by the host; otherwise it is NOT RUN. A finished fork is saved to DIR/<fork>.json at once
(write, then rename) with the binary hash, EELS tag and Hive commit. A rerun with the same --out skips
a finished fork only when all three match; any other record is deleted at the start, and summary() counts
only matching records, so an interrupted rerun never reports an old binary's results. --rerun forgets all. The verdict is COMPLETE only when every
fork passed and the summed passed count reaches the baseline of conformance/hive/expected-failures.json;
exit code 0 only then. A SIGTERM or Ctrl-C stops Hive too and still prints the summary.
Counts come from conformance/hive/gate.py (the same reader the Hive gate uses).
"""
import argparse, hashlib, json, os, shutil, signal, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "hive"))
from gate import results  # noqa: E402

SUITE = "eels/consume-engine"
STRICT = "disable_strict_exception_matching=nimbus-el,xoners"


TRANSITION = "BPO2ToAmsterdamAtTime15k"  # pseudo-fork: its ids sit under tests/{amsterdam,berlin,prague}
# Transition sets: pseudo-forks whose ids carry fork_<name> under the test directories of either side.
TRANSITIONS = (TRANSITION, "AmsterdamToBogotaAtTime15k")
EXPECTED = HERE.parent / "hive" / "expected-failures.json"


def sim_limit(fork):
    if fork in TRANSITIONS:
        return f".*fork_{fork}.*"
    if fork == "Bogota":
        # every test directory of the Hegota release filled for Bogota; the "-" keeps the
        # BogotaBPO* and BogotaToBPO* sets out
        return ".*fork_Bogota-.*"
    return f".*tests/(osaka|amsterdam)/.*fork_{fork}.*"


def image_tag(tag):
    """The consume image tag of a fixture release name (Hive simulators/ethereum/eels/README.md, Tags)."""
    name, at, version = tag.partition("@")
    if not at:
        return tag  # already an image tag
    if name == "tests":
        return version
    if name.startswith("tests-"):
        return f"{name[len('tests-'):]}-{version}"
    raise ValueError(f"not a fixture release name: {tag}")


def profile(tag):
    """The "profiles" entry of expected-failures.json for this tag, or None (the Amsterdam suites)."""
    return json.loads(EXPECTED.read_text()).get("profiles", {}).get(image_tag(tag).split("@")[0])


def build_tag(tag):
    """--sim.buildarg tag=: the image tag, with the profile's pinned digest when it records one."""
    t = image_tag(tag)
    digest = ((profile(tag) or {}).get("images") or {}).get(SUITE.split("/")[1])
    return f"{t}@{digest}" if digest and "@" not in t else t


def baseline(tag="v21.0.3"):
    p = profile(tag)
    doc = p if p is not None else json.loads(EXPECTED.read_text())
    return doc["suites"][SUITE]["passed"]


def meta(hive, xone, tag):
    c = subprocess.run(["git", "-C", str(hive), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return {"xone": hashlib.sha256(Path(xone).read_bytes()).hexdigest(), "tag": tag, "hive": c}


def run_fork(hive, out, fork, tag, m):
    logs = out / f"hive-{fork}"
    shutil.rmtree(logs, ignore_errors=True)
    cmd = [str(hive / "hive"), "--sim", f"ethereum/{SUITE}", "--client", "xoners", "--sim.parallelism", "2",
           "--client.checktimelimit", "300s", "--sim.buildarg", f"tag={build_tag(tag)}", "--sim.buildarg", STRICT,
           "--sim.limit", sim_limit(fork), "--results-root", str(logs)]
    p = subprocess.Popen(cmd, cwd=hive)
    try:
        rc = p.wait()
    except BaseException:  # SIGTERM (as KeyboardInterrupt) or Ctrl-C: stop Hive too, it writes a partial file
        p.terminate()
        p.wait()
        raise
    got = results(logs).get(SUITE)
    cut = any("terminated by host" in f.read_text(errors="replace") for f in logs.glob("*.json"))
    if rc != 0 or cut or not got or got[0] == 0:
        return None
    ran, passed, failed = got
    return {"fork": fork, "run": ran, "passed": passed, "failed": failed, **m}


def save(out, rec):
    tmp = out / f".{rec['fork']}.tmp"
    tmp.write_text(json.dumps(rec, indent=2) + "\n")
    os.replace(tmp, out / f"{rec['fork']}.json")


def current(path, m):
    """The saved record when its meta (binary hash, tag, Hive commit) matches this run, else None."""
    try:
        rec = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return rec if all(rec.get(k) == v for k, v in m.items()) else None


def summary(out, forks, m):
    """(markdown, complete). A fork without a saved result for THIS run (meta m) is NOT RUN, never a pass."""
    rows, complete, total = ["| fork | run | passed | failed | status |", "|---|---:|---:|---:|---|"], True, 0
    for f in forks:
        rec = current(out / f"{f}.json", m)
        if rec is None:
            rows.append(f"| {f} | - | - | - | NOT RUN |")
            complete = False
        else:
            bad = len(rec["failed"])
            rows.append(f"| {f} | {rec['run']} | {rec['passed']} | {bad} | {'FAIL' if bad else 'PASS'} |")
            complete &= bad == 0
            total += rec["passed"]
    want = baseline(m["tag"])
    if total < want:
        rows.append(f"passed {total} < baseline {want}")
        complete = False
    return "\n".join(rows) + "\n" + ("COMPLETE\n" if complete else "INCOMPLETE: a fork is NOT RUN, has a failure, or passed is below the baseline\n"), complete


def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("hive"), a.add_argument("xone")
    a.add_argument("--out", required=True)
    a.add_argument("--forks", default=f"Osaka,Amsterdam,{TRANSITION}")
    a.add_argument("--tag", default=os.environ.get("EELS_TAG", "v21.0.3"))
    a.add_argument("--rerun", action="store_true")
    a = a.parse_args(argv)
    hive, out, forks = Path(a.hive).resolve(), Path(a.out), [f for f in a.forks.split(",") if f]
    out.mkdir(parents=True, exist_ok=True)
    if not (hive / "hive").exists():
        subprocess.run(["go", "build", "."], cwd=hive, check=True)
    m = meta(hive, a.xone, a.tag)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    client = hive / "clients" / "xoners"
    shutil.rmtree(client, ignore_errors=True)
    shutil.copytree(HERE.parent / "hive" / "xoners", client)
    shutil.copy(a.xone, client / "xone")
    for f in forks:  # a record of another binary, tag or Hive commit (or --rerun) is dropped before anything runs
        if a.rerun or current(out / f"{f}.json", m) is None:
            (out / f"{f}.json").unlink(missing_ok=True)
    try:
        for f in forks:
            done = out / f"{f}.json"
            if done.exists():
                print(f"{f}: finished earlier, skipped", flush=True)
                continue
            rec = run_fork(hive, out, f, a.tag, m)
            print(f"{f}: {'NOT RUN (no result)' if rec is None else 'saved'}", flush=True)
            if rec:
                save(out, rec)
            else:
                done.unlink(missing_ok=True)
    except KeyboardInterrupt:
        print("interrupted", flush=True)
    text, complete = summary(out, forks, m)
    print(text, end="")
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
