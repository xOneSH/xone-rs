#!/usr/bin/env python3
"""hegota-devnet-0 Ethereum parity runner: one manifest (manifest.toml), one receipt.

  parity.py run --out DIR [--sources DIR] [--xone BIN] [--fixtures DIR]

--sources holds upstream copies at the pinned commits (eels/, sysasm/, eip-8483.md); missing files are
downloaded from raw.githubusercontent.com into it. --fixtures is an extracted fixture release with one
blockchain-test JSON per upstream test function, named <function>.json; it is used only when the manifest
pins a release and xOneRS builds the EIP-8483 requests.

Statuses: pass and fail come only from an executed check. blocked names the missing input. source-read
compares upstream bytes or text and is never an interop pass. Every row is counted, none is skipped.
Writes DIR/receipt.json, DIR/summary.md and DIR/SHA256SUMS. Exit 0: no fail. Exit 1: a fail.
Exit 2: the manifest is refused (an EIP forbidden in Ethereum mode is on).
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tomllib, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
RAW = "https://raw.githubusercontent.com"
SUMMARY = re.compile(r"(\d+) case\(s\) run, (\d+) passed, (\d+) failed")
UNREADABLE = re.compile(r"(\d+) unreadable file")
SKIPPED = re.compile(r"skipped (\d+) x ")
# EIPs that must never be on in Ethereum mode. The manifest may add to this set, never remove from it.
FORBIDDEN = frozenset({8355})
FIXTURE_TIMEOUT = 300


def sha(b):
    return hashlib.sha256(b).hexdigest()


def hexbytes(text):
    return bytes.fromhex(text.strip().removeprefix("0x"))


def check_mode(doc):
    """Refuse a manifest that turns on an EIP that must stay out of Ethereum mode.

    The forbidden set is the built-in FORBIDDEN plus whatever the manifest lists, so editing the
    manifest cannot shrink it. The mode must be "ethereum", and every EIP entry must be an integer."""
    meta = doc["meta"]
    if meta.get("mode") != "ethereum":
        raise SystemExit(f"refused: mode must be \"ethereum\", got {meta.get('mode')!r}")
    lists = {}
    for key in ("ethereum_mode_eips", "forbidden_in_ethereum_mode"):
        entries = meta.get(key)
        if not isinstance(entries, list) or any(type(e) is not int for e in entries):
            raise SystemExit(f"refused: {key} must be a list of integers")
        lists[key] = set(entries)
    on = lists["ethereum_mode_eips"] & (FORBIDDEN | lists["forbidden_in_ethereum_mode"])
    if on:
        raise SystemExit(f"refused: EIP {sorted(on)} must stay out of Ethereum mode")


class Sources:
    def __init__(self, root, spec, fetch=True):
        self.root, self.spec, self.fetch = Path(root), spec, fetch

    def get(self, repo_key, path):
        local = self.root / repo_key / path
        if not local.exists():
            if not self.fetch:
                return None
            repo, commit = {"eels": ("eels_repo", "eels_commit"), "sysasm": ("sysasm_repo", "sysasm_commit"),
                            "eip": ("eip_repo", "eip8483_commit")}[repo_key]
            url = f"{RAW}/{self.spec[repo]}/{self.spec[commit]}/{path}"
            try:
                data = urllib.request.urlopen(url, timeout=60).read()
            except OSError:
                return None
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_bytes(data)
        return local.read_bytes()


def contract_rows(doc, src):
    spec, rows = doc["spec"], []
    eip = src.get("eip", "EIPS/eip-8483.md")
    fork = src.get("eels", spec["eels_fork_file"])
    fdir = doc["fixtures"]["source_dir"]
    for c in doc["contract"]:
        checks, missing = {}, []
        run = src.get("sysasm", c["sysasm_runtime"])
        init = src.get("sysasm", c["sysasm_initcode"])
        dep = src.get("eels", f"{fdir}/{c['eels_deploy']}")
        for name, blob in (("sysasm runtime", run), ("sysasm initcode", init), ("eels deploy", dep),
                           ("eip text", eip), ("eels fork file", fork)):
            if blob is None:
                missing.append(name)
        if not missing:
            run_b, init_b = hexbytes(run.decode()), hexbytes(init.decode())
            dep_b = hexbytes(json.loads(dep)["initcode"])
            checks = {
                "runtime_sha256": sha(run_b) == c["runtime_sha256"] and len(run_b) == c["runtime_len"],
                "initcode_sha256": sha(init_b) == c["initcode_sha256"] and len(init_b) == c["initcode_len"],
                "eels_initcode_equals_sysasm": dep_b == init_b,
                "runtime_inside_initcode": run_b in init_b,
                "eip_text_carries_runtime": run_b.hex() in eip.decode().lower(),
                "eip_sha256": sha(eip) == spec["eip8483_sha256"],
                "eels_fork_file_sha256": sha(fork) == spec["eels_fork_file_sha256"],
                "eels_address": c["address"][2:].lower() in fork.decode().lower(),
                "eels_request_type": f"type: ClassVar[int] = {c['request_type']}" in fork.decode(),
            }
        status = "blocked" if missing else ("source-read" if all(checks.values()) else "fail")
        rows.append({"kind": "contract", "name": c["name"], "status": status, "checks": checks,
                     "missing": missing, "runtime_sha256": c["runtime_sha256"], "address": c["address"]})
    return rows


def run_fixture(xone, path):
    """pass only when xone exited 0, at least one case ran, none failed and nothing was skipped."""
    try:
        p = subprocess.run([xone, "evm", "blocktest", "--state.eth", str(path)], capture_output=True, text=True, errors="replace",
                           timeout=FIXTURE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "fail", f"timeout {FIXTURE_TIMEOUT}s"
    except OSError as e:
        return "fail", f"cannot run xone: {e}"
    m = SUMMARY.search(p.stderr)
    if not m or int(m[1]) == 0:
        return "fail", f"no case ran ({p.stderr[-200:].strip()})"
    detail = f"{m[1]} run, {m[2]} passed, {m[3]} failed"
    if p.returncode != 0:
        return "fail", f"xone exited {p.returncode} ({detail})"
    unreadable = sum(int(n) for n in UNREADABLE.findall(p.stderr))
    skipped = sum(int(n) for n in SKIPPED.findall(p.stderr))
    if unreadable or skipped:
        return "fail", f"skipped or unreadable cases: {skipped} skipped, {unreadable} unreadable ({detail})"
    return ("pass" if m[3] == "0" else "fail"), detail


def fixture_rows(doc, src, xone=None, fixtures=None):
    fx, rows = doc["fixtures"], []
    for f in doc["fixture"]:
        body = src.get("eels", f"{fx['source_dir']}/{f['file']}")
        got = sha(body) if body is not None else None
        for t in f["tests"]:
            row = {"kind": "fixture", "name": f"{f['file']}::{t}", "source_sha256": got}
            reasons = []
            if body is None:
                reasons.append("upstream source missing")
            elif got != f["sha256"]:
                row.update(status="fail", detail=f"source drift: sha256 {got} != pin {f['sha256']}")
                rows.append(row)
                continue
            elif f"def {t}(" not in body.decode():
                row.update(status="fail", detail="test function absent at the pinned commit")
                rows.append(row)
                continue
            if not fx["release_tag"]:
                reasons.append("no hegota-devnet-0 fixture release")
            if not doc["meta"]["xoners_eip8483"]:
                reasons.append("xOneRS builds request types 0x00-0x04 only")
            if not reasons and not (xone and fixtures):
                reasons.append("no --xone binary or --fixtures directory given")
            if reasons:
                row.update(status="blocked", detail="; ".join(reasons))
            else:
                path = Path(fixtures) / f"{t}.json"
                if not path.exists():
                    row.update(status="fail", detail=f"release has no fixture {path.name}")
                else:
                    row["status"], row["detail"] = run_fixture(xone, path)
                    row["fixture_sha256"] = sha(path.read_bytes())
            rows.append(row)
    return rows


def comparison_rows(doc, docker=None):
    docker = shutil.which("docker") if docker is None else docker
    cmp_, clients = doc["comparison"], {c["name"]: c for c in doc["client"]}
    el, cl = clients[cmp_["reference_el"]], clients[cmp_["cl"]]
    rows = []
    for case in cmp_["cases"]:
        reasons = []
        if not docker:
            reasons.append("no container runtime on this host")
        for c in (el, cl):
            if not c["digest"]:
                reasons.append(f"{c['image']} not published")
        if not doc["genesis"]["genesis_sha256"]:
            reasons.append("no published genesis")
        if not doc["meta"]["xoners_eip8483"] and case.startswith("activation"):
            reasons.append("xOneRS builds request types 0x00-0x04 only")
        row = {"kind": "comparison", "name": case, "reference_el": el["image"], "reference_el_digest": el["digest"],
               "cl": cl["image"], "cl_digest": cl["digest"]}
        if case.startswith("pre-fork"):
            # Before the fork no client emits types 0x05/0x06; xOneRS emits none at any height.
            row["xoners_leg"] = "source-read: no request type above 0x04 is built"
        else:
            row["xoners_leg"] = "blocked: no EIP-8483 request builder"
        if reasons:
            row.update(status="blocked", detail="; ".join(reasons))
        else:
            row.update(status="blocked", detail="paired run not automated in this runner yet")
        rows.append(row)
    return rows


def case_rows(doc, run=False):
    """Spec-driven cases. A case with `test` is wired: pass or fail when `run`, else blocked as not run.
    `finding` is a source-read answer; `blocked_by` names the missing piece."""
    rows = []
    for c in doc.get("case", []):
        r = {"kind": "case", "name": c["id"], "eip": c["eip"], "title": c["title"], "expected": c["expected"]}
        if c.get("test"):
            if run:
                p = subprocess.run(c["test"].split(), cwd=HERE.parent.parent, capture_output=True, text=True)
                r["status"] = "pass" if p.returncode == 0 else "fail"
                r["detail"] = c["test"] + (" (expected failure of the wallet pattern, documented)" if c.get("expected_failure") else "")
            else:
                r["status"], r["detail"] = "blocked", f"wired to `{c['test']}`; not run (pass --run-cases)"
        elif c.get("finding"):
            r["status"], r["detail"] = "source-read", c["finding"]
        else:
            r["status"], r["detail"] = "blocked", c.get("blocked_by", "no fixture or executor test runs it yet")
        rows.append(r)
    return rows


def engine_api_rows(doc):
    e = doc["engine_api"]
    return [{"kind": "engine-api", "name": "inclusionListTransactions shape", "status": e["status"], "detail": e["detail"]}]


def client_rows(doc):
    return [{"kind": "client", "name": c["name"], "layer": c["layer"], "image": c["image"], "digest": c["digest"],
             "status": "source-read" if c["digest"] else "blocked",
             "detail": "tag digest pinned, image not run" if c["digest"] else "tag not published"} for c in doc["client"]]


def leanvm_dependency_row(root):
    check = subprocess.run(
        [sys.executable, "-I", str(root / "ci/check-leanvm-deps.py"), str(root)],
        capture_output=True, text=True,
    )
    return {
        "kind": "dependency",
        "name": "leanVM dependency boundary",
        "status": "pass" if check.returncode == 0 else "fail",
        "detail": " ".join((check.stdout + check.stderr).split()),
    }


def xoners_identity(xone=None):
    root = HERE.parent.parent
    git = lambda *a: subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True).stdout.strip()
    ident = {"commit": git("rev-parse", "HEAD"), "dirty": bool(git("status", "--porcelain")), "binary_sha256": None}
    if xone:
        ident["binary_sha256"] = sha(Path(xone).read_bytes())
    return ident


def counts(rows):
    out = {}
    for r in rows:
        out.setdefault(r["kind"], {"pass": 0, "fail": 0, "blocked": 0, "source-read": 0})[r["status"]] += 1
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest", default=str(HERE / "manifest.toml"))
    ap.add_argument("--sources", default=os.path.expanduser("~/.cache/hegota-devnet-0"))
    ap.add_argument("--offline", action="store_true", help="never download; a missing source is blocked")
    ap.add_argument("--xone")
    ap.add_argument("--fixtures")
    ap.add_argument("--run-cases", action="store_true", help="run the cargo test each wired case names")
    a = ap.parse_args(argv)
    raw = Path(a.manifest).read_bytes()
    doc = tomllib.loads(raw.decode())
    try:
        check_mode(doc)
    except SystemExit as e:
        print(e, file=sys.stderr)
        return 2
    src = Sources(a.sources, doc["spec"], fetch=not a.offline)
    rows = contract_rows(doc, src) + fixture_rows(doc, src, a.xone, a.fixtures) + comparison_rows(doc) + client_rows(doc) + case_rows(doc, a.run_cases) + engine_api_rows(doc)
    rows.append(leanvm_dependency_row(HERE.parent.parent))
    receipt = {"profile": doc["meta"]["profile"], "manifest_sha256": sha(raw), "spec": doc["spec"],
               "fixture_release": doc["fixtures"]["release_tag"] or None, "xoners": xoners_identity(a.xone),
               "counts": counts(rows), "rows": rows}
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    lines = [f"# {receipt['profile']} parity receipt", "", "| kind | pass | fail | blocked | source-read |", "|---|---:|---:|---:|---:|"]
    lines += [f"| {k} | {v['pass']} | {v['fail']} | {v['blocked']} | {v['source-read']} |" for k, v in receipt["counts"].items()]
    lines += ["", "| kind | name | status | detail |", "|---|---|---|---|"]
    lines += [f"| {r['kind']} | {r['name']} | {r['status']} | {r.get('detail', '')} |" for r in rows]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    sums = "".join(f"{sha((out / n).read_bytes())}  {n}\n" for n in ("receipt.json", "summary.md"))
    (out / "SHA256SUMS").write_text(sums)
    print("\n".join(lines[:4 + len(receipt["counts"])]))
    return 1 if any(r["status"] == "fail" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
