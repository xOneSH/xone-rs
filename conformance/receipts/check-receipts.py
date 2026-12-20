#!/usr/bin/env python3
"""Receipt gate for a finished Kurtosis/Assertoor run.

Usage: check-receipts.py RUN_DIR [MANIFEST]
Reads RUN_DIR/receipt.json, exits 1 and lists every missing receipt.
Prints "feature-qualified" on success. A timeout, skip or empty case never passes.
Never runs Kurtosis; it only reads files.
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
LABELS = {"pass", "fail", "timeout", "skipped", "unavailable", "unsupported"}
HASH_KEYS = ("block", "state", "receipts")
EL_SIDES = ("el_a", "el_b")


def check(run_dir, manifest_path):
    errs = []
    man = json.loads(Path(manifest_path).read_text())
    rp = Path(run_dir) / "receipt.json"
    if not rp.is_file():
        return [f"missing {rp}"]
    rec = json.loads(rp.read_text())

    for name, pin in man["images"].items():
        if not DIGEST.search(pin):
            errs.append(f"manifest image {name} not pinned by digest")
        if rec.get("images", {}).get(name) != pin:
            errs.append(f"receipt image {name} differs from manifest")
    for k in ("profile", "fork", "genesis_digest"):
        if rec.get(k) != man[k]:
            errs.append(f"receipt {k} differs from manifest")

    cases = rec.get("cases", {})
    for cid in man["required_cases"]:
        c = cases.get(cid)
        if not isinstance(c, dict):
            errs.append(f"{cid}: no receipt")
            continue
        st = c.get("status")
        if st not in LABELS:
            errs.append(f"{cid}: unknown status {st!r}")
        elif st != "pass":
            errs.append(f"{cid}: status {st}")
            continue
        if not c.get("fixture_id"):
            errs.append(f"{cid}: no fixture_id")
        if cid == "rejection_control":
            if not c.get("rejected_on") or set(c["rejected_on"]) != set(EL_SIDES):
                errs.append(f"{cid}: rejection not shown on both ELs")
            continue
        if not isinstance(c.get("included_block"), int) or not c.get("effect_checked"):
            errs.append(f"{cid}: no inclusion block or effect check")
        h = c.get("hashes", {})
        for k in HASH_KEYS:
            vals = {h.get(s, {}).get(k) for s in EL_SIDES}
            if None in vals or len(vals) != 1:
                errs.append(f"{cid}: {k} hash missing or ELs disagree")
        if cid == "precompile_call" and not c.get("reference_match"):
            errs.append(f"{cid}: result and cost not matched to the reference")

    fin = rec.get("finalized", {})
    if fin.get("optimistic") is not False:
        errs.append("finalized: optimistic or unreported")
    pairs = fin.get("pairs", {})
    hs = {pairs.get(p) for p in ("pair_a", "pair_b")}
    if None in hs or len(hs) != 1:
        errs.append("finalized: both EL/CL pairs must report one finalized hash")
    if not isinstance(fin.get("block"), int):
        errs.append("finalized: no block")
    else:
        for cid in man["required_cases"]:
            ib = cases.get(cid, {}).get("included_block")
            if isinstance(ib, int) and ib > fin["block"]:
                errs.append(f"{cid}: included after the finalized height")

    for f in man["required_flags"]:
        if rec.get(f) is not True:
            errs.append(f"{f}: not true")
    return errs


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    manifest = argv[2] if len(argv) > 2 else HERE / "manifest.json"
    errs = check(argv[1], manifest)
    if errs:
        print("\n".join("MISSING: " + e for e in errs))
        return 1
    print("feature-qualified")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
