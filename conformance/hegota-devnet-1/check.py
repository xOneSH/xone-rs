#!/usr/bin/env python3
"""Offline checks of a fetched hegota-devnet-N config against an xone binary. Starts no node.

    conformance/hegota-devnet-1/check.py --configs DIR --xone BIN [--receipt FILE]

1. The files fetch.sh wrote are present and match SHA256SUMS.
2. genesis.json: chain id equals DEPOSIT_CHAIN_ID of config.yaml; the fork keys are listed; bogotaTime is set.
3. `xone --chainspec.strict --datadir <scratch> init genesis.json` in a scratch directory that is removed
   afterwards: xone accepts every key and its genesis hash equals deposit_contract_block_hash.txt when the deposit
   block is 0 (the EL genesis block of an ethpandaops devnet).
4. enodes.txt parses as enode URLs (the --bootnodes list).

Exit 0 when every check passes, 1 otherwise. The receipt is a short Markdown table.
"""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

FORK_KEY = re.compile(r"^[a-z][A-Za-z0-9]*(Time|Block)$")


def sha256(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def config_value(text, key):
    m = re.search(r"^" + re.escape(key) + r":\s*'?([^'\s#]+)", text, re.M)
    return m.group(1) if m else None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", required=True, type=pathlib.Path)
    ap.add_argument("--xone", required=True)
    ap.add_argument("--receipt", type=pathlib.Path)
    a = ap.parse_args(argv)
    d = a.configs
    rows = []

    def row(name, ok, detail):
        rows.append((name, "pass" if ok else "fail", detail))

    sums = d / "SHA256SUMS"
    if sums.exists():
        bad = [ln.split()[1] for ln in sums.read_text().splitlines()
               if ln.strip() and sha256(d / ln.split()[1]) != ln.split()[0]]
        row("SHA256SUMS", not bad, "all files match" if not bad else "differ: " + ", ".join(bad))
    else:
        row("SHA256SUMS", False, "missing (run fetch.sh)")
    pin = (d / "PIN").read_text().split("\n") if (d / "PIN").exists() else []
    commit = next((ln.split(" ", 1)[1] for ln in pin if ln.startswith("commit ")), "unknown")

    g = json.loads((d / "genesis.json").read_text())
    c = g.get("config", {})
    cfg = (d / "config.yaml").read_text()
    chain = c.get("chainId")
    row("chain id", str(chain) == config_value(cfg, "DEPOSIT_CHAIN_ID"),
        f"genesis {chain}, config.yaml DEPOSIT_CHAIN_ID {config_value(cfg, 'DEPOSIT_CHAIN_ID')}")
    forks = {k: v for k, v in c.items() if FORK_KEY.match(k)}
    row("bogotaTime", "bogotaTime" in c, f"bogotaTime {c.get('bogotaTime')}; fork keys: " +
        ", ".join(f"{k}={v}" for k, v in forks.items()))
    cl = {k: v for k in re.findall(r"^([A-Z_]+_FORK_EPOCH):", cfg, re.M) for v in [config_value(cfg, k)]}
    rows.append(("consensus forks", "source-read", ", ".join(f"{k}={v}" for k, v in cl.items())))

    scratch = pathlib.Path(tempfile.mkdtemp(prefix="xone-hegota-check-"))
    try:
        p = subprocess.run([a.xone, "--chainspec.strict", "--datadir", str(scratch / "db"), "init",
                            str(d / "genesis.json")], capture_output=True, text=True, timeout=600)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    out = p.stdout + p.stderr
    m = re.search(r"genesis hash:\s*(0x[0-9a-fA-F]{64})", out)
    row("xone init (strict)", p.returncode == 0 and m is not None,
        f"exit {p.returncode}: " + (m.group(1) if m else out.strip().splitlines()[-1:][0] if out.strip() else ""))
    block = (d / "deposit_contract_block.txt").read_text().strip()
    want = (d / "deposit_contract_block_hash.txt").read_text().strip().lower()
    if block == "0":
        row("genesis hash", m is not None and m.group(1).lower() == want,
            f"xone {m.group(1) if m else '-'}, published {want}")
    else:
        rows.append(("genesis hash", "blocked", f"deposit block {block} is not genesis; compare by RPC after sync"))

    enodes = [ln.strip() for ln in (d / "enodes.txt").read_text().splitlines() if ln.strip()]
    good = [e for e in enodes if re.match(r"^enode://[0-9a-f]{128}@[^:]+:\d+", e)]
    row("bootnodes", bool(enodes) and len(good) == len(enodes), f"{len(good)} of {len(enodes)} enode URLs")

    text = [f"# hegota config check: {d}", "", f"configs commit: {commit}", "",
            "| Check | Status | Detail |", "|---|---|---|"]
    text += [f"| {n} | {s} | {x} |" for n, s, x in rows]
    print("\n".join(text))
    if a.receipt:
        a.receipt.write_text("\n".join(text) + "\n")
    return 0 if all(s != "fail" for _, s, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
