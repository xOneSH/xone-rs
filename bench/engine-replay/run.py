#!/usr/bin/env python3
"""Replay engine-replay fixtures against one execution client at a time.

Method (reth-bench style):
  - fresh datadir from the shared genesis, no peers
  - each block is engine_newPayloadV4 + engine_forkchoiceUpdatedV3
  - a block counts only when newPayload returns VALID
  - first --warmup blocks are untimed
  - Mgas/s and TPS are total measured gas (or txs) / sum of newPayload wall time

Every printed table is labelled "box-local, not comparable to the parity tracker".
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from base64 import urlsafe_b64encode
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

LABEL = "box-local, not comparable to the parity tracker"
KINDS = ("transfers", "erc20", "swap", "compute", "storage")
IST = timezone(timedelta(hours=5, minutes=30), name="Asia/Calcutta")


def b64url(data: bytes) -> str:
    return urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt_hs256(secret_hex: str) -> str:
    key = bytes.fromhex(secret_hex)
    header = b64url(b'{"alg":"HS256","typ":"JWT"}')
    payload = b64url(json.dumps({"iat": int(time.time())}, separators=(",", ":")).encode())
    sig = b64url(hmac.new(key, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def rpc(url: str, method: str, params: list[Any], secret_hex: str, timeout: float) -> Any:
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + jwt_hs256(secret_hex),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        err = e.read().decode(errors="replace")
        raise RuntimeError(f"HTTP {e.code} {method}: {err}") from e
    if "error" in data and data["error"] is not None:
        raise RuntimeError(f"{method} error: {data['error']}")
    return data.get("result")


def wait_port(host: str, port: int, timeout: float, proc: subprocess.Popen[bytes] | None = None) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"client exited {proc.returncode} before opening {host}:{port}")
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"nothing listening on {host}:{port} after {timeout}s")


def wait_engine(url: str, secret: str, timeout: float) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            rpc(url, "engine_exchangeCapabilities", [[]], secret, timeout=3)
            return
        except Exception as e:
            last = e
            time.sleep(0.4)
    raise TimeoutError(f"engine API at {url} not ready: {last}")


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    blocks = []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                blocks.append(json.loads(line))
    return blocks


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version_of(cmd: list[str]) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        out = (p.stdout or "") + (p.stderr or "")
        return " ".join(out.strip().splitlines()[:6])
    except Exception as e:
        return f"unreadable: {e}"


def host_info() -> dict[str, Any]:
    cpu = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
                break
    except OSError:
        pass
    fs = ""
    try:
        fs = subprocess.check_output(["findmnt", "-no", "FSTYPE", "/"], text=True).strip()
    except Exception:
        pass
    return {
        "cpu": cpu,
        "cpus": os.cpu_count(),
        "mem_gib": round(mem_kb / (1024 * 1024), 1),
        "fs": fs,
        "kernel": os.uname().release,
        "when": datetime.now(IST).isoformat(timespec="seconds"),
        "tz": "Asia/Calcutta",
    }


def write_jwt(path: Path) -> str:
    secret = os.urandom(32).hex()
    path.write_text(secret + "\n")
    return secret


def terminate(proc: subprocess.Popen[bytes], grace: float = 8.0) -> None:
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    t0 = time.time()
    while proc.poll() is None and time.time() - t0 < grace:
        time.sleep(0.1)
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)


def rm_tree(path: Path) -> None:
    if path.exists():
        subprocess.check_call(["rm", "-rf", str(path)])


def p2p_port(auth_port: int, offset: int) -> str:
    """A loopback P2P port derived from --auth-port, so clients never bind
    the default 30303 (which a live node may already use on a shared host).

    Offsets: xone -1, geth +1, reth +2, nethermind +3 (devp2p and discovery).
    """
    port = auth_port + offset
    if not (1 <= port <= 65535):
        raise ValueError(f"derived p2p port {port} is out of range")
    return str(port)


def client_cmds(
    name: str,
    binary: Path,
    datadir: Path,
    genesis: Path,
    jwt: Path,
    auth_port: int,
    http_port: int,
) -> tuple[list[str], list[str] | None]:
    """Return (run_cmd, optional_init_cmd)."""
    d = str(datadir)
    g = str(genesis)
    j = str(jwt)
    if name == "xone":
        init = [str(binary), "--datadir", d, "init", g]
        run = [
            str(binary),
            "--datadir", d,
            "--override.genesis", g,
            "--nodiscover",
            "--maxpeers", "0",
            "--nat", "none",
            "--port", p2p_port(auth_port, -1),
            "--authrpc.addr", "127.0.0.1",
            "--authrpc.port", str(auth_port),
            "--authrpc.jwtsecret", j,
            "--authrpc.vhosts", "*",
            "--http",
            "--http.addr", "127.0.0.1",
            "--http.port", str(http_port),
            "--verbosity", "3",
        ]
        return run, init
    if name == "geth":
        init = [str(binary), "init", "--datadir", d, g]
        run = [
            str(binary),
            "--datadir", d,
            "--networkid", "2353",
            "--nodiscover",
            "--maxpeers", "0",
            "--nat", "none",
            "--port", p2p_port(auth_port, 1),
            "--authrpc.addr", "127.0.0.1",
            "--authrpc.port", str(auth_port),
            "--authrpc.jwtsecret", j,
            "--authrpc.vhosts", "localhost,127.0.0.1",
            "--http",
            "--http.addr", "127.0.0.1",
            "--http.port", str(http_port),
            "--syncmode", "full",
            "--verbosity", "3",
        ]
        return run, init
    if name == "reth":
        run = [
            str(binary),
            "node",
            "--chain", g,
            "--datadir", d,
            "--disable-discovery",
            "--port", p2p_port(auth_port, 2),
            "--max-outbound-peers", "0",
            "--max-inbound-peers", "0",
            "--authrpc.addr", "127.0.0.1",
            "--authrpc.port", str(auth_port),
            "--authrpc.jwtsecret", j,
            "--http",
            "--http.addr", "127.0.0.1",
            "--http.port", str(http_port),
            "--ipcdisable",
        ]
        return run, None
    if name == "nethermind":
        run = [
            str(binary),
            "--config", "none",
            "--Init.ChainSpecPath", g,
            "--data-dir", d,
            "--Init.DiscoveryEnabled", "false",
            "--Sync.FastSync", "false",
            "--Sync.SnapSync", "false",
            "--Network.MaxActivePeers", "0",
            "--Network.EnableUPnP", "false",
            "--Network.P2PPort", p2p_port(auth_port, 3),
            "--Network.DiscoveryPort", p2p_port(auth_port, 3),
            "--JsonRpc.Enabled", "true",
            "--JsonRpc.Host", "127.0.0.1",
            "--JsonRpc.Port", str(http_port),
            "--JsonRpc.EngineHost", "127.0.0.1",
            "--JsonRpc.EnginePort", str(auth_port),
            "--JsonRpc.JwtSecretFile", j,
            "--JsonRpc.EnabledModules", "[Eth,Engine]",
            "--Merge.Enabled", "true",
            "--Pruning.Mode", "None",
            "--log", "INFO",
        ]
        return run, None
    raise ValueError(f"unknown client {name}")


def replay_kind(
    url: str,
    secret: str,
    genesis_hash: str,
    blocks: list[dict[str, Any]],
    warmup: int,
    timeout: float,
) -> dict[str, Any]:
    # Lock the genesis as head so the first payload is executed, not ACCEPTED/SYNCING.
    genesis_hash = _hex(genesis_hash)
    rpc(
        url,
        "engine_forkchoiceUpdatedV3",
        [{"headBlockHash": genesis_hash, "safeBlockHash": genesis_hash, "finalizedBlockHash": genesis_hash}, None],
        secret,
        timeout=30,
    )
    times: list[float] = []
    gas = 0
    txs = 0
    valid = 0
    for i, b in enumerate(blocks):
        payload = b["payload"]
        hashes = b.get("versionedHashes") or []
        beacon = b["parentBeaconBlockRoot"]
        reqs = b.get("executionRequests") or []
        t0 = time.perf_counter()
        status = rpc(
            url,
            "engine_newPayloadV4",
            [payload, hashes, beacon, reqs],
            secret,
            timeout=timeout,
        )
        dt = time.perf_counter() - t0
        st = (status or {}).get("status")
        if st != "VALID":
            raise RuntimeError(
                f"block {b.get('blockNumber')} newPayload status={st} result={status}"
            )
        head = _hex(b["blockHash"])
        rpc(
            url,
            "engine_forkchoiceUpdatedV3",
            [{"headBlockHash": head, "safeBlockHash": head, "finalizedBlockHash": head}, None],
            secret,
            timeout=timeout,
        )
        valid += 1
        if i >= warmup:
            times.append(dt)
            gas += int(b["gasUsed"], 16) if isinstance(b["gasUsed"], str) else int(b["gasUsed"])
            txs += int(b["txCount"])
    elapsed = sum(times)
    if elapsed <= 0 or not times:
        raise RuntimeError("no timed blocks")
    return {
        "valid_blocks": valid,
        "warmup": warmup,
        "measured_blocks": len(times),
        "measured_gas": gas,
        "measured_txs": txs,
        "newpayload_s": elapsed,
        "mgas_s": (gas / elapsed) / 1e6,
        "tps": txs / elapsed,
        "p50_s": percentile(times, 50),
        "p95_s": percentile(times, 95),
        "min_s": min(times),
        "max_s": max(times),
        "block_s": times,
    }


def _hex(v: str) -> str:
    if not v.startswith("0x") and not v.startswith("0X"):
        return "0x" + v
    return v


def percentile(xs: list[float], p: float) -> float:
    ys = sorted(xs)
    if not ys:
        return 0.0
    k = (len(ys) - 1) * (p / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(ys) - 1)
    frac = k - lo
    return ys[lo] * (1 - frac) + ys[hi] * frac


def format_table(rows: list[dict[str, Any]], kinds: list[str]) -> str:
    cols = ["client", "version"]
    for k in kinds:
        cols.extend([f"{k} Mgas/s", f"{k} TPS"])
    lines = [
        f"# {LABEL}",
        "",
        "| " + " | ".join(cols) + " |",
        "|" + "|".join(["---"] * len(cols)) + "|",
    ]
    for r in rows:
        ver = r.get("version_short") or r.get("name", "")
        cells = [r.get("name", ""), ver]
        for k in kinds:
            m = r.get("kinds", {}).get(k)
            if not m:
                cells.extend(["–", "–"])
            else:
                cells.append(f"{m['mgas_s']:.1f}")
                cells.append(f"{m['tps']:.0f}")
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def run_client(
    name: str,
    binary: Path,
    fixtures: Path,
    work: Path,
    kinds: list[str],
    warmup: int,
    payload_timeout: float,
    auth_port: int,
    http_port: int,
    keep_datadir: bool,
    extra_run_args: list[str] | None,
) -> dict[str, Any]:
    manifest = json.loads((fixtures / "manifest.json").read_text())
    genesis = fixtures / "genesis.json"
    genesis_hash = manifest["genesisHash"]
    datadir = work / "datadir" / name
    logs = work / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    jwt = work / "jwt.hex"
    secret = jwt.read_text().strip() if jwt.exists() else write_jwt(jwt)
    rm_tree(datadir)
    datadir.mkdir(parents=True, exist_ok=True)
    run_cmd, init_cmd = client_cmds(name, binary, datadir, genesis, jwt, auth_port, http_port)
    if extra_run_args:
        run_cmd.extend(extra_run_args)
    log_path = logs / f"{name}.log"
    if init_cmd:
        init = subprocess.run(init_cmd, capture_output=True, text=True, timeout=120)
        log_path.write_text("$ " + " ".join(init_cmd) + "\n" + init.stdout + init.stderr)
        if init.returncode != 0:
            raise RuntimeError(f"{name} init failed:\n{init.stdout}\n{init.stderr}")
    ver = version_of([str(binary), "version"] if name == "xone" else [str(binary), "--version"] if name != "geth" else [str(binary), "version"])
    if name == "geth":
        ver = version_of([str(binary), "version"])
    url = f"http://127.0.0.1:{auth_port}"
    with log_path.open("a") as logf:
        logf.write("\n$ " + " ".join(run_cmd) + "\n")
        logf.flush()
        proc = subprocess.Popen(run_cmd, stdout=logf, stderr=subprocess.STDOUT)
        try:
            wait_port("127.0.0.1", auth_port, timeout=90, proc=proc)
            wait_engine(url, secret, timeout=90)
            kind_results: dict[str, Any] = {}
            for k in kinds:
                path = fixtures / f"{k}.jsonl"
                blocks = load_jsonl(path)
                # Each kind starts from the same genesis, so we need a fresh datadir
                # after the first kind. Restart the client between kinds.
                if kind_results:
                    terminate(proc)
                    if not keep_datadir:
                        rm_tree(datadir)
                    datadir.mkdir(parents=True, exist_ok=True)
                    if init_cmd:
                        subprocess.check_call(init_cmd, stdout=logf, stderr=subprocess.STDOUT, timeout=120)
                    proc = subprocess.Popen(run_cmd, stdout=logf, stderr=subprocess.STDOUT)
                    wait_port("127.0.0.1", auth_port, timeout=90, proc=proc)
                    wait_engine(url, secret, timeout=90)
                print(f"  {name}: replaying {k} ({len(blocks)} blocks, warmup {warmup})...", flush=True)
                kind_results[k] = replay_kind(url, secret, genesis_hash, blocks, warmup, payload_timeout)
                print(
                    f"    {k}: {kind_results[k]['mgas_s']:.1f} Mgas/s  "
                    f"{kind_results[k]['tps']:.0f} TPS  "
                    f"valid={kind_results[k]['valid_blocks']}",
                    flush=True,
                )
        finally:
            terminate(proc)
            if not keep_datadir:
                rm_tree(datadir)
    return {
        "name": name,
        "binary": str(binary),
        "version": ver,
        "version_short": ver.splitlines()[0][:80] if ver else name,
        "kinds": kind_results,
        "log": str(log_path),
    }


def default_binary(name: str, args: argparse.Namespace) -> Path:
    if name == "xone" and args.xone:
        return Path(args.xone)
    if name == "geth" and args.geth:
        return Path(args.geth)
    if name == "reth" and args.reth:
        return Path(args.reth)
    if name == "nethermind" and args.nethermind:
        return Path(args.nethermind)
    candidates = {
        "xone": [
            Path(os.environ.get("XONE_BIN", "")),
            Path(__file__).resolve().parents[2] / "target/release/xone",
            Path(__file__).resolve().parents[2] / "target/maxperf/xone",
        ],
        "geth": [Path.home() / "bench-clients/geth"],
        "reth": [Path.home() / "bench-clients/reth"],
        "nethermind": [Path.home() / "bench-clients/nethermind"],
    }
    for p in candidates[name]:
        if p and p.is_file():
            return p
    raise SystemExit(f"no binary found for {name}; pass --{name} PATH")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fixtures", type=Path, default=Path("fixtures"))
    ap.add_argument("--out", type=Path, default=Path("results"))
    ap.add_argument("--work", type=Path, default=Path(".run"))
    ap.add_argument("--clients", default="xone,geth,reth,nethermind")
    ap.add_argument("--kinds", default=",".join(KINDS))
    ap.add_argument("--warmup", type=int, default=None, help="override manifest warmup")
    ap.add_argument("--payload-timeout", type=float, default=180.0)
    ap.add_argument("--auth-port", type=int, default=18551)
    ap.add_argument("--http-port", type=int, default=18545)
    ap.add_argument("--keep-datadir", action="store_true")
    ap.add_argument("--xone", type=Path)
    ap.add_argument("--geth", type=Path)
    ap.add_argument("--reth", type=Path)
    ap.add_argument("--nethermind", type=Path)
    ap.add_argument("--xone-extra", default="", help="extra args for xone, space-separated")
    ap.add_argument("--label", default="", help="optional label stored in the result JSON")
    args = ap.parse_args()

    fixtures = args.fixtures.resolve()
    manifest_path = fixtures / "manifest.json"
    if not manifest_path.is_file():
        sys.exit(f"missing {manifest_path}; run gen first")
    manifest = json.loads(manifest_path.read_text())
    warmup = args.warmup if args.warmup is not None else int(manifest.get("warmup", 5))
    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()]
    clients = [c.strip() for c in args.clients.split(",") if c.strip()]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)

    host = host_info()
    print(LABEL, flush=True)
    print(f"host: {host['cpus']}× {host['cpu']}, {host['mem_gib']} GiB, {host['fs']}", flush=True)
    print(f"fixtures: {fixtures} genesis={manifest.get('genesisHash')}", flush=True)

    rows: list[dict[str, Any]] = []
    for name in clients:
        binary = default_binary(name, args)
        extra = args.xone_extra.split() if name == "xone" and args.xone_extra else None
        print(f"\n== {name}  {binary} ==", flush=True)
        row = run_client(
            name,
            binary,
            fixtures,
            work,
            kinds,
            warmup,
            args.payload_timeout,
            args.auth_port,
            args.http_port,
            args.keep_datadir,
            extra,
        )
        rows.append(row)

    doc = {
        "label": LABEL,
        "note": args.label,
        "host": host,
        "fixtures": {
            "dir": str(fixtures),
            "manifest": manifest,
            "genesis_sha256": sha256_file(fixtures / "genesis.json"),
        },
        "warmup": warmup,
        "clients": rows,
    }
    stamp = datetime.now(IST).strftime("%Y%m%d-%H%M%S")
    json_path = out / f"run-{stamp}.json"
    md_path = out / f"run-{stamp}.md"
    json_path.write_text(json.dumps(doc, indent=2) + "\n")
    table = format_table(rows, kinds)
    header = (
        f"# {LABEL}\n\n"
        f"- When: {host['when']} ({host['tz']})\n"
        f"- Host: {host['cpus']} vCPU, {host['cpu']}, {host['mem_gib']} GiB RAM, {host['fs']}\n"
        f"- Fixtures: {fixtures} (genesis `{manifest.get('genesisHash')}`), "
        f"warmup {warmup}, measured {manifest.get('measured')} blocks, 60M-gas Prague, "
        f"VALID newPayloadV4 only, Mgas/s over newPayload wall time.\n"
        f"- This table is not comparable to the published parity tracker.\n\n"
    )
    md_path.write_text(header + table)
    print("\n" + header + table)
    print(f"wrote {json_path}")
    print(f"wrote {md_path}")
    return 0


if __name__ == "__main__":
    assert p2p_port(18551, -1) == "18550"
    assert p2p_port(18551, 1) == "18552"
    assert p2p_port(18551, 2) == "18553"
    assert p2p_port(18551, 3) == "18554"
    raise SystemExit(main())
