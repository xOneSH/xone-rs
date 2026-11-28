#!/usr/bin/env bash
# Provenance and drift report of deployed artifacts, plus 0x88/0x89/0x90
# code hash, size and selectors at a named block (#594).
#
#   ops/bench/provenance-report.sh [artifact...]
#
# Optional environment:
#   XONE_RPC          JSON-RPC endpoint; when unset the precompile section is empty
#                     and the report says to run against RPC
#   XONE_BLOCK        block tag or hex/decimal number (default: latest)
#   XONE_NETWORK      label recorded in the report (default: unknown)
#   XONE_REPORT_OUT   output path (default: stdout)
#
# Never install analysis tools on a host that holds a validator key.
# This script does not invent bytecode measurements.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="${XONE_REPORT_OUT:-/dev/stdout}"
block="${XONE_BLOCK:-latest}"
net="${XONE_NETWORK:-unknown}"
commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)
{
  echo "# Provenance and precompile drift report"
  echo
  echo "- network: \`$net\`"
  echo "- block: \`$block\`"
  echo "- git: \`$commit\`"
  echo "- written: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "## Artifacts"
  if [ $# -eq 0 ]; then
    echo
    echo "_No artifact paths given. Pass release tarballs or binaries to record stamp, sha256 and size._"
  else
    echo
    echo "| file | sha256 | size | stamp |"
    echo "| --- | --- | ---: | --- |"
    for f in "$@"; do
      if [ ! -f "$f" ]; then
        echo "| $f | MISSING | | |"
        continue
      fi
      sum=$(sha256sum "$f" | cut -d' ' -f1)
      size=$(wc -c < "$f" | tr -d ' ')
      stamp=""
      if [ -x "$f" ]; then
        stamp=$("$f" version 2>/dev/null | head -1 || true)
      fi
      echo "| \`$(basename "$f")\` | \`$sum\` | $size | ${stamp:-} |"
    done
  fi
  echo
  echo "## 0x88 / 0x89 / 0x90 at block $block"
} > "$out"

python3 -I - "$out" "${XONE_RPC:-}" "$block" << 'PY'
import json, os, sys, urllib.request
out, rpc, block = sys.argv[1], sys.argv[2], sys.argv[3]
addrs = {
    "0x88": "0x0000000000000000000000000000000000000088",
    "0x89": "0x0000000000000000000000000000000000000089",
    "0x90": "0x0000000000000000000000000000000000000090",
}
def append(s):
    with open(out, "a") as f:
        f.write(s)
if not rpc:
    append("\n_No XONE_RPC set. Re-run with XONE_RPC pointing at a follower of this network; the precompile table is left empty rather than invented._\n")
    sys.exit(0)

def rpc_call(method, params):
    body = json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":params}).encode()
    req = urllib.request.Request(rpc, data=body, headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.loads(r.read().decode())
    if "error" in data and data["error"]:
        raise RuntimeError(data["error"])
    return data.get("result")

def selectors(code: str):
    # 4-byte selectors as PUSH4 immediates, best-effort, not a decompiler.
    h = code[2:] if code.startswith("0x") else code
    out=[]
    i=0
    raw=bytes.fromhex(h) if h else b""
    while i < len(raw):
        op=raw[i]
        if 0x60 <= op <= 0x7f:
            n=op-0x5f
            imm=raw[i+1:i+1+n]
            if n==4 and len(imm)==4:
                out.append("0x"+imm.hex())
            i += 1+n
        else:
            i += 1
    # unique, stable order
    seen=set(); uniq=[]
    for s in out:
        if s not in seen:
            seen.add(s); uniq.append(s)
    return uniq

append("\n| precompile | code hash | size | selectors |\n| --- | --- | ---: | --- |\n")
for name, addr in addrs.items():
    try:
        code = rpc_call("eth_getCode", [addr, block]) or "0x"
        if code in ("0x", "0x0", None):
            append(f"| {name} (`{addr}`) | empty | 0 | |\n")
            continue
        hx = code[2:] if code.startswith("0x") else code
        size = len(hx)//2
        # keccak via eth_call not available; use hashlib if pysha3? stdlib no keccak.
        # Prefer eth_getCode + a local keccak if available, else leave hash as "run sha3".
        digest = ""
        try:
            from sha3 import keccak_256  # type: ignore
            digest = "0x"+keccak_256(bytes.fromhex(hx)).hexdigest()
        except Exception:
            # try rustc-less: if keccak256 CLI
            digest = ""
        sels = ", ".join(selectors(code)[:32])
        append(f"| {name} (`{addr}`) | `{digest or 'keccak256(code) not computed locally'}` | {size} | {sels} |\n")
    except Exception as e:
        append(f"| {name} (`{addr}`) | error: {e} | | |\n")
PY
echo "wrote $out" >&2
