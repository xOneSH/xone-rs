#!/usr/bin/env python3
"""Migrate a launcher env file (#637).

  xone-env-migrate.py FILE            report only (default): renames, value changes, unknown keys
  xone-env-migrate.py FILE --apply    write FILE after saving FILE.premigrate (once); comments are kept
  xone-env-migrate.py FILE --revert   restore FILE from FILE.premigrate

Consensus settings (GENESIS, CHAINID, and the NETWORK of a custom chain) are never translated: a conflict stops
the apply. Running it again on a migrated file changes nothing.
"""
import os, re, shutil, sys

# old key -> new key. Add a pair here when a launcher variable is renamed.
RENAMES = {}
# value aliases that run-xone.sh already accepts; only these NETWORK values are rewritten.
NETWORK_ALIASES = {"mainnet": "xdcmainnet", "xdc-mainnet": "xdcmainnet", "devnet": "xdcdevnet", "xdc-devnet": "xdcdevnet"}
KNOWN = set("NETWORK DATADIR BOOTNODES NODENAME ETHSTATS_HOST ETHSTATS_SECRET P2P_PORT HTTP_PORT AUTH_PORT SYNCMODE MAXPEERS "
            "GENESIS CHAINID XONE_BIN EXTRA_ARGS XONE_BOOTNODES_DIR".split())
LINE = re.compile(r"^(\s*#?\s*)([A-Za-z_][A-Za-z0-9_]*)(=)(.*)$")


def migrate(text, renames=RENAMES):
    out, notes, errors, seen = [], [], [], {}
    for n, line in enumerate(text.splitlines(), 1):
        m = LINE.match(line)
        if not m or m.group(1).strip().startswith("#"):
            out.append(line); continue
        pre, k, eq, v = m.groups()
        nk = renames.get(k, k)
        if nk in ("GENESIS", "CHAINID") and nk != k:
            errors.append(f"line {n}: {k} is a consensus setting and is not translated")
            out.append(line); continue
        if nk != k:
            notes.append(f"line {n}: rename {k} -> {nk}")
        if nk == "NETWORK" and v.strip() in NETWORK_ALIASES:
            notes.append(f"line {n}: NETWORK {v.strip()} -> {NETWORK_ALIASES[v.strip()]}"); v = NETWORK_ALIASES[v.strip()]
        if nk in seen:
            errors.append(f"line {n}: {nk} is set twice (first on line {seen[nk]})")
        seen[nk] = n
        if nk not in KNOWN and not nk.startswith("XONE_"):
            notes.append(f"line {n}: unsupported key {nk} kept as is, check it by hand")
        out.append(f"{pre}{nk}{eq}{v}")
    return "\n".join(out) + ("\n" if text.endswith("\n") else ""), notes, errors


def main(argv):
    if not argv:
        print(__doc__); return 2
    f = argv[0]; bak = f + ".premigrate"
    if "--revert" in argv:
        shutil.copy2(bak, f); print("restored", f); return 0
    text = open(f).read()
    new, notes, errors = migrate(text)
    for x in notes + errors:
        print(x)
    if errors:
        print("stopped: fix the errors above first"); return 1
    if new == text:
        print("nothing to migrate"); return 0
    if "--apply" not in argv:
        print("dry run; add --apply to write"); return 0
    if not os.path.exists(bak):
        shutil.copy2(f, bak)
    tmp = f + ".tmp"
    open(tmp, "w").write(new); shutil.copymode(f, tmp); os.replace(tmp, f)
    print("migrated; backup", bak); return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
