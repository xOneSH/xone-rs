#!/usr/bin/env python3
"""Read conformance/pq-devnet-2/networks.toml.

  manifest.py names                 one network name per line
  manifest.py get <name> <key>      a value; prints nothing and exits 3 when the key is absent
  manifest.py meta <key>            a [meta] value
  manifest.py notes                 one note slug per line ([[note]] only; not a pairing network)
  manifest.py note <slug> <key>     a note value; pins are printed space-separated
  manifest.py check                 every entry with a chain_id has a deposit_chain_id equal to it (exit 1 if not)

NOTES_MANIFEST, when set, is the file to read instead of networks.toml beside this script.
"""
import os
import sys
import tomllib
from pathlib import Path

src = Path(os.environ["NOTES_MANIFEST"]) if os.environ.get("NOTES_MANIFEST") else Path(__file__).with_name("networks.toml")
doc = tomllib.loads(src.read_text())
cmd, args = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
if cmd == "names" and not args:
    print("\n".join(n["name"] for n in doc["network"]))
elif cmd == "meta" and len(args) == 1:
    if args[0] not in doc["meta"]:
        sys.exit(3)
    print(doc["meta"][args[0]])
elif cmd == "check" and not args:
    bad = []
    for n in doc["network"]:
        el, dep = n.get("chain_id"), n.get("deposit_chain_id")
        if el is None and dep is None:
            continue
        if el is None or dep is None or el != dep:
            bad.append("%s: MISMATCH deposit chain id: deposit_chain_id %s != chain_id %s" % (n["name"], dep, el))
    if bad:
        sys.exit("\n".join(bad))
    print("manifest: deposit_chain_id equals chain_id for every entry that has one")
elif cmd == "notes" and not args:
    print("\n".join(n["slug"] for n in doc.get("note", [])))
elif cmd == "note" and len(args) == 2:
    net = next((n for n in doc.get("note", []) if n.get("slug") == args[0] or n.get("name") == args[0]), None)
    if net is None:
        sys.exit("unknown note: " + args[0])
    if args[1] not in net:
        sys.exit(3)
    val = net[args[1]]
    print(" ".join(val) if isinstance(val, list) else val)
elif cmd == "get" and len(args) == 2:
    net = next((n for n in doc["network"] if n["name"] == args[0]), None)
    if net is None:
        sys.exit("unknown network: " + args[0])
    if args[1] not in net:
        sys.exit(3)
    print(net[args[1]])
else:
    sys.exit(__doc__)
