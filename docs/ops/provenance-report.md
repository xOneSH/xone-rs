# Provenance and precompile drift report (#594)

`ops/bench/provenance-report.sh` records, for a named commit and optional artifacts:

- sha256, size and `xone version` stamp of each file passed on the command line
- at a named block, when `XONE_RPC` is set: code size and (when keccak is available) code hash of the 0x88, 0x89 and 0x90 contracts, plus PUSH4 selectors found in the bytecode

When `XONE_RPC` is unset the precompile table is left empty and the report tells you to run it against a follower. No bytecode figures are invented.

Do not install extra analysis tools on a host that holds a validator key. Point `XONE_RPC` at a follower.

## Checklist

1. For each deployed network (mainnet, Apothem, net2040), run the script with the published tarball and `XONE_RPC` / `XONE_BLOCK` / `XONE_NETWORK`.
2. Keep the markdown next to the release evidence pack.
3. Re-run after a precompile upgrade and diff the table.
