#!/usr/bin/env bash
# Signer setup helper: from an encrypted keystore file to a validated signer configuration (issue #685).
#   ops/xone-signer-setup.sh --keystore FILE --address 0xADDR --password FILE --datadir DIR [--network apothem] [--apply]
# Steps, each with the xone binary ($XONE, default xone) and none of them prints a key:
#   1. verify-backup: the file unlocks with the password and holds exactly --address (a wrong address stops here);
#   2. import-keystore into DIR/keystore, only with --apply (without it nothing is written);
#   3. roles: the read-only identity report for that address.
# On success it prints the lines to put in /etc/xone/<network>.env. It writes no env file and never enables
# block production on its own: the printed EXTRA_ARGS line is yours to add after the owner approves a mint on that
# network (docs/ops/keys.md, the mint gate). A public network that the node refuses (chain 50) stays refused.
set -euo pipefail
XONE=${XONE:-xone}
ks= addr= pw= dd= net=apothem apply=0
while [ $# -gt 0 ]; do case $1 in
  --keystore) ks=${2:?}; shift 2 ;; --address) addr=${2:?}; shift 2 ;; --password) pw=${2:?}; shift 2 ;;
  --datadir) dd=${2:?}; shift 2 ;; --network) net=${2:?}; shift 2 ;; --apply) apply=1; shift ;;
  *) echo "signer-setup: unknown option $1" >&2; exit 2 ;; esac; done
[ -n "$ks" ] && [ -n "$addr" ] && [ -n "$pw" ] && [ -n "$dd" ] || { echo "signer-setup: --keystore, --address, --password and --datadir are required" >&2; exit 2; }
[[ $addr =~ ^0x[0-9a-fA-F]{40}$ ]] || { echo "signer-setup: --address is not a 20-byte hex address" >&2; exit 2; }
echo "step 1: check the keystore file against the address"
"$XONE" account verify-backup "$ks" --password "$pw" --address "$addr" >/dev/null 2>&1 \
  || { echo "signer-setup: the keystore does not unlock with that password, or it holds another address; nothing configured" >&2; exit 1; }
echo "ok: the file unlocks and holds $addr"
if [ "$apply" = 1 ]; then
  echo "step 2: copy the encrypted file into $dd/keystore"
  "$XONE" account import-keystore "$ks" --datadir "$dd" --password "$pw" >/dev/null 2>&1 \
    || { echo "signer-setup: import refused (the address may already be in the keystore); keystore unchanged" >&2; exit 1; }
else
  echo "step 2: skipped (no --apply): nothing is written"
fi
echo "step 3: read-only identity report"
"$XONE" account roles --datadir "$dd" --etherbase "$addr" --password "$pw" || { echo "signer-setup: roles report names a problem; fix it before signing" >&2; exit 1; }
cat <<MSG

Validated. Put these lines in /etc/xone/$net.env (mode 600) when you are ready to sign:
  # EXTRA_ARGS=--mine --miner.etherbase $addr --keystore $dd/keystore/<file> --password $pw
They are commented out on purpose. Producing blocks needs the owner's approval for a public network
(docs/ops/keys.md), and xone refuses --mine on mainnet. Run ops/xone-validator-readiness.py before you enable it.
MSG
