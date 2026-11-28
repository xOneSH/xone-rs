#!/usr/bin/env bash
# xone-env-migrate.sh (#637): bring a launcher env file (/etc/xone/<net>.env, compose .env) up to
# the current names without losing comments or local settings.
#
#   ops/xone-env-migrate.sh FILE            # report only
#   ops/xone-env-migrate.sh FILE --apply    # rename, after a backup FILE.bak-<time>
#
# Known renames: GETH_<NAME> -> XONE_<NAME> for each flag geth-XDC has (docs/cli/flags.md; xone
# still reads GETH_* with a warning). Only the key changes; the value, comments, order and
# other lines stay as they are, and values are never printed. Reported, never changed:
#   conflict  both GETH_<NAME> and XONE_<NAME> are set (apply refuses until you pick one)
#   alias     NETWORK=mainnet/devnet/xdc-mainnet/xdc-devnet (accepted; the network is not rewritten)
#   unknown   a key neither run-xone.sh, compose nor xone reads
# A second run finds nothing to do and writes nothing. Undo: mv FILE.bak-<time> FILE.
set -euo pipefail

f=${1:-}; apply=0
[ "${2:-}" = --apply ] && apply=1
[ -n "$f" ] && [ $# -le 2 ] && { [ $# = 1 ] || [ $apply = 1 ]; } || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
[ -f "$f" ] && [ -r "$f" ] || { echo "xone-env-migrate: cannot read $f" >&2; exit 2; }
flags="$(dirname "$0")/../docs/cli/flags.md"
[ -r "$flags" ] || { echo "xone-env-migrate: $flags not found" >&2; exit 2; }

up() { tr 'a-z.-' 'A-Z__' <<<"$1"; }
declare -A known geth
for k in NETWORK BOOTNODES DATADIR NODENAME ETHSTATS_HOST ETHSTATS_SECRET P2P_PORT HTTP_PORT AUTH_PORT \
  SYNCMODE MAXPEERS WS_PORT METRICS_PORT GENESIS CHAINID XONE_BIN EXTRA_ARGS XONE_BOOTNODES_DIR \
  XONE_CONFIG XONE_IMAGE XONE_SECRET_ENV LOG_MAX_SIZE LOG_MAX_FILE; do known[$k]=1; done
while IFS='|' read -r _ flag _ _ _ src _; do
  name=$(sed -n 's/^ *`--\([a-z0-9.-]*\).*/\1/p' <<<"$flag"); [ -n "$name" ] || continue
  known[XONE_$(up "$name")]=1
  [[ $src == *.go:* && $src != *"not in geth"* ]] && geth[GETH_$(up "$name")]=XONE_$(up "$name")
done < <(grep -E '^\| `--' "$flags")

keys=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\{0,1\}\([A-Za-z_][A-Za-z0-9_]*\)=.*/\2/p' "$f")
ren=(); bad=0; todo=0
for k in $keys; do
  if [ -n "${geth[$k]:-}" ]; then
    n=${geth[$k]}
    if grep -qxF "$n" <<<"$keys"; then echo "conflict $k and $n are both set; delete one"; bad=1
    else echo "rename   $k -> $n"; ren+=("$k=$n"); todo=1; fi
  elif [ "$k" = NETWORK ]; then
    v=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\{0,1\}NETWORK=["'\'']\{0,1\}\([A-Za-z0-9-]*\).*/\2/p' "$f" | tail -1)
    case "$v" in mainnet|xdc-mainnet) echo "alias    NETWORK=$v means xdcmainnet; left as it is" ;;
      devnet|xdc-devnet) echo "alias    NETWORK=$v means xdcdevnet; left as it is" ;; esac
  elif [ -z "${known[$k]:-}" ]; then echo "unknown  $k is not read by run-xone.sh, compose or xone; left as it is"
  fi
done
[ $todo = 1 ] || { echo "xone-env-migrate: nothing to migrate in $f"; [ $bad = 0 ]; exit; }
[ $apply = 1 ] || { echo "xone-env-migrate: report only; rerun with --apply"; [ $bad = 0 ]; exit; }
[ $bad = 0 ] || { echo "xone-env-migrate: refused: resolve the conflicts first; $f unchanged" >&2; exit 1; }
bak="$f.bak-$(date +%Y%m%d%H%M%S)"
cp -p -- "$f" "$bak"
tmp=$(mktemp "$f.migrate.XXXXXX"); trap 'rm -f "$tmp"' EXIT
cp -p -- "$f" "$tmp"
for r in "${ren[@]}"; do sed -i "s/^\([[:space:]]*\(export[[:space:]]\+\)\{0,1\}\)${r%=*}=/\1${r#*=}=/" "$tmp"; done
chmod --reference="$f" "$tmp"; mv -f -- "$tmp" "$f"
echo "xone-env-migrate: ${#ren[@]} key(s) renamed in $f; backup $bak (undo: mv $bak $f)"
