#!/usr/bin/env bash
# prepare-package.sh <dir>
# Clone ethereum-package at the manifest's package_head into <dir> and add the xone EL launcher
# (ops/integrations/kurtosis: launcher, EL_TYPE, default volume size, dispatch).
# Idempotent: an existing <dir> at package_head with the launcher is left as is. Prints <dir>.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
m() { "$here/manifest.py" "$@"; }
dir=${1:?usage: prepare-package.sh <dir>}
url=https://$(m meta package).git
head=$(m meta package_head)
if [ ! -d "$dir/.git" ]; then
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "$url" "$head"
  git -C "$dir" checkout -q FETCH_HEAD
fi
[ "$(git -C "$dir" rev-parse HEAD)" = "$head" ] || { echo "prepare-package.sh: $dir is not at $head" >&2; exit 2; }
mkdir -p "$dir/src/el/xone"
cp "$root/ops/integrations/kurtosis/xone_launcher.star" "$dir/src/el/xone/"
c=$dir/src/package_io/constants.star
grep -q '^    xone="xone",' "$c" || sed -i 's/^    ethrex="ethrex",/    ethrex="ethrex",\n    xone="xone",/' "$c"
grep -q '"xone_volume_size"' "$c" || sed -i 's/^\( *\)"ethrex_volume_size": \(.*\)$/\1"ethrex_volume_size": \2\n\1"xone_volume_size": \2/' "$c"
p=$dir/src/package_io/input_parser.star
grep -q '"xone": ' "$p" || sed -i 's|^\( *\)"ethrex": "ethpandaops/ethrex:main",|&\n\1"xone": "xone:latest",|' "$p"
l=$dir/src/el/el_launcher.star
if ! grep -q 'xone_launcher.star' "$l"; then
  sed -i 's|^ethrex = import_module("./ethrex/ethrex_launcher.star")|&\nxone = import_module("./xone/xone_launcher.star")|' "$l"
  python3 - "$l" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
anchor = '            "get_el_context": ethrex.get_el_context,\n        },\n'
add = ('        constants.EL_TYPE.xone: {\n'
       '            "launcher": xone.new_xone_launcher(\n                el_cl_data,\n                jwt_file,\n            ),\n'
       '            "get_config": xone.get_config,\n            "get_el_context": xone.get_el_context,\n        },\n')
assert anchor in s, "el_launcher.star: ethrex dispatch entry not found"
open(p, "w").write(s.replace(anchor, anchor + add, 1))
PY
fi
grep -q 'xone="xone"' "$c" && grep -q 'EL_TYPE.xone' "$l" || { echo "prepare-package.sh: patch did not apply" >&2; exit 2; }
echo "$dir"
