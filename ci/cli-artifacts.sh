#!/usr/bin/env bash
# Writes the shell completions and the man page of a built xone into <outdir>:
#   <outdir>/completions/{xone.bash,_xone,xone.fish}  and  <outdir>/xone.1
# Usage: ci/cli-artifacts.sh <path-to-xone> <outdir>
# The output comes from the clap tree (`xone completions <shell>`, `xone manpage`), so it does not
# depend on the architecture or the build profile. release.sh calls this once and copies the
# same files into every tarball; ci/package.sh then installs those files into the .deb and .rpm.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <xone> <outdir>" >&2; exit 2; }
xone=$1 out=$2
mkdir -p "$out/completions"
"$xone" completions bash > "$out/completions/xone.bash"
"$xone" completions zsh  > "$out/completions/_xone"
"$xone" completions fish > "$out/completions/xone.fish"
"$xone" manpage          > "$out/xone.1"
for f in completions/xone.bash completions/_xone completions/xone.fish xone.1; do
  [ -s "$out/$f" ] || { echo "cli-artifacts: $f is empty" >&2; exit 1; }
done
chmod 755 "$out/completions"; chmod 644 "$out"/completions/* "$out/xone.1"   # fixed modes: the tarball must not depend on the umask
