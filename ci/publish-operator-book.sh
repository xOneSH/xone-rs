#!/usr/bin/env bash
# #2696: build the operator book locally and, with --push, publish it to the gh-pages branch
# (the same steps as .github/workflows/pages.yml, without Actions minutes). GitHub Pages must be
# set to deploy from gh-pages (repository settings, owner only); on a private repository that
# needs a plan with Pages for private repositories.
#   ci/publish-operator-book.sh            check the links, build to target/operator-book
#   ci/publish-operator-book.sh --push     also force-push the build to origin gh-pages
# MDBOOK=<path> selects the mdbook binary (default: mdbook on PATH; 0.4.43 is the pinned one);
# BOOK_REMOTE=<url> pushes somewhere other than origin.
set -euo pipefail
cd "$(dirname "$0")/.."
MDBOOK=${MDBOOK:-mdbook}
command -v "$MDBOOK" >/dev/null || { echo "mdbook not found (set MDBOOK=<path>)" >&2; exit 2; }
python3 -I ci/check-operator-book.py
"$MDBOOK" build docs/operator
out=target/operator-book
[ -f "$out/index.html" ] || { echo "no $out/index.html" >&2; exit 1; }
echo "built $(find "$out" -name '*.html' | wc -l) pages in $out"
[ "${1:-}" = --push ] || exit 0
url=${BOOK_REMOTE:-$(git remote get-url origin)}
src=$(git rev-parse --short HEAD)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cp -a "$out"/. "$tmp"/ && touch "$tmp/.nojekyll"
git -C "$tmp" init -q -b gh-pages
git -C "$tmp" add -A
git -C "$tmp" -c user.name="${GIT_AUTHOR_NAME:-xone-book}" -c user.email="${GIT_AUTHOR_EMAIL:-xone-book@users.noreply.github.com}" commit -qm "operator book from $src"
git -C "$tmp" push -qf "$url" gh-pages
echo "pushed gh-pages from $src"
