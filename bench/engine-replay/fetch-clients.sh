#!/usr/bin/env bash
# Fetch the official release binaries used by the box-local engine-replay bench.
# Default destination is /workspace/bench-clients, outside the git work tree.
set -euo pipefail

DEST="${1:-/workspace/bench-clients}"
TMP="${TMPDIR:-/tmp}/engine-replay-clients"
mkdir -p "$DEST" "$TMP"

echo "geth 1.17.10 (linux-amd64)"
GETH_TGZ="$TMP/geth-linux-amd64-1.17.10-1df30b18.tar.gz"
curl -fsSL -o "$GETH_TGZ" \
  "https://gethstore.blob.core.windows.net/builds/geth-linux-amd64-1.17.10-1df30b18.tar.gz"
echo "944f19920a2457cc62a852229149a21d  $GETH_TGZ" | md5sum -c -
tar -xzf "$GETH_TGZ" -C "$TMP"
cp "$TMP/geth-linux-amd64-1.17.10-1df30b18/geth" "$DEST/geth"
chmod +x "$DEST/geth"

echo "reth 2.11.0 (x86_64-unknown-linux-gnu)"
RETH_TGZ="$TMP/reth-v2.11.0-x86_64-unknown-linux-gnu.tar.gz"
curl -fsSL -L -o "$RETH_TGZ" \
  "https://github.com/paradigmxyz/reth/releases/download/v2.11.0/reth-v2.11.0-x86_64-unknown-linux-gnu.tar.gz"
tar -xzf "$RETH_TGZ" -C "$TMP"
cp "$TMP/reth" "$DEST/reth"
chmod +x "$DEST/reth"

echo "nethermind 2.2.2 (linux-x64)"
NM_ZIP="$TMP/nethermind-2.2.2-be201120-linux-x64.zip"
curl -fsSL -L -o "$NM_ZIP" \
  "https://github.com/NethermindEth/nethermind/releases/download/2.2.2/nethermind-2.2.2-be201120-linux-x64.zip"
mkdir -p "$DEST/nethermind-2.2.2"
unzip -q -o "$NM_ZIP" -d "$DEST/nethermind-2.2.2"
ln -sfn "$DEST/nethermind-2.2.2/nethermind" "$DEST/nethermind"
chmod +x "$DEST/nethermind-2.2.2/nethermind"

echo
echo "installed in $DEST:"
"$DEST/geth" version | head -3
"$DEST/reth" --version | head -3
"$DEST/nethermind" --version | head -5
