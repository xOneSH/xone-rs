# First node: from choice to a healthy head

Current instructions only. Dated run records are history: [apothem-follow](apothem-follow.md),
[net2040-follow](net2040-follow.md), [first-follow](first-follow.md). The status of each path is in the
[support matrix](support-matrix.md); a path that is not `working` there is not offered below.

Build and network of every path: **xone built from this repository (`rust-toolchain.toml`, Rust 1.94.0, Linux
x86_64 or aarch64) or the verified release of [ops/install.md](../../ops/install.md); network Apothem (chain 51) or
net2040 (chain 2040).** Mainnet (chain 50) is not qualified: do not follow it with this guide. No path here
holds a key. Commands in the blocks are checked against `docs/cli/flags.md` and the CLI source by
`ci/check-onboarding.py`; a rehearsal of every block on a clean VM is not done yet (issue #46).

## 1. Choose a role

| I want | Role | Start at |
|---|---|---|
| a node that verifies the chain and serves RPC | follower | section 2 |
| a quick start from a trusted snapshot | minimal follower | [snapshot](snapshot.md) |
| every historical state | archive follower | [archive](archive.md) |
| to produce blocks | producer: owner approval first | [first-mint-local](first-mint-local.md), [keys](keys.md) |
| a throwaway chain for tests | private network | `xone network init`, [first-follow](first-follow.md) |

## 2. Get the binary

Release (verified): [ops/install.md](../../ops/install.md), or `ops/xone-install.sh install --from DIR --version V`.
From source:

```sh
cargo build --locked --release -p xone
./target/release/xone --version      # no "unknown", no "-dirty" in the stamp
```

On Windows, run the Linux binary inside WSL2 with the datadir on the Linux filesystem ([WSL2](wsl2.md)).

## 3. Check the host, then the configuration

```sh
./target/release/xone doctor                                   # read-only; exit 1 names the failing limit
./target/release/xone --network apothem --datadir ./apothem-data checkconfig   # starts nothing, binds nothing
```

## 4. Start (Apothem)

```sh
./target/release/xone --network apothem --datadir ./apothem-data --http
```

With no `--bootnodes` the node uses the built-in list of the network (`ops/bootnodes/<net>.txt`, embedded at
build time). Each list starts with the `seed.xdc.dev` nodes of that network (#2961), so a fresh node finds its first
peer in seconds; the upstream geth-XDC bootnodes follow as the fallback. To pin a list yourself:
`--bootnodes "$(grep ^enode ops/bootnodes/apothem.txt | paste -sd,)"`.

| network | seed.xdc.dev ports | notes |
|---|---|---|
| mainnet | 30306, 30340, 30384 | geth-XDC full node (discv4), two xOneRS full nodes with snap/1 |
| apothem | 30950, 30410 | geth-XDC full node with snap/1 (`snap-apothem.xdc.dev`), erigon full node |
| net2040 | 30301 | discv4-only bootnode |
| devnet | 30302 | discv4-only bootnode |

`snap-mainnet.xdc.dev` and `snap-apothem.xdc.dev` name the same host; its snap/1 nodes are already in the lists. The seed
serves discv4 only (no discv5 ENR, no EIP-1459 tree).

The RPC listens on 127.0.0.1:8545. For net2040 use the command of [net2040-follow](net2040-follow.md). Stop with
Ctrl-C or SIGTERM; the node stops within 5 s and the next start resumes at the same head.

## 5. First healthy head

```sh
./target/release/xone p2p check --network apothem   # why a peer is or is not usable
./target/release/xone sync-status --rpc http://127.0.0.1:8545 --count 3   # block, target, percent, why stuck
./target/release/xone wait-ready --network apothem --timeout 600          # exit 0: RPC up, right network, not syncing
```

Healthy: `sync-status` shows a rising head; `wait-ready` exits 0 after the sync. A full sync from genesis takes
long; snapshot or snap mode ([net2040-sync-modes](net2040-sync-modes.md)) is shorter where supported.

## 6. Connect an application

```sh
curl -s -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' 127.0.0.1:8545    # 0x33 for Apothem
```

Methods and limits: [rpc/methods.md](../rpc/methods.md). Quantities are hex strings with no leading zeros.

Coming from geth-XDC or xOneGo? [Move a follower](migrate-from-geth-xdc.md).

## 7. Something is wrong

[Troubleshooting](troubleshooting.md): install failure, no peers, stalled sync, RPC refusal, permission errors.
Monitoring: [monitoring](monitoring.md). Upgrade and rollback: [ops/upgrade-rollback.md](../../ops/upgrade-rollback.md).
