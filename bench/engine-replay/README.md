# Engine API replay bench

Box-local, reth-bench style replay of five Prague 60M-gas block types. Every
table produced here is labelled **box-local, not comparable to the #2353
tracker**. These fixtures are generated on this machine with
`go-ethereum` v1.17.10 `core.GenerateChainWithGenesis`. They are not the
original #2353 artifacts, so Mgas/s figures must not be mixed with that
tracker's published numbers.

## Method

1. One genesis (Prague at time 0, no later fork). 1,024 funded senders.
   Contracts for ERC-20, a single-pool swap, a keccak loop, and fresh-slot
   writes live in the genesis alloc (`contracts/Contracts.sol`, solc 0.8.28).
2. Five fixtures, each a chain of `--warmup` + `--blocks` 60M-gas blocks of
   one kind: `transfers`, `erc20`, `swap`, `compute`, `storage`.
3. Each client is started on a fresh datadir from that genesis, no peers.
4. Every block is sent as `engine_newPayloadV4` + `engine_forkchoiceUpdatedV3`.
   A block counts only when newPayload returns `VALID`.
5. The first `--warmup` blocks (default 5) are untimed. Mgas/s and TPS are
   total measured gas (or transaction count) divided by the sum of
   newPayload wall time.
6. Clients run one at a time. The datadir is deleted after each run.

Default measured length is 30 blocks per fixture (plus 5 warmup). That is
shorter than the original tracker, which is another reason the numbers are
not comparable.

## Generate fixtures

```bash
cd bench/engine-replay/gen
go mod tidy
go build -o gen .
./gen --out ../fixtures --warmup 5 --blocks 30
```

`--blocks` is the number of timed blocks. Fixture files are gitignored.

## Clients

Official release binaries, fetched by `./fetch-clients.sh` into
`/workspace/bench-clients` (outside the repo):

- geth 1.17.10 (`1df30b18`)
- Reth 2.11.0 (`b9abbcc`)
- Nethermind 2.2.2 (`be201120`)

Build xOneRS yourself, for example:

```bash
cargo build --release --bin xone
# On x86_64 Linux/macOS, .cargo/config.toml wraps CC so libsecp256k1 builds
# with USE_ASM_X86_64 (#2383). Field mul stays on the int128 C path.
# or ci/build-maxperf.sh / ci/build-maxperf.sh --cpu-v3 for #2370 A/B
```

## Replay

```bash
python3 -I run.py \
  --fixtures fixtures \
  --out results \
  --xone /path/to/xone \
  --geth /workspace/bench-clients/geth \
  --reth /workspace/bench-clients/reth \
  --nethermind /workspace/bench-clients/nethermind
```

`--clients xone,geth` runs a subset. `--kinds transfers,compute` runs a
subset of fixtures. `--xone-extra` appends flags to the xOneRS process
(for example `--state.disk`).

P2P listen ports are derived from `--auth-port` (default 18551) so official
geth, Reth and Nethermind never bind 30303, which a live node may already
use on a shared host: xone 18550, geth 18552, reth 18553, nethermind
18554/discovery 18554. Override `--auth-port` and `--http-port` together
when those defaults are taken.

## Disk

Keep the working set under about 20 GB: fixtures plus one client datadir
at a time. `run.py` deletes each datadir when the client finishes. Do not
delete `/workspace/argos-venv` or `/workspace/ai-wt`.
