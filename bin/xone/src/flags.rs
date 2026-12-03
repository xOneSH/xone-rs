//! The flag table. One list drives the clap command, the single-dash normaliser and the
//! generated `docs/cli/flags.md`, so they cannot disagree.

use std::ffi::OsString;

use clap::{Arg, ArgAction, Command};

// default, example and source feed the generated doc and the tests only.
#[cfg_attr(not(test), allow(dead_code))]
pub struct Flag {
    pub name: &'static str,
    /// Accepted spellings besides `name`.
    pub aliases: &'static [&'static str],
    /// Accepted too, but a warning names `name` as the replacement.
    pub deprecated: &'static [&'static str],
    /// Value placeholder; None for a boolean flag.
    pub value: Option<&'static str>,
    pub default: &'static str,
    /// A value `Config::set` must accept (test only).
    pub example: &'static str,
    pub meaning: &'static str,
    /// File:line of the semantic, `;` then who passes it in join.sh at 24b915e.
    pub source: &'static str,
}

const fn f(
    name: &'static str,
    value: Option<&'static str>,
    default: &'static str,
    example: &'static str,
    meaning: &'static str,
    source: &'static str,
) -> Flag {
    Flag {
        name,
        aliases: &[],
        deprecated: &[],
        value,
        default,
        example,
        meaning,
        source,
    }
}

const B: Option<&str> = None;
const N: Option<&str> = Some("<n>");
const S: Option<&str> = Some("<string>");
const P: Option<&str> = Some("<path>");
const L: Option<&str> = Some("<a,b,..>");
const Z: Option<&str> = Some("<size>");

pub const FLAGS: &[Flag] = &[
    f(
        "datadir",
        P,
        "xone-data",
        "/d",
        "Data directory for the databases and the chain marker.",
        "flags.go:93 ; geth,xone",
    ),
    Flag {
        aliases: &["datadir.segments"],
        ..f(
            "datadir.ancient",
            P,
            "<datadir>/xone/static",
            "/cold/xone-segments",
            "Directory of the frozen history segments (headers, bodies, receipts), e.g. on a slower disk. Recorded in the datadir; the tree must carry the datadir's identity, a wrong or missing path refuses to start.",
            "flags.go:109 ; geth",
        )
    },
    f(
        "datadir.staging",
        P,
        "unset (snapshot buffers stay under the datadir)",
        "/staging/xone",
        "Directory for bulk-download and snapshot-import staging. It may sit on another filesystem; publication into the datadir or --out uses copy-verify-rename when a rename would cross devices. A run with the same path resumes an interrupted job. A failure leaves the committed datadir intact.",
        "xone",
    ),
    f(
        "networkid",
        N,
        "chain id of the profile or genesis",
        "51",
        "Network id. Must equal the chain id of the genesis in use.",
        "flags.go:141 ; geth,xone",
    ),
    f(
        "syncmode",
        Some("full|snap|fast|light"),
        "full",
        "snap",
        "Blockchain sync mode. full executes from genesis. snap, on an empty datadir, downloads the state at a pivot over snap/1 with every range proven, from any snap/1 peer (geth-XDC included; the store is keyed by hash, no preimages are needed), installs it as an anchored datadir and executes from pivot+1 (spec/snap/pivot.md); on a datadir that holds a chain it continues that chain. fast is an alias of snap, as in geth-XDC. light follows verified headers and QCs from --light.checkpoint, serves a bounded RPC view, and never produces blocks (docs/ops/light.md). beam is accepted for old configs and runs full sync.",
        "flags.go:299 ; geth,xone",
    ),
    f(
        "synctarget",
        Some("<hash>"),
        "unset",
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        "Hash of the block to full sync to: nothing above it is imported, and the node then stops following (forces --syncmode full; not with --mine).",
        "flags.go:810",
    ),
    f(
        "exitwhensynced",
        B,
        "false",
        "true",
        "Stop the node (exit 0) once synced: with --synctarget once the target is held, otherwise once the head is less than 10 minutes old. Not with --mine.",
        "flags.go:203",
    ),
    f(
        "halt.block",
        Some("<n>"),
        "unset",
        "90000000",
        "Import no block above this height, then stop the node (exit 6); a restart without the flag continues. Not with --mine. Config: [sync] halt_block.",
        "not in geth-XDC; Cosmos SDK halt-height",
    ),
    f(
        "halt.time",
        Some("<unix>"),
        "unset",
        "1767225600",
        "Import no block whose header time is at or after this unix time, then stop the node (exit 6). Not with --mine. Config: [sync] halt_time.",
        "not in geth-XDC; Cosmos SDK halt-time",
    ),
    f(
        "snap.pins",
        P,
        "unset",
        "pins.txt",
        "Pins file for --syncmode snap (`<number> <0x hash>` per line): the pivot's epoch-switch header (or the pivot) must be in it. Required on XDC mainnet, where the start is refused without it. On other XDC networks an unset pin takes the switch header from the connected peers, with a warning.",
        "not in geth-XDC at the pin",
    ),
    f(
        "snap.gap-rpc",
        P,
        "unset",
        "http://127.0.0.1:8545",
        "For --syncmode snap from geth-XDC peers: any archive RPC that serves eth_getProof. The 0x88 state of the gap blocks below the pivot is read from it (geth serves snap/1 only for recent state); every account and slot proof is verified against the header's state root, so the RPC is not trusted. Unset and no xOne peer: the start fails with a typed error naming both.",
        "xone; spec/snap/pivot.md",
    ),
    f(
        "snap.beacon",
        P,
        "unset",
        "http://127.0.0.1:5052",
        "For --syncmode snap under --chain (Ethereum): the beacon API URL of this node's own consensus client. The pivot is its finalized execution block; the downloaded state is checked against that header's state root. Required for snap sync on an Ethereum chain.",
        "xone; Ethereum snap sync",
    ),
    f(
        "era.path",
        P,
        "unset",
        "/data/era1",
        "Under --chain (Ethereum): a directory of era1 (.era1) or EraE (.ere / .erae) files. The Engine API backfill reads the blocks of each epoch file from it instead of peers; each file is verified as by import-era / import-erae, and each block hash must match the walked header. A missing or failing file falls back to peers for that epoch. Not with --era.url.",
        "reth --era.path",
    ),
    f(
        "era.url",
        P,
        "unset",
        "https://mainnet.era1.nimbus.team/",
        "Under --chain (Ethereum): an era1 or EraE mirror (https, or http on a loopback host) whose index lists the files. The Engine API backfill downloads each epoch file it needs into <datadir>/xone/era-cache, checks it against the mirror's checksums.txt / checksums_sha256.txt (a file without a checksum is not used), verifies it, reads its blocks instead of asking peers, and deletes it. A missing or failing file falls back to peers for that epoch. Not with --era.path.",
        "reth --era.url",
    ),
    f(
        "beacon.light",
        P,
        "unset",
        "http://127.0.0.1:5052",
        "Under --chain (Ethereum): follow the finalized block that the beacon sync committee signs, from a beacon API that serves the light-client endpoints, with no consensus client. Each update is checked against the sync committee of --beacon.checkpoint. Several URLs, comma-separated: the next one is used when one fails or serves a refused update.",
        "geth blsync",
    ),
    f(
        "beacon.checkpoint",
        P,
        "unset",
        "0x<finalized beacon block root>",
        "The trusted finalized beacon block root that --beacon.light starts from.",
        "geth blsync",
    ),
    f(
        "beacon.light.head",
        B,
        "false",
        "true",
        "With --beacon.light: also follow the head that the sync committee signs (light_client/optimistic_update), about 12 s behind instead of two epochs. The head is not final and can be replaced; finalized moves only on a finality update.",
        "geth blsync",
    ),
    f(
        "beacon.api.header",
        P,
        "unset",
        "X-Api-Key: <key>",
        "With --beacon.light: request headers sent to every beacon URL, comma-separated `Name: value` (an API key of a hosted beacon API). Redacted in dumpconfig, never logged.",
        "geth blsync --beacon.api.header",
    ),
    f(
        "light",
        B,
        "false",
        "true",
        "Alias of --syncmode light: verified header and QC follow from --light.checkpoint, a bounded local JSON-RPC view, no block production, and not full validation (docs/ops/light.md).",
        "xone",
    ),
    f(
        "light.checkpoint",
        Some("<hash>"),
        "unset",
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "Pinned header hash for --syncmode light. Required in light mode. A cached light chain must still start at this hash.",
        "xone",
    ),
    f(
        "light.upstream",
        Some("<url>"),
        "unset",
        "https://rpc.example",
        "Optional archive used only as a source of headers and proofs in light mode. https://, or http:// only on a loopback host. Every proof is verified against a checked header; the URL is never trusted.",
        "xone",
    ),
    f(
        "state.disk",
        B,
        "false",
        "true",
        "Read the head state and its Merkle tries from the MDBX tables (behind bounded caches, trie nodes by position) instead of holding them in memory; checkpoints and the snap install carry no state rows. A memory-state datadir starts with it; one written with it must be started with it. A node on disk state serves no snap/1; snapshot export streams hashed state from the tables and writes hashed keys when a preimage is missing Unset: on for --chain mainnet, sepolia and hoodi, off otherwise; --state.disk=false keeps the memory state (docs/ops/disk-state.md).",
        "xone",
    ),
    f(
        "sync.overlap",
        B,
        "false",
        "true",
        "A block of an import run executes, and its state root is computed, over the head plus the block whose commit is in flight, while that commit writes its rows; the block's history and RPC visibility follow the commit. Off: each block waits for its parent's commit.",
        "xone",
    ),
    f(
        "gcmode",
        Some("full"),
        "full",
        "full",
        "State garbage collection mode: full (the state window) or archive (the state of every block from genesis; an empty datadir only, full sync only, the datadir keeps the mode).",
        "flags.go:338",
    ),
    f(
        "minimal",
        B,
        "false",
        "true",
        "Start from the anchor of an imported snapshot (`xone snapshot import`), keep only the retention window, never sync from genesis or read an archive.",
        "not in geth-XDC at the pin",
    ),
    f(
        "cache",
        N,
        "4096",
        "1024",
        "Megabytes of memory for internal caches. Unset: 4096, or a quarter of the effective memory limit (256 to 4096): cgroup v2 or v1 (parent slices included), else host RAM. A value above a third of the limit is lowered with a warning; see --cache.nocap. The RPC receipt cache takes 1/128 of it (32 MiB at 4096). With --state.disk, 5 % of it sizes the account and slot caches (the start-up log states the entry counts; 4096 gives about 200,000 accounts and 1,000,000 slots).",
        "flags.go:556",
    ),
    f(
        "cache.nocap",
        B,
        "false",
        "true",
        "Keep an explicit --cache above a third of the effective memory limit instead of lowering it.",
        "xone",
    ),
    f(
        "witness.precompute",
        N,
        "0",
        "128",
        "Make the execution witness of each new head right after it is imported, off the RPC threads, and keep the last <n> in memory: debug_executionWitness for those blocks answers from the cache instead of executing again. A reorg drops the witnesses of blocks that left the chain. 0 is off.",
        "ethrex --precompute-witnesses",
    ),
    f(
        "witness.keep",
        N,
        "0",
        "1024",
        "Keep the execution witness of each new head in the datadir (the Witnesses table of chain.mdbx, added to an older datadir on its first open), the last <n> blocks, so debug_executionWitness still answers from storage after a restart and for blocks the in-memory cache has dropped. It makes the witnesses as --witness.precompute does (a window of 1 in memory when that flag is 0) and adds the write of each witness to the head's work. A reorg drops the rows of blocks that left the chain. 0 is off.",
        "xone",
    ),
    f(
        "cache.prewarm-pool",
        B,
        "false",
        "true",
        "Between payloads, read the accounts and slots that the best pending pool transactions name (senders, targets, 7702 delegates, access lists), then run each of them in the EVM on the head state as a call, so the slots their code reads are warm too when the next block arrives. Best tip first. Reads only, never writes state; one background thread, at most 256 transactions and 1 s per head; stops at a new head. Ethereum rules only.",
        "xone",
    ),
    f(
        "cpu-cores",
        N,
        "all available",
        "4",
        "Cap every compute thread pool (sender recovery, parallel execution, state root, trie rebuild, signature checks) at this many cores when xone shares a host with a consensus client or other services. Unset: available_parallelism (cgroup CPU quota aware).",
        "xone; GOMAXPROCS in geth",
    ),
    f(
        "db.max-size",
        Z,
        "1TB",
        "2TB",
        "Largest size the MDBX database may grow to (bytes, or KB/MB/GB/TB, powers of 1024; 16MB..8TB). Must cover an existing database; a full map stops writes with an error naming this flag.",
        "not in geth-XDC at the pin",
    ),
    f(
        "db.growth-step",
        Z,
        "64MB",
        "256MB",
        "Bytes the MDBX database grows by when it fills (at least 1MB, at most --db.max-size).",
        "not in geth-XDC at the pin",
    ),
    f(
        "db.page-size",
        Z,
        "0",
        "16KB",
        "MDBX page size of a new database (a power of two, 4KB..64KB; 0 = the MDBX default, 4KB). Fixed when the database is created: reopening with another size fails. Larger pages allow a larger --db.max-size and fewer page faults on big values, at more write amplification.",
        "not in geth-XDC at the pin",
    ),
    f(
        "db.readahead",
        Some("auto|on|off"),
        "auto",
        "off",
        "MDBX kernel readahead policy. auto (default) and off disable kernel readahead, which is better for random tip and RPC reads; on enables it for bulk sequential scans. A targeted page hint prefetches a key range unless the policy is off.",
        "not in geth-XDC at the pin",
    ),
    f(
        "db.segment-readers",
        N,
        "16",
        "64",
        "Read handles of closed segment chunks kept open for history reads (0 opens a file for every read; at most 4096, each is an open file descriptor). A pruned or cut chunk drops its handle.",
        "not in geth-XDC at the pin",
    ),
    f(
        "prune",
        S,
        "unset",
        "minimal",
        "Disk profile, only with --chain or --override.genesis: archive (--gcmode archive, every state and the whole tx index), full (every body and receipt, 10064 blocks of state), or minimal (10064 blocks of state, bodies, receipts, logs and tx index). Fills only the --history.* and --gcmode values still at their defaults; an explicit flag wins.",
        "reth --full/--minimal",
    ),
    Flag {
        aliases: &[],
        deprecated: &["txlookuplimit"],
        ..f(
            "history.transactions",
            N,
            "2350000",
            "0",
            "Recent blocks whose transactions stay indexed; 0 is the whole chain.",
            "flags.go:379",
        )
    },
    f(
        "history.pre-merge",
        Some("keep|drop"),
        "keep",
        "drop",
        "Ethereum networks only: drop keeps no bodies and no receipts below the merge block (headers stay) and the node advertises the new earliest block to peers. Use `xone import-era` to get the history back.",
        "EIP-4444 partial history expiry",
    ),
    f(
        "history.chain",
        Some("all|postmerge"),
        "all",
        "postmerge",
        "geth's spelling of --history.pre-merge: all keeps every block, postmerge is --history.pre-merge drop. geth's postprague, postosaka and <number>:<hash> are refused: this store defines no such cut points (--history.bodies-from and --history.receipts-from keep from a block).",
        "geth cmd/utils/flags.go history.chain",
    ),
    f(
        "state.scheme",
        Some("hash"),
        "hash",
        "hash",
        "geth's state scheme flag, for scripts that pass it: hash is how this store keeps state and is accepted; path is refused (geth's path layout is not available).",
        "geth cmd/utils/flags.go state.scheme",
    ),
    f(
        "history.bodies",
        N,
        "0",
        "100000",
        "Recent blocks whose bodies are kept; 0 is the whole chain. Cannot drop below the consensus lookback in spec/retention.md.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.receipts",
        N,
        "0",
        "100000",
        "Recent blocks whose receipts are kept; 0 is the whole chain. Cannot drop below the consensus lookback in spec/retention.md.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.logs",
        N,
        "0",
        "100000",
        "Recent blocks whose logs eth_getLogs may serve; 0 is the whole chain. Disk follows --history.receipts. Cannot drop below the consensus lookback.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.bodies-from",
        N,
        "",
        "0",
        "Lowest block whose body should be backfilled after snap sync. Unset keeps the snap floor. 0 backfills to genesis. the history backfill after snap sync issue.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.epoch-backfill",
        B,
        "false",
        "true",
        "After snap sync, fetch headers below the pivot from peers (verified by parent hash from the first stored header, not stored, no block executed) and write the epoch-switch rows, so XDPoS_getBlockInfoByEpochNum answers older epochs. XDC V2 networks only. Default off: it costs about 30 million headers (tens of GB) from peers on mainnet. Turn it on for a snap-synced node that must answer older epochs, as an archive node does; without it those epochs answer 4444.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.receipts-from",
        N,
        "",
        "0",
        "Lowest block whose receipts should be backfilled after snap sync. Unset keeps the snap floor. 0 backfills to genesis. the history backfill after snap sync issue.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.retain-logs",
        L,
        "",
        "0x0000000000000000000000000000000000000001",
        "Comma-separated contract addresses whose receipts (and logs) are kept after --history.receipts pruning. Each may end in :full (default), :distance:N (latest N blocks) or :before:B (blocks from B on). A window is complete from the block the address was added or the window started; older blocks are refused, never answered empty. Queries over the incomplete range that are not limited to these addresses are refused; they are never answered as empty. the selected receipt retention issue.",
        "not in geth-XDC at the pin",
    ),
    f(
        "snapshot.chunk-bytes",
        Z,
        "2GB",
        "0",
        "Rotate a frozen history segment file when appending would exceed this size (bytes, or KB/MB/GB/TB). 0 keeps rotation on the 100,000-block grid only. A single block larger than the ceiling still gets its own file. Early cuts are recorded in a versioned chunk index.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.state",
        N,
        "4096",
        "5000",
        "Recent blocks whose state is retained for RPC, unwind and snap serving. Default 4096. Minimum 3213 (the XDC snap/gap window). 0 keeps every block and requires --gcmode archive. When the flag is omitted, a datadir keeps the policy it persisted on a previous start.",
        "not in geth-XDC at the pin",
    ),
    f(
        "history.tx-state",
        B,
        "false",
        "true",
        "Persist per-transaction state diffs so mid-block historical reads (debug_accountAt, debug_storageRangeAt) can use stored boundaries instead of a replay. Default off: no extra rows are written and storage cost is unchanged. A reorg drops the displaced rows.",
        "xone",
    ),
    f(
        "store-reward",
        B,
        "false",
        "true",
        "Record the reward breakdown (signers, signed blocks and the amount of each holder) of each paying block, so eth_getRewardByHash answers it. Default off: no row is written and the answer stays {}. Applies to blocks imported after the flag is set; history pruning keeps the rows.",
        "geth-XDC --store-reward (the records are in the datadir database, not in a reward folder)",
    ),
    f(
        "ots.index",
        B,
        "false",
        "true",
        "Optional address-appearance index (the transaction senders, targets and log emitters of each block), written when a block becomes canonical, so ots_searchTransactionsBefore and ots_searchTransactionsAfter read only the blocks that touch the address instead of walking the chain. Used only while it covers every block from genesis to the head, and on a datadir that already holds blocks a background backfill fills it down to block 1 first; until then the search walks as before. Default off: no side database is opened and no row is written. A reorg drops the displaced block. Internal calls are indexed only with --ots.index.frames.",
        "erigon TracesFromIdx and TracesToIdx",
    ),
    f(
        "ots.index.frames",
        B,
        "false",
        "true",
        "With --ots.index, also trace each block and index the from and to of every call frame, internal calls included, so ots_searchTransactionsBefore and ots_searchTransactionsAfter return a transaction that reaches the address only through an internal call, and trace_filter with fromAddress or toAddress re-executes only the blocks that touch those addresses. Tracing needs the parent state of each block: on a pruned node the backfill stops at the oldest block whose parent state is held, the index never covers genesis, and the search keeps walking as before. Changing this flag rebuilds the index. Default off. Unused without --ots.index.",
        "erigon TracesFromIdx and TracesToIdx",
    ),
    f(
        "trace.store",
        B,
        "false",
        "true",
        "Optional persistent store of Parity trace_* results, written when a block becomes canonical so later traces can be served after state has been pruned. Default off: no side database is opened and RPC results are unchanged. Modelled on Nethermind TraceStore.",
        "nethermind TraceStore",
    ),
    f(
        "trace.store.blocks",
        N,
        "10000",
        "0",
        "Canonical blocks of traces to keep when --trace.store is on. 0 keeps all. Older rows are dropped after each write. Unused when the store is off.",
        "nethermind TraceStore.BlocksToKeep",
    ),
    f(
        "trace.store.types",
        S,
        "trace,rewards",
        "trace",
        "Trace kinds written when --trace.store is on: a comma-separated list of `trace` (Parity flat call traces for trace_block, trace_transaction, trace_get and trace_filter) and `rewards` (reserved; this node does not emit reward traces today, so the token is accepted and ignored). Unused when the store is off.",
        "nethermind TraceStore.TraceTypes",
    ),
    f(
        "history.serve",
        S,
        "",
        "127.0.0.1:9099",
        "Listen address of a read-only HTTP seed for closed XSEG history chunks (/manifest and /chunk/<segment>/<first>.seg, Range supported). Off when empty. The active chunk and MDBX are never served.",
        "xone",
    ),
    f(
        "history.serve-pin",
        S,
        "",
        "900=0x…",
        "Checkpoint `<number>=<0x hash>` bound into the seed manifest. The manifest is data; the importer's --pins file is the authority. Also read from <datadir>/history.pin when this flag is empty.",
        "xone",
    ),
    f(
        "snapshot.serve",
        S,
        "",
        "127.0.0.1:9780",
        "Listen address of an authenticated snapshot server. Serves /manifest (signed) and /snapshot (Range/resume). Off when empty. Plaintext is allowed only on loopback; put TLS in front for a public bind.",
        "xone",
    ),
    f(
        "snapshot.serve-file",
        P,
        "unset",
        "snap.xsnap",
        "Finalized snapshot file served by --snapshot.serve.",
        "xone",
    ),
    f(
        "snapshot.serve-token-file",
        P,
        "unset",
        "token",
        "File holding the bearer token and HMAC key of --snapshot.serve. Required when serving. Importers present it as Authorization: Bearer.",
        "xone",
    ),
    f(
        "snapshot.serve-max",
        N,
        "2",
        "2",
        "Maximum concurrent /snapshot downloads on --snapshot.serve (default 2). Further requests get 429.",
        "xone",
    ),
    f(
        "snapshot.serve-chain-id",
        N,
        "unset",
        "51",
        "Chain id written into the signed snapshot manifest. A client that expects another network refuses the offer.",
        "xone",
    ),
    f(
        "snapshot.serve-anchor",
        S,
        "unset",
        "100=0x1111111111111111111111111111111111111111111111111111111111111111",
        "Anchor `<number>=<0x hash>` of the served snapshot, included in the signed manifest and used as a proof pin.",
        "xone",
    ),
    f(
        "snapshot.serve-state-root",
        S,
        "unset",
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "State root of the served snapshot, included in the signed manifest.",
        "xone",
    ),
    f(
        "snapshot.serve-pins",
        P,
        "unset",
        "pins.txt",
        "Optional extra pins file bound into the signed snapshot manifest.",
        "xone",
    ),
    f(
        "snapshot.fallback-providers",
        L,
        "unset",
        "https://snap.example/xone,https://snap2.example/xone",
        "Allowlist of HTTPS checkpoint providers compared before a fallback snapshot import. A health response alone cannot select a checkpoint. Plaintext HTTP is only allowed on loopback.",
        "xone",
    ),
    f(
        "snapshot.checkpoint",
        S,
        "unset",
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "Pinned checkpoint hash. When set, only a provider that advertises this hash is accepted.",
        "xone",
    ),
    f(
        "snapshot.checkpoint-quorum",
        N,
        "0",
        "2",
        "Minimum agreeing providers required when no pin is set (0, the default, means a majority of the allowlist).",
        "xone",
    ),
    f(
        "snapshot.discover",
        B,
        "false",
        "false",
        "Follow extra provider URLs advertised by the allowlist. Off by default.",
        "xone",
    ),
    f(
        "history.preimages",
        Some("all|required"),
        "all",
        "required",
        "Which keccak preimages the node stores. all keeps every preimage. required keeps only 20-byte address preimages, which XDC wide balances need, and skips slot preimages. Existing rows stay until a later compaction.",
        "not in geth-XDC at the pin",
    ),
    f(
        "port",
        N,
        "30303",
        "30304",
        "P2P listening port (TCP).",
        "flags.go:969 ; geth,xone",
    ),
    f(
        "discovery.port",
        N,
        "same as port",
        "30305",
        "P2P discovery port (UDP).",
        "flags.go:1026 ; xone",
    ),
    f(
        "maxpeers",
        N,
        "50",
        "25",
        "Maximum peers; 0 disables networking.",
        "flags.go:957 ; geth,xone",
    ),
    f(
        "nodiscover",
        B,
        "false",
        "true",
        "Disable peer discovery.",
        "flags.go:997",
    ),
    f(
        "discovery.v4.standard",
        B,
        "false",
        "true",
        "Send public discv4 type-1 pings instead of XDC type 5. Incoming type 1 is always accepted. Hive testers treat type 5 as ENRREQUEST.",
        "not in geth-XDC at the pin",
    ),
    f(
        "discovery.v5",
        B,
        "false",
        "true",
        "Listen for discv5 on the same UDP port as discv4. Default is off, so XDC networks stay on discv4 only.",
        "not in geth-XDC at the pin",
    ),
    f(
        "discovery.v4",
        B,
        "true",
        "false",
        "Run discv4. false turns it off and keeps discv5 only, as geth --discovery.v4=false: discv5 then starts by itself. For discv5-only networks such as the ethPandaOps devnets.",
        "geth cmd/utils/flags.go DiscoveryV4Flag",
    ),
    f(
        "snap.offer2",
        B,
        "false",
        "true",
        "Advertise snap/2 (EIP-8189) in the RLPx hello. Default is snap/1 only, so two xOne nodes keep GetTrieNodes healing. Ethereum and Hive testers need snap/2.",
        "not in geth-XDC at the pin",
    ),
    f(
        "snap.v2",
        S,
        "auto",
        "off",
        "Use snap/2 access lists (EIP-8189) instead of GetTrieNodes healing when the snap pivot moves over a finished download. `auto`: when Amsterdam is active at the pivot. `on` forces it, `off` keeps snap/1 healing. Needs peers that speak snap/2 (`--snap.offer2` on the serving side); otherwise it heals as before.",
        "not in geth-XDC at the pin",
    ),
    f(
        "p2p.addr",
        S,
        "unset",
        "::",
        "IP the p2p TCP listener and the discovery UDP socket bind to, IPv4 or IPv6. `::` listens on IPv6 and, where the OS allows (Linux default), IPv4 too. Unset: 0.0.0.0 (127.0.0.1 for a loopback-only node). The advertised enode uses this address when it is not a wildcard and no --nat extip is given.",
        "not in geth-XDC at the pin (ListenAddr)",
    ),
    f(
        "p2p.maxupload",
        Some("<size>"),
        "0",
        "200",
        "Daily upload budget for bulk serving (block bodies, receipts and snap answers): a plain number is GiB, or give a size with a 1024-based K, M, G or T suffix (500M, 2G). When it is spent, those requests get the protocol's empty answer until the 24 h window rolls over. Headers, new blocks, votes, timeouts and transactions are never limited. 0: no budget.",
        "bitcoin core -maxuploadtarget",
    ),
    f(
        "p2p.asmap",
        P,
        "unset",
        "/d/ip_asn.map",
        "Bitcoin Core asmap file (IP prefix to autonomous-system number). With it, --p2p.inbound-per-prefix counts ordinary inbound peers per ASN, so one hosting provider cannot fill the inbound slots; an address the map does not cover keeps its /24 or /48 prefix. admin_peers then shows network.asn. Getting, building and refreshing the file: docs/ops/asmap.md.",
        "bitcoin core -asmap",
    ),
    f(
        "p2p.proxy",
        Some("<ip:port>"),
        "unset",
        "127.0.0.1:9050",
        "SOCKS5 proxy (no authentication) for outbound peer dials, for example Tor. The proxy gets the peer's IP and port; no name is resolved through it. Inbound connections and UDP discovery do not use it.",
        "bitcoin core -proxy",
    ),
    f(
        "p2p.onlynet",
        Some("<net>"),
        "any",
        "proxy",
        "Networks this node dials: ipv4, ipv6, or proxy. proxy needs --p2p.proxy, sends every dial through it and turns UDP discovery, the built-in boot nodes and the default DNS tree off; use static peers or an explicit --discovery.dns list (DNS lookups do not go through the proxy).",
        "bitcoin core -onlynet",
    ),
    f(
        "p2p.inbound-per-prefix",
        N,
        "5",
        "2",
        "Ordinary inbound peers one public network prefix (IPv4 /24, IPv6 /48) may hold; a further inbound peer from it is refused with TooManyPeers. Trusted and static peers, outbound peers and LAN addresses are not counted. 0: no cap.",
        "xone",
    ),
    f(
        "p2p.outbound-per-group",
        N,
        "0",
        "2",
        "Ordinary peers this node dials in one group: the autonomous system with --p2p.asmap, else the IPv4 /24 or IPv6 /48. Discovery skips a candidate whose group is full, and a dial that would go over the cap is closed with TooManyPeers. Static and trusted peers, inbound peers and LAN addresses are not counted. 0 (the default): no cap. See docs/ops/asmap.md.",
        "bitcoin core outbound netgroup diversity",
    ),
    f(
        "netrestrict",
        S,
        "unset",
        "10.0.0.0/8,fd00::/8",
        "Restricts network communication to the given IP networks (CIDR masks): discovery drops packets and neighbours from other networks, and connections to or from them are refused, static and trusted peers included.",
        "flags.go:1015",
    ),
    f(
        "peers.file",
        P,
        "<datadir>/peers.json",
        "/d/peers.json",
        "Persistent peer table: outbound peers with a completed handshake, dialled again at start (at most 1,000, kept 7 days, written every 5 minutes and at stop).",
        "reth --peers-file ; xone",
    ),
    f(
        "p2p.nodrop",
        B,
        "false",
        "true",
        "Never disconnect a random peer to make room when slots are full. By default Ethereum-rules networks drop one random peer every 3 to 7 minutes (not trusted, not static, older than 10 minutes, not the 10% that delivered the most included transactions); XDC networks never do. Config: [p2p] no_drop.",
        "geth eth/dropper.go ; xone",
    ),
    f(
        "peers.nopersist",
        B,
        "false",
        "true",
        "Neither read nor write the persistent peer table.",
        "reth --no-persist-peers ; xone",
    ),
    f(
        "permissions.nodes",
        P,
        "",
        "/d/allowed-nodes.json",
        "Node allowlist: a JSON array of enode URLs. When set, any other node is refused in and out, and every static and trusted node must be listed.",
        "besu --permissions-nodes-config-file ; xone",
    ),
    f(
        "builder.disallow",
        P,
        "unset",
        "/d/disallow.json",
        "Builder-submission disallow list: a JSON array of 0x addresses, read once at start (a malformed file is refused). flashbots_validateBuilderSubmissionV3 to V5 then refuse a block whose fee recipient, transaction sender or transaction recipient is listed, with `block accesses blacklisted address: <address>`.",
        "reth --builder.disallow",
    ),
    f(
        "permissions.accounts",
        P,
        "",
        "/d/permissions_config.toml",
        "Account allowlist: a TOML file with accounts-allowlist = [\"0x...\"] (Besu's format; a missing file starts empty). When set, the pool admits transactions only from listed senders; XDPoS signing and randomize transactions are exempt and block import is unchanged. The perm namespace edits the file.",
        "besu --permissions-accounts-config-file ; xone",
    ),
    f(
        "nat",
        S,
        "any",
        "extip:1.2.3.4",
        "Advertised address: any (default; UPnP, then NAT-PMP, then the IP 3+ discovery peers report), none (the listen address), extip:<IP>, upnp, pmp or pmp:<gateway>.",
        "flags.go:991 ; geth,xone",
    ),
    f(
        "bootnodes",
        L,
        "built-in for the profile",
        "enode://a@1.2.3.4:1",
        "Comma-separated enode:// or enr: records for discovery bootstrap. An enr: record seeds discv5 (which then starts by itself) and is dialled at its TCP address.",
        "flags.go:975 ; geth,xone",
    ),
    f(
        "discovery.dns",
        L,
        "ethdisco tree under --chain, else unset",
        "enrtree://AM5FCVJI...@nodes.example.org",
        "Comma-separated EIP-1459 enrtree URLs, or none to turn DNS discovery off. Under --chain mainnet|sepolia|hoodi the default is the geth all.<network>.ethdisco.net tree; XDC networks stay opt-in. Signed DNS discovery; verified records are dialled through the existing netrestrict, trust, capacity and handshake rules. Does not change discv4 packet types (XDC uses type 5 for ping).",
        "xone",
    ),
    f(
        "eth.requiredblocks",
        L,
        "built-in for the profile (Apothem: 83665617)",
        "83665617=0x2432ce6433608954ef6eaf2feba8f9a2fe90f5a913401eb07d5fa2f1bb499c3f",
        "Comma-separated `<number>=<0x hash>` entries. A peer that serves another hash at one of these heights is disconnected (reason 0x03) within 15 seconds of the handshake, and a header chain through another hash is refused before import or pivot choice. A peer that has not reached the height is kept. An entry replaces the built-in one at the same height. Apothem has one built-in entry, the first canonical block after the September 2026 reset; stale v2.8.2 peers still serve the abandoned branch. dumpconfig prints the merged list.",
        "flags.go:2265 (apothemResetBlockNum) ; geth,xone",
    ),
    f(
        "identity",
        S,
        "unset",
        "n1",
        "Node name shown to peers and ethstats.",
        "flags.go:199 ; geth",
    ),
    f(
        "http",
        B,
        "false",
        "true",
        "Enable the HTTP-RPC server.",
        "flags.go:829 ; geth,xone",
    ),
    f(
        "graphql",
        B,
        "false",
        "true",
        "Serve EIP-1767 GraphQL at /graphql on the HTTP listener (CORS and vhosts follow --http). Implies HTTP if it is off.",
        "flags.go:897 ; geth,xone",
    ),
    f(
        "exec.parallel",
        B,
        "false",
        "true",
        "Opt in to deterministic parallel transaction execution with serial fallback. Serial execution stays the default and the correctness oracle. Special transactions, TRC21 fees and traces stay on the serial path. An Amsterdam block runs in parallel only with the verified block access list from newPayload, each transaction on the state the list gives before it and checked against the list; otherwise it runs serially.",
        "xone",
    ),
    f(
        "vmtrace",
        Some("<name>"),
        "unset",
        "supply",
        "Built-in live tracer run on every block this node executes. supply writes one JSON line per block: minted, destroyed, net delta, coinbase delta, base fee total and accounts changed, from raw balance deltas (XDPoS rewards show in the epoch-switch block). Records go through a bounded queue and are dropped and counted when the writer falls behind; import never waits. firehose prints FIRE INIT 3.0 and one FIRE BLOCK line per canonical block (base64 sf.ethereum.type.v2.Block: calls, logs, and the state changes of each transaction on its root call) to stdout for a StreamingFast Firehose reader; it executes each block again on a background thread. An unknown name stops start.",
        "geth --vmtrace",
    ),
    f(
        "vmtrace.jsonconfig",
        Some("<json>"),
        "unset",
        "{\"path\":\"/d/supply.jsonl\",\"maxSize\":268435456}",
        "JSON config of --vmtrace. supply: path (default <datadir>/xone/supply.jsonl) and maxSize in bytes (default 256 MiB); at maxSize the file moves to <path>.1. firehose: path writes the lines to that file instead of stdout.",
        "geth --vmtrace.jsonconfig",
    ),
    f(
        "debug.rpc-consensus-url",
        Some("<url>"),
        "unset",
        "http://127.0.0.1:8545",
        "Testing and debugging only: follow the head of this trusted RPC endpoint without a consensus client. Every 2 s the node reads upstream latest, safe and finalized, fetches missing blocks with debug_getRawBlock (the upstream must serve the debug namespace) and sends them to its own authrpc (reth_newPayload, reth_forkchoiceUpdated) with the JWT secret. The node still executes and checks every block; the choice of head is trusted. Reorgs up to 64 blocks. Ethereum-rules chains only; refused on XDC chains and with --mine.",
        "reth --debug.rpc-consensus-url",
    ),
    f(
        "snapshot.interval",
        N,
        "0",
        "900",
        "Write an anchored snapshot every this many blocks, at the latest block with a proof (the committed epoch switch on V2). The export holds no chain lock: disk state is read through one MDBX read transaction, and memory state has the anchor's rows copied under a short lock (memory for one copy of the state). Files are xone-<chain>-<block>.snap with a .snap.json manifest (block, hash, state root, bytes, sha256). 0: off.",
        "erigon --snapshots; nethermind snapshot",
    ),
    f(
        "snapshot.dir",
        P,
        "<datadir>/xone/snapshots",
        "/snap",
        "Directory for --snapshot.interval snapshots.",
        "xone",
    ),
    f(
        "snapshot.keep",
        N,
        "2",
        "3",
        "Scheduled snapshots to keep; after each new one the oldest files of this chain beyond the count are deleted (other files in the directory are never touched). At least 1.",
        "xone",
    ),
    f(
        "snapshot.background-verify",
        B,
        "false",
        "true",
        "After a snapshot bootstrap, replay history from genesis in the background on a separate store (<datadir>/xone/verify, disk state, as large as the state at the anchor) and check that it reaches the anchor's hash and state root. Blocks come from this node's own history only; when a block below the anchor is missing (the snapshot carries only a window) the pass stops with xone_snapshot_verified -2. A mismatch logs an ERROR, sets -1 and fails /readyz (snapshot_verify_failed); the node keeps running. Pauses while the node catches up; resumes after a restart.",
        "bitcoin core assumeutxo background validation",
    ),
    f(
        "db.autocompact",
        B,
        "false",
        "true",
        "Compact chain.mdbx automatically at the next start after prune or finalization, only when the minimum interval has passed. The live database is never replaced while it is open. The foreground command is xone db compact.",
        "xone",
    ),
    f(
        "prune.trigger.free-space",
        S,
        "0",
        "50G",
        "Run one bounded prune when free space on the datadir volume falls below this size (a plain number is GiB; 0 is off). The prune keeps every block the history and state windows keep, the floors of the scheduled prune; it never runs on an --gcmode archive node.",
        "xone",
    ),
    f(
        "prune.trigger.cooldown",
        S,
        "1h",
        "1h",
        "Minimum interval between two prunes started by --prune.trigger.free-space (seconds or a duration such as 1h).",
        "xone",
    ),
    f(
        "db.autocompact.interval",
        S,
        "24h",
        "24h",
        "Minimum interval between automatic compactions (seconds or a duration such as 24h).",
        "xone",
    ),
    f(
        "rpc.state-service",
        S,
        "",
        "127.0.0.1:8555",
        "Listen address (host:port) or Unix socket path of the authenticated read-only pinned state service for a separate RPC worker. Empty disables it. The node remains the only chain writer.",
        "xone",
    ),
    f(
        "rpc.state-token",
        S,
        "",
        "<token>",
        "Shared token required by every client of --rpc.state-service. When the service is enabled and this flag is empty, a token is written to <datadir>/rpc-state.token with mode 0600.",
        "xone",
    ),
    f(
        "http.addr",
        S,
        "localhost",
        "0.0.0.0",
        "HTTP-RPC listen address.",
        "flags.go:834 ; geth,xone",
    ),
    f(
        "http.port",
        N,
        "8545",
        "8546",
        "HTTP-RPC listen port.",
        "flags.go:840 ; geth,xone",
    ),
    f(
        "http.api",
        L,
        "eth,net,web3",
        "eth,XDPoS",
        "APIs offered over HTTP-RPC.",
        "flags.go:858 ; geth,xone",
    ),
    f(
        "http.corsdomain",
        L,
        "none",
        "*",
        "Allowed CORS origins for HTTP-RPC.",
        "flags.go:846 ; geth",
    ),
    f(
        "http.vhosts",
        L,
        "localhost",
        "*",
        "Allowed virtual hosts for HTTP-RPC.",
        "flags.go:852 ; geth,xone",
    ),
    f(
        "http.tls.cert",
        P,
        "unset",
        "/d/rpc.crt",
        "PEM certificate for native TLS on the HTTP-RPC listener. Requires --http.tls.key. An invalid certificate or key refuses start; secret material is not logged.",
        "xone",
    ),
    f(
        "http.tls.key",
        P,
        "unset",
        "/d/rpc.key",
        "PEM private key for --http.tls.cert.",
        "xone",
    ),
    f(
        "http.tls.clientca",
        P,
        "unset",
        "/d/clients.pem",
        "PEM CA file: HTTP-RPC clients must present a certificate issued by this CA.",
        "xone",
    ),
    f(
        "ws",
        B,
        "false",
        "true",
        "Enable the WebSocket-RPC server.",
        "flags.go:887 ; geth",
    ),
    f(
        "ws.addr",
        S,
        "localhost",
        "0.0.0.0",
        "WebSocket-RPC listen address.",
        "flags.go:892 ; geth",
    ),
    f(
        "ws.port",
        N,
        "8546",
        "8547",
        "WebSocket-RPC listen port. When this address and port equal --http.addr and --http.port, HTTP and WebSocket share one listener with separate namespace, origin, authentication and connection budgets.",
        "flags.go:898 ; geth",
    ),
    f(
        "ws.api",
        L,
        "eth,net,web3",
        "eth",
        "APIs offered over WebSocket-RPC.",
        "flags.go:904 ; geth",
    ),
    f(
        "ws.origins",
        L,
        "none",
        "*",
        "Allowed origins for WebSocket-RPC.",
        "flags.go:910 ; geth",
    ),
    f(
        "ws.tls.cert",
        P,
        "unset",
        "/d/rpc.crt",
        "PEM certificate for native TLS on the WebSocket-RPC listener. Requires --ws.tls.key. An invalid certificate or key refuses start; secret material is not logged.",
        "xone",
    ),
    f(
        "ws.tls.key",
        P,
        "unset",
        "/d/rpc.key",
        "PEM private key for --ws.tls.cert.",
        "xone",
    ),
    f(
        "ws.tls.clientca",
        P,
        "unset",
        "/d/clients.pem",
        "PEM CA file: WebSocket-RPC clients must present a certificate issued by this CA.",
        "xone",
    ),
    f(
        "http.rpcprefix",
        S,
        "unset (every path)",
        "/rpc",
        "HTTP path prefix on which JSON-RPC is served; another path gets 404. Must start with /.",
        "flags.go:864 ; geth",
    ),
    f(
        "ws.rpcprefix",
        S,
        "unset (every path)",
        "/ws",
        "HTTP path prefix the WebSocket-RPC upgrade must use; another path gets 404. Must start with /.",
        "flags.go:916 ; geth",
    ),
    f(
        "ws.compression",
        B,
        "false",
        "",
        "Negotiate RFC 7692 permessage-deflate compression on WebSocket-RPC frames above 1 KiB.",
        "cmd/utils/flags.go ; erigon",
    ),
    f(
        "rpc.jwtsecret",
        P,
        "unset",
        "/d/rpc-jwt.hex",
        "JWT secret file (32 bytes hex): HTTP and WebSocket RPC then require an HS256 bearer token. IPC is not affected. On Unix the file must be mode 0600 or 0400; a group- or world-readable or writable file is refused (run chmod 600 on it).",
        "reth --rpc.jwtsecret; geth node/jwt_handler.go",
    ),
    f(
        "rpc.historical",
        Some("<url>"),
        "unset",
        "https://archive.example.org",
        "Archive JSON-RPC endpoint (https, or http on a loopback host) for reads below this node's history or state floor: block, transaction, receipt, log, state and trace reads that the node refuses as missing history are forwarded, and the answer is passed through. Writes and admin calls are never forwarded. At most 8 at a time, 10 s timeout.",
        "xone; op-geth --rollup.historicalrpc",
    ),
    f(
        "rpc.txforward",
        Some("<url>"),
        "unset",
        "https://relay.example.org",
        "Trusted JSON-RPC endpoint (https, or http on a loopback host) for transactions: each eth_sendRawTransaction that the local pool accepts is also sent there, and the upstream hash or error is returned. A transaction the node refuses is not forwarded. 3 attempts, 10 s timeout each, at most 8 at a time.",
        "op-geth --rollup.sequencerhttp; nitro --execution.forwarding-target",
    ),
    f(
        "rpc.txforward.local",
        B,
        "true",
        "false",
        "With --rpc.txforward: also add each forwarded transaction to the local pool, so this node gossips it too. false is forward-only: the node runs every pool admission check, forwards the transaction and keeps nothing; eth_sendRawTransactionSync is then refused. Needs --rpc.txforward.",
        "op-geth --rollup.sequencerhttp (forward-only)",
    ),
    f(
        "rpc.acl",
        P,
        "unset",
        "/d/rpc-acl.json",
        "JSON map of JWT sub to allowed RPC method patterns (*, eth_*, or exact). When set, HTTP and WebSocket callers need a JWT whose sub is in the map.",
        "xone",
    ),
    f(
        "authrpc.addr",
        S,
        "localhost",
        "127.0.0.1",
        "Authenticated RPC listen address.",
        "flags.go:761",
    ),
    f(
        "authrpc.port",
        N,
        "8551",
        "8552",
        "Authenticated RPC listen port: HTTP and WebSocket on the one port, both behind the JWT.",
        "flags.go:767 ; geth,xone",
    ),
    f(
        "authrpc.vhosts",
        L,
        "localhost",
        "*",
        "Allowed virtual hosts for authenticated RPC.",
        "flags.go:773",
    ),
    f(
        "authrpc.jwtsecret",
        P,
        "unset",
        "/d/jwt.hex",
        "Path of the JWT secret file for authenticated RPC. On Unix the file must be mode 0600 or 0400; a group- or world-readable or writable file is refused (run chmod 600 on it). When the node creates a missing authrpc secret, it writes mode 0600.",
        "flags.go:779",
    ),
    f(
        "authrpc.ipc",
        B,
        "false",
        "true",
        "Also serve the Engine API (engine_*, eth_*) on a Unix socket. No JWT: access is the socket file mode 0600, as reth --auth-ipc, so the consensus client must run as the node's user (or root); do not widen the socket mode. Ethereum networks only (--chain). Off by default.",
        "reth --auth-ipc",
    ),
    f(
        "authrpc.ipcpath",
        P,
        "<datadir>/engine.ipc",
        "/run/xone/engine.ipc",
        "Engine API IPC socket path. Refused when equal to the regular IPC path. Its directory must be writable only by the node's user: in a shared writable directory another user could replace the socket (the node warns at start).",
        "reth --auth-ipc.path",
    ),
    f(
        "ipcdisable",
        B,
        "false",
        "true",
        "Disable the IPC server.",
        "flags.go:819",
    ),
    f(
        "ipcpath",
        P,
        "<datadir>/xone.ipc",
        "/d/x.ipc",
        "IPC socket path.",
        "flags.go:824",
    ),
    f(
        "ipc.api",
        L,
        "eth,net,web3,txpool,admin,debug,XDPoS,perm,miner",
        "eth,debug,trace,ots",
        "APIs offered over IPC; replaces the default list. An unknown namespace is a startup error.",
        "nethermind JsonRpc.IpcEnabledModules; xone",
    ),
    f(
        "pidfile",
        P,
        "unset",
        "/run/xone.pid",
        "Write the process id to this file at start and remove it on a clean stop. A leftover file after a crash is left for diagnosis. Refuses a symbolic link or a file owned by a still-running process.",
        "xone",
    ),
    f(
        "mine",
        B,
        "false",
        "true",
        "Enable block production (deprecated spelling kept for XDC tooling).",
        "flags_legacy.go:125",
    ),
    f(
        "mine.shadow",
        B,
        "false",
        "true",
        "Shadow signing, on any network including XDC mainnet: build and sign each turn's block and vote with the configured key, but never import, broadcast or write them to the real safety record (a separate record lives in <datadir>/xone/safety-shadow). Counts of on-time builds, header validity and transaction overlap with the canonical block are exported as xone_mine_shadow_total{event}. Needs --keystore and --password or --signer.remote. Refused together with --mine.",
        "xone",
    ),
    f(
        "miner.etherbase",
        S,
        "unset",
        "0xaa",
        "Address that receives block rewards.",
        "flags_legacy.go:119",
    ),
    f(
        "unlock",
        L,
        "none",
        "0xaa",
        "Accounts to unlock, comma-separated.",
        "flags_legacy.go:144",
    ),
    f(
        "password",
        P,
        "unset",
        "/d/pw",
        "File with the account password (mode 0600); the password is never a flag. Read only with --mine; without it the node warns that the file is unused.",
        "flags.go:672",
    ),
    f(
        "keystore",
        P,
        "unset",
        "/d/ks.json",
        "Keystore file of the validator key. Block production (--mine) needs it with --password, and is refused on chain id 50 in this build (--mine.shadow is allowed). Without --mine the key is not loaded and the node warns.",
        "flags.go:124 ; xone",
    ),
    f(
        "signer.remote",
        S,
        "unset",
        "http://127.0.0.1:9000/v1/sign",
        "URL of a remote signer. --mine uses this instead of --keystore and --password. The request is a versioned XDC envelope (algorithm, domain, digest, fencing token). Accepts http://, https:// or unix:/abs/path (a local socket). Non-loopback URLs must be https:// unless --signer.allow-http is set (that flag is refused on public mainnets). A request is retried only on a connect failure or HTTP 429/503; a timeout after the request is sent is not retried.",
        "xone",
    ),
    f(
        "signer.address",
        S,
        "unset",
        "0x0000000000000000000000000000000000000001",
        "Validator address the remote signer must hold. Required with --signer.remote. The signature is recovered and must match this address.",
        "xone",
    ),
    f(
        "signer.timeout",
        N,
        "2000",
        "2000",
        "Remote-signer request deadline in milliseconds (default 2000).",
        "xone",
    ),
    f(
        "signer.retries",
        N,
        "2",
        "2",
        "Extra remote-signer attempts after the first, used only for a connect failure or HTTP 429/503 (default 2).",
        "xone",
    ),
    f(
        "signer.tls-ca",
        P,
        "unset",
        "/d/ca.pem",
        "PEM file of CA certificates trusted for an https:// remote signer. When this flag is set, only this file is trusted (the public webpki roots are not loaded). When it is unset, the public roots are used.",
        "xone",
    ),
    f(
        "signer.tls-cert",
        P,
        "unset",
        "/d/client.pem",
        "PEM file of the client certificate presented to the remote signer (mutual TLS). Requires --signer.tls-key.",
        "xone",
    ),
    f(
        "signer.tls-key",
        P,
        "unset",
        "/d/client.key",
        "PEM file of the client key for --signer.tls-cert. Use an unencrypted key with file mode 0600. Encrypted PKCS#8 is refused in this build.",
        "xone",
    ),
    f(
        "signer.tls-key-password",
        P,
        "unset",
        "/d/key.pass",
        "File whose first line is the password for --signer.tls-key. The password is never a flag, a config value, or a log line.",
        "xone",
    ),
    f(
        "signer.token-file",
        P,
        "unset",
        "/d/signer.token",
        "File (mode 0600) whose first line is a bearer token, at least 32 bytes, sent as Authorization: Bearer on every request to --signer.remote. The reference custody service requires one on TCP. The token is never a flag, a config value, or a log line.",
        "xone",
    ),
    f(
        "signer.allow-http",
        B,
        "false",
        "true",
        "Development-only: allow a plaintext http:// remote signer on a non-loopback host. Signing requests then travel unencrypted. Loopback http:// is already allowed and does not need this flag. Refused on public mainnets (XDC chain id 50 and Ethereum chain id 1).",
        "xone",
    ),
    f(
        "miner.quietwindow",
        N,
        "the network's",
        "300",
        "ADR-010 signer quiet window in seconds (`ChainSpec::quiet_window`: 120 on mainnet, Apothem and net2040, 20 on the devnets). Only a larger value is accepted.",
        "xone",
    ),
    f(
        "miner.handover",
        N,
        "off",
        "0",
        "ADR-010 planned key handover: the first signing wait in seconds, below the quiet window and down to 0. Prints a warning. A signature of our key seen from another peer still closes the fence for the full quiet window. Stop the old signer first.",
        "xone",
    ),
    f(
        "miner.gaslimit",
        N,
        "60000000",
        "84000000",
        "Gas ceiling of the producer (geth Config.GasCeil). On a chain with the DynamicGasLimitBlock row: below the row the block gas limit is this value itself; from the row it steps toward it by at most parent/1024 - 1 a block. On a chain without the row (mainnet) the flag is not read: the 420000000 plateau rule sets the limit. The range 5000 to 420000000 is an xone check; geth accepts any value.",
        "flags.go:630 ; geth",
    ),
    f(
        "miner.gasfloor",
        N,
        "unset",
        "50000000",
        "Gas-floor target of the producer. On a chain with the DynamicGasLimitBlock row: from the row the block gas limit steps toward this value by at most parent/1024 - 1 a block; below the row the ceiling is still the limit. Must not exceed --miner.gaslimit (default 60000000). On a chain without the row (mainnet) the flag is not read. The range 5000 to 420000000 is an xone check.",
        "xone",
    ),
    f(
        "builder.extradata",
        S,
        "xone/v<version>/<os> under --chain, else empty",
        "my-validator",
        "extraData of the Engine API payloads this node builds for a consensus client (Ethereum rules), at most 32 bytes. geth --miner.extradata. Pass an empty value for empty extraData.",
        "xone",
    ),
    f(
        "ethstats",
        S,
        "unset",
        "n:s@h:443",
        "Stats server as name:secret@host:port.",
        "flags.go:786 ; geth,xone",
    ),
    f(
        "ethstats.allow-plaintext",
        B,
        "false",
        "true",
        "Accept a plaintext ws:// stats server (private devnets only); without it only wss:// is used. A warning is printed when it is on.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "verbosity",
        N,
        "3",
        "4",
        "Log level: 0 silent, 1 error, 2 warn, 3 info, 4 debug, 5 detail.",
        "internal/debug/flags.go:42",
    ),
    f(
        "log.format",
        Some("text|json"),
        "text",
        "json",
        "Log line format. json writes one object per line (t, lvl, target, msg, then the fields); the byte budgets and redaction are the same as text.",
        "internal/debug/flags.go:59",
    ),
    f(
        "log.file",
        S,
        "unset",
        "/var/log/xone/xone.log",
        "Write logs to this file instead of stdout. The file is rotated by size, kept with 0600 permissions, and may be gzipped when --log.file.compress is set.",
        "xone",
    ),
    f(
        "log.file.max-size",
        Some("<bytes>"),
        "64MB",
        "128MB",
        "Rotate the log file when it exceeds this size (bytes, or KB/MB/GB/TB).",
        "xone",
    ),
    f(
        "log.file.max-files",
        N,
        "8",
        "4",
        "Number of log files to keep, including the current file.",
        "xone",
    ),
    f(
        "log.file.compress",
        B,
        "false",
        "true",
        "Gzip retired log files as <path>.N.gz.",
        "xone",
    ),
    f(
        "log.journald",
        B,
        "false",
        "true",
        "Also write log records to the systemd journal, with their level and fields. Without a journal socket the node warns once and keeps its other sinks.",
        "reth --log.journald ; xone",
    ),
    f(
        "log.journald.filter",
        S,
        "warn",
        "info,xone_rpc=debug",
        "Records sent to the journal: a level, then target=level entries. Only with --log.journald.",
        "reth --log.journald.filter ; xone",
    ),
    f(
        "log.stdout.verbosity",
        N,
        "0",
        "3",
        "With --log.file, also log to stdout at this level (0 off); --verbosity and --log.vmodule then filter the file only.",
        "reth --log.stdout.filter ; xone",
    ),
    f(
        "log.stdout.vmodule",
        S,
        "",
        "xone_sync=4",
        "Per-module levels of the stdout sink beside --log.file, as --log.vmodule.",
        "reth --log.stdout.filter ; xone",
    ),
    Flag {
        aliases: &[],
        deprecated: &["vmodule"],
        ..f(
            "log.vmodule",
            S,
            "unset",
            "xone_net=4,xone_sync::snap=5",
            "Per-target verbosity as target=level pairs; a target is a crate or module path (xone_net, xone_sync::snap), longest match wins. geth matches file patterns instead.",
            "internal/debug/flags.go:47",
        )
    },
    f(
        "debug.logslowblock",
        Some("<duration>"),
        "-1ns",
        "1s",
        "Log one warn record whose message is a JSON line with per-phase timings (verify, senders, execution, commit, history, total), in the --log.format of the node, for each imported block that took at least this long; 0 logs every block, a negative value is off.",
        "flags.go:795",
    ),
    f(
        "tracing.otlp",
        S,
        "",
        "http://127.0.0.1:4318",
        "OTLP/HTTP collector for traces (http:// or https://, no credentials in the URL). Off when empty. Closed spans are queued; a full queue increments xone_otlp_spans_dropped_total and never blocks the node.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "logs.otlp",
        Some("<url>"),
        "unset",
        "http://127.0.0.1:4318",
        "OTLP/HTTP collector for log records (http:// or https://, no credentials in the URL; default path /v1/logs). Off when empty. A record logged inside a trace span carries the span's trace and span id. Records share the --tracing.otlp.queue bound; a full queue increments xone_otlp_logs_dropped_total and never blocks the node.",
        "reth --logs-otlp (crates/node/core/src/args/trace.rs)",
    ),
    f(
        "logs.otlp.filter",
        Some("<directive>"),
        "info",
        "warn,xone_rpc=debug",
        "The log records --logs.otlp exports: a default level, then target=level entries. Independent of --verbosity and --vmodule.",
        "reth --logs-otlp.filter (crates/node/core/src/args/trace.rs)",
    ),
    f(
        "tracing.otlp.queue",
        Some("<n>"),
        "1024",
        "2048",
        "Bounded OTLP export queue. A full queue drops the span and increments xone_otlp_spans_dropped_total.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "override.genesis",
        P,
        "unset",
        "/g.json",
        "Genesis file; the datadir is initialised from it on first start.",
        "flags.go:294 ; xone",
    ),
    f(
        "chainspec",
        P,
        "unset",
        "/forks.json",
        "Fork table of a private chain (one network, the format of generated/forks.json), or a Nethermind engine.XDPoSSubnet chainspec; refused for chain ids 50 and 51.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "shadow-replay",
        P,
        "unset",
        "/candidate.json",
        "Run each new block a second time under this candidate fork table or genesis (the datadir's chain id) and count what it would change, as xone_shadow_findings_total{kind}. Nothing is written; the replay stops if the shipped rules do not reproduce a block. See docs/ops/shadow-replay.md.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "shadow-replay.expect",
        P,
        "unset",
        "/expect.toml",
        "Expectation rules ([[rule]] TOML) naming the differences the candidate is meant to make; a matching finding counts in xone_shadow_expected_total instead. Requires --shadow-replay.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "chainspec.update",
        B,
        "false",
        "true",
        "Record a changed consensus schedule (fork rows, XDPoS parameters) whose changes all lie ahead of the datadir's head. Without it such a change is refused at start; a change at a rule the chain already applies is always refused.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "xdcmainnet",
        B,
        "false",
        "true",
        "XDC mainnet profile (chain 50).",
        "flags.go:166",
    ),
    f(
        "apothem",
        B,
        "false",
        "true",
        "XDC Apothem profile (chain 51).",
        "flags.go:171",
    ),
    f(
        "xdcdevnet",
        B,
        "false",
        "true",
        "XDC devnet profile (chain 5551).",
        "flags.go:176",
    ),
    f(
        "net2040",
        B,
        "false",
        "true",
        "XDC net2040 end-to-end devnet profile (chain 2040).",
        "chainspec genesis/net2040.json ; xone",
    ),
    f(
        "network",
        S,
        "unset",
        "net2040",
        "Built-in XDC network by name: mainnet, apothem, devnet or net2040; same as the profile flags. `--network mainnet` is XDC chain 50, not Ethereum.",
        "xone",
    ),
    f(
        "chain",
        S,
        "unset",
        "hoodi",
        "Built-in Ethereum network: mainnet, sepolia or hoodi; or ephemery, which also needs --override.genesis <file> with the released Ephemery genesis.json of the current iteration (refused when expired or from another iteration) and --bootnodes from the release; wipe the datadir at each reset. Distinct from --network (XDC). A consensus client drives the node over the Engine API. Mutually exclusive with XDC profile flags.",
        "the Ethereum follow issue; geth --mainnet/--sepolia/--hoodi",
    ),
    f(
        "config",
        P,
        "unset",
        "",
        "TOML config file; flags override it. Not a config key.",
        "cmd/geth/config.go:65",
    ),
    f(
        "metrics",
        B,
        "false",
        "true",
        "Enable the metrics endpoint.",
        "flags.go:1074",
    ),
    f(
        "metrics.addr",
        S,
        "127.0.0.1",
        "0.0.0.0",
        "Metrics listen address.",
        "flags.go:1083",
    ),
    f(
        "metrics.port",
        N,
        "6060",
        "6061",
        "Metrics listen port.",
        "flags.go:1088",
    ),
    f(
        "metrics.compat",
        S,
        "unset",
        "geth,besu",
        "Also serve the metric names other clients' dashboards read, from the same values: geth (chain_head_block, chain_head_header, chain_head_receipt, p2p_peers, txpool_pending, txpool_queued) and besu (ethereum_blockchain_height, ethereum_peer_count). Off by default.",
        "xone",
    ),
    f(
        "metrics.categories",
        S,
        "all",
        "p2p,rpc",
        "Serve only these metric categories: chain, sync, p2p, txpool, rpc, db, system. An unknown name is refused at start. Default all.",
        "xone",
    ),
    f(
        "metrics.readyz.maxheadage",
        N,
        "180",
        "300",
        "Seconds after which /readyz reports stale_head. Default 180, above one XDPoS v2 timeoutPeriod (60 s) plus minePeriod, so one timeout round does not mark every node not ready.",
        "not in geth-XDC at the pin",
    ),
    f(
        "dev",
        B,
        "false",
        "true",
        "Developer chain: chain id 1337 with one validator whose key is made in memory at start and never written, sealing alone, and a funded developer account (the public test key of the test-junk mnemonic, printed at start). Implies --mine, --http and --nodiscover; the datadir is a new temp dir unless --datadir names an empty one. Refused with a network flag, --networkid, --override.genesis, --chainspec, --keystore or --password. V1 until block 2700, then V2. --dev.fork pins a remote block for RPC reads and eth_call.",
        "flags.go:500 ; xone",
    ),
    f(
        "dev.fork",
        S,
        "unset",
        "https://erpc.apothem.network",
        "JSON-RPC URL of a node whose state is forked into this isolated --dev chain at --dev.fork-block. The pin is written to <datadir>/dev/fork.json and reused on restart so latest does not move. Only read methods are sent to the source; transactions stay on the local node. Refused without --dev. Credentials in the URL are refused.",
        "xone",
    ),
    f(
        "dev.fork-block",
        Some("latest|<number>"),
        "latest",
        "0x64",
        "Remote block pinned by --dev.fork: latest (default), finalized, earliest, or a quantity. Resolved once and stored; a later start with latest keeps the same block.",
        "xone",
    ),
    f(
        "dev.fork-tx",
        Some("<hash>"),
        "unset",
        "0xabababababababababababababababababababababababababababababababab",
        "Fork at a transaction: pin the parent of its block, then at start run the block's earlier transactions on the pinned state with the source chain's XDC (or Ethereum) rules and the block's own environment. Each receipt (status, gas, logs) is compared with the source; the first difference stops the start. RPC reads and eth_call then see the state just before the transaction. Block-end rewards and withdrawals are not applied. Conflicts with --dev.fork-block; stored in dev/fork.json.",
        "anvil --fork-transaction-hash",
    ),
    f(
        "dev.fork-tx-after",
        None,
        "false",
        "true",
        "With --dev.fork-tx, also run the transaction itself: the state is the one just after it.",
        "xone",
    ),
    f(
        "dev.fork-cache",
        Some("off|<dir>"),
        "$XDG_CACHE_HOME/xone",
        "off",
        "Proven-read cache of --dev.fork: <dir>/fork/<chain id>/<block hash>.json keeps the account, slot and code values already proven at the pin, so a restart or another dev datadir on the same pin sends no proof request for them. Bounded to 256 MiB; a file for another pin is ignored. Unset uses $XDG_CACHE_HOME/xone (else ~/.cache/xone); off keeps reads in memory only.",
        "xone",
    ),
    f(
        "dev.period",
        N,
        "2",
        "1",
        "Seconds between blocks of the --dev chain (1 to 60).",
        "flags.go:504",
    ),
    f(
        "dev.accounts",
        N,
        "1",
        "10",
        "Funded accounts of the --dev chain: the first n accounts of --dev.mnemonic at m/44'/60'/0'/0/i (1 to 1000). Refused without --dev.",
        "xone; Hardhat/Anvil accounts",
    ),
    f(
        "dev.mnemonic",
        S,
        "the public test-junk mnemonic",
        "\"test test ... junk\"",
        "BIP-39 mnemonic of the --dev funded accounts. The same mnemonic and count give the same addresses and genesis. Keys of a custom mnemonic are not printed; dumpconfig redacts it. Refused without --dev.",
        "xone",
    ),
    f(
        "dev.seed",
        S,
        "unset (random validator key)",
        "\"my-fixture\"",
        "Seed of the --dev validator key: the same seed gives the same validator address and genesis on every run (a test key: anyone with the seed has it). With --datadir on a dev datadir made with the same seed, period, accounts, balance and alloc, the chain resumes where it stopped (a copy of a stopped datadir is a saved fixture); a datadir made with other settings is refused before anything is written. Refused without --dev.",
        "xone",
    ),
    f(
        "dev.alloc",
        S,
        "unset (no fixture)",
        "fixture.json",
        "Fixture allocation for the --dev genesis: a JSON object of address -> {balance, nonce, code, storage}, as a geth genesis alloc. At most 4 MiB, 1000 accounts, 49152 code bytes and 10000 storage slots per account. Protocol contracts, validators and funded accounts cannot be replaced. The same fixture gives the same genesis hash; its keccak digest is printed and written to the connection file. Refused without --dev.",
        "xone; Anvil --init",
    ),
    f(
        "dev.connection-file",
        S,
        "unset (no file)",
        "/tmp/xone-dev.json",
        "Once the --dev node serves, write a JSON file (mode 0600) with the chain id, genesis hash, the bound RPC endpoints (real ports, :0 resolved) and the funded test accounts, keys only for the public test mnemonic. Removed when the node stops. Refused without --dev.",
        "xone; Anvil --config-out",
    ),
    f(
        "dev.order",
        S,
        "fees",
        "fifo",
        "Order of transactions in --dev blocks: fees (by tip, as on every network) or fifo (arrival order; each sender's nonce order kept, nothing invalid is mined). Refused without --dev.",
        "xone; Anvil --order",
    ),
    f(
        "dev.hardfork",
        Some("mainnet|apothem|istanbul|shanghai|cancun|prague|osaka"),
        "mainnet",
        "prague",
        "EVM rules of the --dev chain, active from the first block (Prague and Osaka: block 1); later forks are off. mainnet (default): the rules at the XDC mainnet head (cancun); apothem: those of Apothem (prague); or an EVM name. The XDPoS values do not change. A resume needs the same value. Refused without --dev.",
        "xone; Anvil --hardfork",
    ),
    f(
        "dev.balance",
        S,
        "1000000000000000000000000000 (1e9 XDC)",
        "0x3635c9adc5dea00000",
        "Wei per --dev funded account, decimal or 0x hex. Refused without --dev.",
        "xone",
    ),
    f(
        "dev.explorer",
        B,
        "false",
        "true",
        "Serve a loopback block explorer UI alongside a --dev node. A local transfer is shown with its receipt and logs. Restarting the explorer does not reset the chain. Unsupported Otterscan indexing methods are listed at /capabilities. Refused without --dev.",
        "xone",
    ),
    f(
        "dev.explorer.addr",
        S,
        "127.0.0.1",
        "127.0.0.1",
        "Explorer listen address. Loopback by default. Refused without --dev.",
        "xone",
    ),
    f(
        "dev.explorer.port",
        N,
        "3000",
        "3000",
        "Explorer listen port. Refused without --dev.",
        "xone",
    ),
    f(
        "metrics.push.url",
        S,
        "",
        "http://127.0.0.1:9091",
        "Push the /metrics page to this Prometheus Pushgateway (http:// only, no credentials in the URL). Off when empty.",
        "xone (reth/besu push gateway)",
    ),
    f(
        "metrics.push.job",
        S,
        "xone",
        "node-1",
        "Pushgateway job name.",
        "xone",
    ),
    f(
        "metrics.push.interval",
        N,
        "15",
        "30",
        "Seconds between metrics pushes.",
        "xone",
    ),
    f(
        "metrics.influxdb.endpoint",
        S,
        "",
        "http://127.0.0.1:8086",
        "Push metrics as InfluxDB line protocol to this HTTP endpoint (http:// only, no credentials in the URL). Off when empty. The password, if any, comes from --metrics.influxdb.password (a file).",
        "xone (geth --metrics.influxdb.endpoint)",
    ),
    f(
        "metrics.influxdb.database",
        S,
        "xone",
        "metrics",
        "InfluxDB database name.",
        "xone",
    ),
    f(
        "metrics.influxdb.username",
        S,
        "",
        "xone",
        "InfluxDB username. Off when empty.",
        "xone",
    ),
    f(
        "metrics.influxdb.password",
        P,
        "",
        "/run/xone/influx.pw",
        "File holding the InfluxDB password. The password itself is never a flag, a URL, or a dumpconfig value.",
        "xone",
    ),
    f(
        "metrics.influxdb.tags",
        S,
        "",
        "host=node1",
        "Extra InfluxDB tags, comma-separated k=v.",
        "xone",
    ),
    f(
        "metrics.influxdbv2",
        B,
        "false",
        "true",
        "Write to --metrics.influxdb.endpoint with the InfluxDB v2 API (/api/v2/write, token auth); needs --metrics.influxdb.token, --metrics.influxdb.organization and --metrics.influxdb.bucket. Config: [metrics_push] influx_v2.",
        "cmd/utils/flags.go MetricsEnableInfluxDBV2Flag (geth)",
    ),
    f(
        "metrics.influxdb.token",
        P,
        "",
        "/run/xone/influx.token",
        "File holding the InfluxDB v2 token. The token itself is never a flag, a URL, or a dumpconfig value.",
        "cmd/utils/flags.go MetricsInfluxDBTokenFlag (geth; a file here)",
    ),
    f(
        "metrics.influxdb.organization",
        S,
        "",
        "xdc",
        "InfluxDB v2 organization.",
        "cmd/utils/flags.go MetricsInfluxDBOrganizationFlag (geth)",
    ),
    f(
        "metrics.influxdb.bucket",
        S,
        "",
        "xone",
        "InfluxDB v2 bucket.",
        "cmd/utils/flags.go MetricsInfluxDBBucketFlag (geth)",
    ),
    f(
        "kafka.brokers",
        S,
        "",
        "127.0.0.1:9092",
        "Comma-separated Kafka host:port list for the chain-data exporter. Off when empty. Credentials and URL userinfo are refused. Import never waits on the broker.",
        "xone",
    ),
    f(
        "kafka.topic",
        S,
        "xone.chain",
        "blocks",
        "Kafka topic the chain-data exporter writes records to.",
        "xone",
    ),
    f(
        "kafka.checkpoint",
        P,
        "<datadir>/xone/kafka-checkpoint",
        "/d/xone/kafka-checkpoint",
        "File recording the last acknowledged Kafka export key so a restart is at-least-once.",
        "xone",
    ),
    f(
        "rpc.record",
        P,
        "",
        "/d/rpc-record",
        "Record every dispatched RPC request (method, params, transport, time) as JSONL in this directory, rotated at 64 MiB x 4 files. Never records headers, admin_*, personal_*, perm_* or signing calls. Off when empty.",
        "xone",
    ),
    f(
        "pprof",
        B,
        "false",
        "true",
        "Profiling listener: GET /debug/pprof/profile?seconds=N (1 to 300, default 30) samples every thread at 100 Hz and answers profile.proto for `go tool pprof`; one profile at a time. GET /debug/pprof/heap?seconds=N answers the in-use heap as profile.proto (jemalloc); the first request turns allocation sampling on and waits N s. Loopback by default; do not expose it. Requires a build with `--features profiling`; the default release binary refuses --pprof.",
        "internal/debug/flags.go:106",
    ),
    f(
        "pprof.addr",
        S,
        "127.0.0.1",
        "0.0.0.0",
        "Profiling listen address.",
        "internal/debug/flags.go:117",
    ),
    f(
        "pprof.port",
        N,
        "6060",
        "6062",
        "Profiling listen port.",
        "internal/debug/flags.go:111",
    ),
    f(
        "pprof.push.url",
        S,
        "unset",
        "http://127.0.0.1:4040",
        "Continuous profiling: push a CPU profile of every --pprof.push.interval, and the heap profile once heap sampling is on, to this Pyroscope-compatible server (POST <url>/ingest, format pprof, name xone{network,role,version}). The Authorization header value comes only from the XONE_PPROF_PUSH_AUTH environment variable. Requires a build with `--features profiling`.",
        "xone",
    ),
    f(
        "pprof.push.interval",
        N,
        "60",
        "30",
        "Seconds per pushed profile, 10 to 3600.",
        "xone",
    ),
    f(
        "mcp",
        B,
        "false",
        "true",
        "Read-only MCP diagnosis interface on loopback: tools can inspect head, blocks, balances (full wide precision), receipts, peers and sync, and cannot submit transactions or access signing keys. Off by default.",
        "xone",
    ),
    f(
        "mcp.addr",
        S,
        "127.0.0.1",
        "127.0.0.1",
        "MCP listen address. Loopback by default; do not expose it.",
        "xone",
    ),
    f(
        "mcp.port",
        N,
        "8755",
        "8755",
        "MCP listen port.",
        "xone",
    ),
    f(
        "ui",
        B,
        "false",
        "true",
        "Experimental. Serve a read-only node web page (head, peers, tx pool, gas, sync) on a separate listener. It forwards only an allowlist of read-only JSON-RPC methods to the node's own HTTP RPC, so --http must be on. It also shows a tail of the last 2000 log lines, kept in memory (none are kept without --ui); known secret shapes are masked on a best-effort basis, so do not rely on it to hide every secret. It answers only requests whose Host header is a loopback name or address (see --ui.vhosts). Off by default.",
        "xone",
    ),
    f(
        "ui.addr",
        S,
        "127.0.0.1",
        "127.0.0.1",
        "Node web page listen address. A non-loopback address is refused unless --ui.allow-remote is set.",
        "xone",
    ),
    f(
        "ui.port",
        N,
        "8756",
        "8756",
        "Node web page listen port.",
        "xone",
    ),
    f(
        "ui.allow-remote",
        B,
        "false",
        "true",
        "Allow --ui.addr to be a non-loopback address. The page has no login: any host that reaches it can read node status, the peer list (peer addresses and node ids) and the log tail. With it the page also answers a Host header that is an IP address or a name in --ui.vhosts.",
        "xone",
    ),
    f(
        "ui.vhosts",
        L,
        "",
        "node.example.org",
        "Host names the node web page answers to besides loopback; needs --ui.allow-remote. A request with any other Host header, or a /rpc or /ui/api request with an Origin header from another host, gets a 403.",
        "xone",
    ),
    f(
        "rpc.gascap",
        N,
        "50000000",
        "0",
        "Gas cap of eth_call and eth_estimateGas (0 = no cap). Config: [limits] rpc_gas_cap.",
        "flags.go:711",
    ),
    f(
        "rpc.txfeecap",
        Some("<ether>"),
        "1",
        "0.5",
        "Fee cap in XDC (gas price, or fee cap, times gas) of a transaction sent via eth_sendRawTransaction (0 = no cap). Config: [limits] rpc_tx_fee_cap.",
        "flags.go:723",
    ),
    f(
        "rpc.rangelimit",
        N,
        "5000",
        "0",
        "Maximum block range of eth_getLogs, trace_filter, and debug_getModifiedAccountsByNumber/ByHash (0 = no limit). Config: [limits] rpc_range_limit.",
        "not in geth-XDC at the pin",
    ),
    f(
        "rpc.logs.maxresults",
        N,
        "10000",
        "0",
        "Maximum number of logs eth_getLogs may return (0 = no limit). Config: [limits] rpc_logs_max_results.",
        "not in geth-XDC at the pin",
    ),
    f(
        "rpc.trace.maxitems",
        N,
        "1000",
        "0",
        "Maximum number of items in one debug_traceCallMany or debug_traceSequence request (0 = no limit). Config: [limits] rpc_trace_max_items.",
        "not in geth-XDC at the pin",
    ),
    f(
        "gpo.blocks",
        N,
        "20",
        "40",
        "Recent blocks the fee oracle of eth_gasPrice and eth_maxPriorityFeePerGas samples (1 to 1024). Config: [limits] rpc_gpo_blocks.",
        "eth/gasprice/gasprice.go (geth)",
    ),
    f(
        "gpo.percentile",
        N,
        "60",
        "50",
        "Percentile of the sampled tips the fee oracle suggests (0 to 100). Config: [limits] rpc_gpo_percentile.",
        "eth/gasprice/gasprice.go (geth)",
    ),
    f(
        "gpo.maxprice",
        N,
        "500000000000",
        "100000000000",
        "Highest tip the fee oracle suggests, in wei. Config: [limits] rpc_gpo_max_price.",
        "eth/gasprice/gasprice.go (geth)",
    ),
    f(
        "gpo.ignoreprice",
        N,
        "2",
        "1000",
        "Tips below this, in wei, are not sampled by the fee oracle; must be below --gpo.maxprice. Config: [limits] rpc_gpo_ignore_price.",
        "eth/gasprice/gasprice.go (geth)",
    ),
    f(
        "rpc.bucket.burst",
        N,
        "400",
        "800",
        "RPC token-bucket burst per client (an --rpc.acl principal, else remote IP; IPv6 by /64) on HTTP and WebSocket, in cost units. A batch that costs more than the burst is admitted from a full bucket and charged in full (the bucket goes into debt); with --rpc.bucket.scope transport it is charged at most the burst. Behind a reverse proxy, or with --http.addr localhost, all clients share one per-client bucket: raise the per-client limit or rate-limit at the proxy. Config: [limits] rpc_bucket_burst.",
        "xone",
    ),
    f(
        "rpc.bucket.rate",
        N,
        "200",
        "1000",
        "RPC token-bucket refill rate per client (an --rpc.acl principal, else remote IP; IPv6 by /64) on HTTP and WebSocket, in cost units per second (C1 call 5, eth_getLogs 20). Behind a reverse proxy, or with --http.addr localhost, all clients share one per-client bucket: raise the per-client limit or rate-limit at the proxy. Config: [limits] rpc_bucket_rate.",
        "xone",
    ),
    f(
        "rpc.bucket.global.burst",
        N,
        "4000",
        "8000",
        "Burst of the one RPC bucket shared by all clients of one transport (the HTTP and WebSocket servers each have their own), in cost units (ignored with --rpc.bucket.scope transport). Config: [limits] rpc_bucket_global_burst.",
        "xone",
    ),
    f(
        "rpc.bucket.global.rate",
        N,
        "2000",
        "10000",
        "Refill of the one RPC bucket shared by all clients of one transport (the HTTP and WebSocket servers each have their own), in cost units per second (ignored with --rpc.bucket.scope transport). Config: [limits] rpc_bucket_global_rate.",
        "xone",
    ),
    f(
        "rpc.bucket.scope",
        Some("<client|transport>"),
        "client",
        "transport",
        "Where --rpc.bucket.rate and --rpc.bucket.burst bind: client (each client has its own bucket, all clients together are bound by --rpc.bucket.global.*) or transport (one bucket for the whole transport, the rule before v0.2.11). Config: [limits] rpc_bucket_scope.",
        "xone",
    ),
    f(
        "rpc.class.concurrency",
        Some("<c1,c2,c3>"),
        "32,8,2",
        "64,16,4",
        "In-flight caps for RPC classes C1, C2 and C3. Config: [limits] rpc_class_concurrency.",
        "xone",
    ),
    f(
        "rpc.allow-unprotected-txs",
        B,
        "false",
        "true",
        "Accept legacy transactions signed without a chain ID (no EIP-155 replay protection) via eth_sendRawTransaction. Config: [limits] rpc_allow_unprotected_txs.",
        "xone",
    ),
    Flag {
        aliases: &["enable-xdc-prefix"],
        ..f(
            "rpc.xdc-prefix",
            B,
            "false",
            "true",
            "Write addresses in RPC responses with the xdc prefix instead of 0x, on XDC networks only. Input accepts both. Engine API and flashbots methods are never rewritten. Config: [limits] rpc_xdc_prefix.",
            "flags.go:874 ; geth-XDC",
        )
    },
    f(
        "rpc.slow",
        Some("<duration>"),
        "0",
        "2s",
        "Log each RPC request that runs at least this long (WARN, target xone_rpc::slow) with method, transport, class, milliseconds and outcome; parameters are never logged. 0 is off. Config: [limits] rpc_slow_ms.",
        "erigon cmd/utils/flags.go rpc.slow",
    ),
    f(
        "rpc.evmtimeout",
        Some("<duration>"),
        "5s",
        "10s",
        "Deadline of eth_call, such as 5s or 1m30s (0 = the RPC class deadline). Config: [limits] rpc_evm_timeout_ms.",
        "flags.go:717",
    ),
    f(
        "rpc.batch-request-limit",
        N,
        "100",
        "50",
        "Maximum requests in one batch, and resolver-backed fields in one GraphQL document. Config: [limits] rpc_batch_items.",
        "flags.go:936",
    ),
    f(
        "rpc.batch-response-max-size",
        N,
        "20971520",
        "1048576",
        "Maximum bytes of one response, batch or single. Config: [limits] rpc_response_bytes.",
        "flags.go:942",
    ),
    f(
        "txpool.pricelimit",
        N,
        "1",
        "250000000",
        "Minimum gas price tip to enter the pool (wei). Config: [txpool] price_limit.",
        "flags.go:487",
    ),
    f(
        "txpool.pricebump",
        N,
        "10",
        "15",
        "Percent a replacement must raise both fee cap and tip. Config: [txpool] price_bump.",
        "cmd/utils/flags.go TxPoolLocalsFlag (geth)",
    ),
    f(
        "txpool.accountslots",
        N,
        "16",
        "32",
        "Executable slots per account kept from fairness eviction. Config: [txpool] account_slots.",
        "flags.go:499",
    ),
    f(
        "txpool.globalslots",
        N,
        "5120",
        "8192",
        "Executable transactions in the whole pool. Config: [txpool] global_slots.",
        "flags.go:505",
    ),
    f(
        "txpool.accountqueue",
        N,
        "64",
        "128",
        "Non-executable transactions per account. Config: [txpool] account_queue.",
        "flags.go:511",
    ),
    f(
        "txpool.globalqueue",
        N,
        "1024",
        "2048",
        "Non-executable transactions in the whole pool. Config: [txpool] global_queue.",
        "flags.go:517",
    ),
    f(
        "txpool.lifetime",
        Some("<duration>"),
        "3h0m0s",
        "1h30m",
        "How long an account may stay idle in the queue, such as 3h0m0s. Config: [txpool] lifetime_secs.",
        "flags.go:523",
    ),
    f(
        "txpool.filter",
        Some("<addresses|file>"),
        "",
        "0x00000000000000000000000000000000000000aa,0x00000000000000000000000000000000000000bb",
        "Refuse at pool admission every transaction that names a listed address: sender, recipient, EIP-7702 delegates and authorities, access list. Comma-separated addresses, or a file of addresses (one per line, # comments) read again when it changes. Block import ignores it. Config: [txpool] filter.",
        "tempo --txpool.filter ; xone",
    ),
    f(
        "txpool.locals",
        Some("<addr,...>"),
        "",
        "0x71562b71999873DB5b286dF957af199Ec94617F7",
        "The operator's own senders, comma-separated: their transactions pass under the price floor and are never evicted for price. Every other cap stays. Config: [txpool] locals.",
        "flags.go:493",
    ),
    f(
        "txpool.priority-senders",
        Some("<addr,...>"),
        "",
        "0x71562b71999873DB5b286dF957af199Ec94617F7",
        "Named senders (oracle feeders, bridges, own services), comma-separated: their transactions are never evicted for price, and this node's blocks hold them first after the special transactions. The price floor, every validity check and the per-sender slot limits stay. Config: [txpool] priority_senders.",
        "besu --tx-pool-priority-senders",
    ),
    f(
        "txpool.nolocals",
        B,
        "false",
        "true",
        "No local senders, no tracking of local RPC submissions and no journal. Config: [txpool] nolocals.",
        "flags.go TxPoolNoLocalsFlag",
    ),
    f(
        "txpool.censor.detect",
        B,
        "false",
        "true",
        "Report a pool transaction of a watched address that blocks with room for it leave out: a warning in the log and xone_txpool_censorship_suspected_total. Read-only; the pool and blocks are not changed. Config: [txpool] censor_detect.",
        "nethermind CensorshipDetector",
    ),
    f(
        "txpool.censor.addresses",
        Some("<addr,...>"),
        "",
        "0x71562b71999873DB5b286dF957af199Ec94617F7",
        "The watched addresses, comma-separated: a pool transaction from or to one of them is tracked. Needs --txpool.censor.detect. Config: [txpool] censor_addresses.",
        "nethermind CensorshipDetector",
    ),
    f(
        "txpool.censor.blocks",
        N,
        "5",
        "3",
        "Blocks with room for the transaction that may leave a watched transaction out before it is reported. A full block is not counted. At least 1. Config: [txpool] censor_blocks.",
        "nethermind CensorshipDetector",
    ),
    f(
        "txpool.journal",
        Some("<file>"),
        "txpool-locals.bin",
        "locals.bin",
        "Journal of transactions submitted through the local RPC, in the chain directory; they are added again at start and offered again on each new head until their nonce is spent. Empty: no journal. Config: [txpool] journal.",
        "flags.go TxPoolJournalFlag",
    ),
    f(
        "blobpool.datacap",
        Some("<size>"),
        "1G",
        "256M",
        "Ethereum-rules networks: sidecar bytes the pool may hold for blob transactions (kept on disk in <datadir>/xone/blobpool and added back after a restart). A new blob transaction that would go over it is refused, unless it replaces one of the same sender and nonce. Bytes, or a size with a 1024-based K, M, G or T suffix. 0: no cap.",
        "geth --blobpool.datacap",
    ),
    f(
        "blobpool.maxperaccount",
        N,
        "16",
        "4",
        "Ethereum-rules networks: blob transactions one sender may hold in the pool; a further one is refused (a replacement of the same nonce is not). 0: no limit.",
        "geth blobpool maxTxsPerAccount; reth max_account_slots",
    ),
    f(
        "txpool.rejournal",
        Some("<duration>"),
        "1h0m0s",
        "10m",
        "How often the journal is rewritten to the transactions still tracked. Config: [txpool] rejournal_secs.",
        "flags.go TxPoolRejournalFlag",
    ),
    f(
        "txpool.ingress",
        Some("<policy>"),
        "all",
        "trusted",
        "Remote transactions taken from peers: all, trusted (trusted and static peers only) or none. Blocks, consensus messages, local RPC submissions and validator sign transactions are never limited. Config: [txpool] ingress.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "txpool.gossip",
        Some("<policy>"),
        "all",
        "trusted",
        "Peers that get our transactions: all, trusted (trusted and static peers only) or none. Config: [txpool] gossip.",
        "reth --tx-propagation-policy, --disable-tx-gossip",
    ),
    f(
        "txpool.gossip.mode",
        Some("<mode>"),
        "sqrt",
        "max:10",
        "How many peers get a transaction whole, the rest its hash: sqrt (ceil of the square root of the peer count), all, or max:N. Config: [txpool] gossip_mode.",
        "reth --tx-propagation-mode",
    ),
    f(
        "txpool.nolocalgossip",
        B,
        "false",
        "true",
        "Keep transactions of local senders and local RPC submissions out of gossip: they are still pooled, mined and forwarded, and peers asking for them get nothing. Config: [txpool] no_local_gossip.",
        "reth --txpool.no-local-transactions-propagation",
    ),
    f(
        "version",
        B,
        "false",
        "",
        "Print the version stamp and exit; never opens the datadir. Short form -V.",
        "join.sh:481 (xOneGo lesson)",
    ),
];

/// `XONE_<NAME>`: the flag's name upper-cased, dots and dashes to `_` (geth `flags.AutoEnvVars`
/// with the `XONE` prefix).
pub fn env_name(name: &str) -> String {
    env_with("XONE", name)
}

/// `GETH_<NAME>` for a flag geth-XDC has too (its source cites geth), so an existing geth env file
/// keeps working; `None` for an xone-only flag.
pub fn geth_env_name(x: &Flag) -> Option<String> {
    // the source cites a geth-XDC file and line (`flags.go:829`, `cmd/geth/config.go:65`)
    let from_geth = x.source.contains(".go:") && !x.source.starts_with("not in geth");
    from_geth.then(|| env_with("GETH", x.name))
}

fn env_with(prefix: &str, name: &str) -> String {
    format!(
        "{prefix}_{}",
        name.replace(['.', '-'], "_").to_ascii_uppercase()
    )
}

/// `XONE_` variables that are not flags but are read by the launcher, the build or CI scripts:
/// never reported as unknown.
pub const NON_FLAG_ENV: &[&str] = &[
    "XONE_CONFIG",
    "XONE_BIN",
    "XONE_BOOTNODES_DIR",
    "XONE_STAMP",
    "XONE_BLESS",
    "XONE_BUILDER_ID",
    "XONE_DIST",
    "XONE_GETH_BIN",
    "XONE_PKG_CONTAINERS",
    "XONE_RELEASE_KEY",
    "XONE_SIZE_BUDGET",
    "XONE_TARGETS",
    "XONE_DISK_STATE",
    "XONE_HOLDER",
    "XONE_VALIDATOR",
    // the Authorization value of `--pprof.push.url`
    "XONE_PPROF_PUSH_AUTH",
    // ci/release.sh and ci/publish.sh: minisign signing, dry runs, the published image
    "XONE_SIGN",
    "XONE_MINISIGN_SECRET",
    "XONE_MINISIGN_PUBKEY",
    "XONE_MINISIGN_BACKUP_PUBKEY",
    "XONE_DRY_RUN",
    "XONE_UNSIGNED",
    "XONE_DOCKER_IMAGE",
    "XONE_DOCKER_PLATFORMS",
    // ci/release.sh: the commit `engine_getClientVersionV1` reports, read at build time
    "XONE_GIT_SHA",
];

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = (prev + usize::from(ca != *cb)).min(row[j] + 1).min(cur + 1);
            prev = cur;
        }
    }
    row[b.len()]
}

/// One diagnostic per `XONE_` variable name that is neither a flag's variable nor in
/// [`NON_FLAG_ENV`], with the closest known name when one is near. Only names are
/// reported, never values.
pub fn unknown_env(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let known: Vec<String> = FLAGS
        .iter()
        .map(|x| env_name(x.name))
        .chain(NON_FLAG_ENV.iter().map(|s| (*s).to_owned()))
        .collect();
    let mut out: Vec<String> = names
        .into_iter()
        .filter(|n| n.starts_with("XONE_") && !known.contains(n))
        .map(|n| {
            let best = known
                .iter()
                .map(|k| (edit_distance(&n, k), k))
                .min()
                .filter(|(d, _)| *d <= 3);
            match best {
                Some((_, k)) => format!("unknown environment variable {n}; did you mean {k}?"),
                None => format!("unknown environment variable {n}; it sets nothing"),
            }
        })
        .collect();
    out.sort();
    out
}

/// Applies the environment to `cfg` for every flag not given on the command line (`on_cli`):
/// `XONE_<NAME>` first, else `GETH_<NAME>` for a geth flag, which warns once. Precedence is
/// command line > environment > `--config` file > default; the caller applies the command line
/// after this. `config` and `version` are not configuration values (`XONE_CONFIG` is read by the
/// caller).
pub fn apply_env(
    cfg: &mut xone_node::Config,
    on_cli: impl Fn(&str) -> bool,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<String>, String> {
    let mut warns = vec![];
    for x in FLAGS
        .iter()
        .filter(|x| !matches!(x.name, "config" | "version") && !on_cli(x.name))
    {
        let xone = env_name(x.name);
        let (var, v) = match get(&xone) {
            Some(v) => (xone, v),
            None => match geth_env_name(x).and_then(|g| get(&g).map(|v| (g, v))) {
                Some((g, v)) => {
                    warns.push(format!("using {g} for --{}; prefer {xone}", x.name));
                    (g, v)
                }
                None => continue,
            },
        };
        cfg.set(x.name, &v).map_err(|e| format!("{var}: {e}"))?;
    }
    Ok(warns)
}

fn is_known(name: &str) -> bool {
    FLAGS
        .iter()
        .any(|x| x.name == name || x.aliases.contains(&name) || x.deprecated.contains(&name))
}

/// geth accepts `-flag value`. Rewrite a single-dash long flag to `--flag` when it is a
/// known name (so `-V` and unknown words stay as they are and unknown ones still fail
/// with exit 2). Also returns a warning for each deprecated spelling. Stops at `--`.
pub fn normalise(args: impl IntoIterator<Item = OsString>) -> (Vec<OsString>, Vec<String>) {
    let (mut out, mut warns, mut done) = (vec![], vec![], false);
    for a in args {
        let mut new = None;
        if let (false, Some(s)) = (done, a.to_str()) {
            if s == "--" {
                done = true;
            } else if let Some(body) = s.strip_prefix('-') {
                let dashes = if body.starts_with('-') { 2 } else { 1 };
                let body = &s[dashes..];
                let name = body.split('=').next().unwrap_or(body);
                if name.len() > 1 && is_known(name) {
                    if let Some(x) = FLAGS.iter().find(|x| x.deprecated.contains(&name)) {
                        warns.push(format!("flag -{name} is deprecated, use --{}", x.name));
                    }
                    if dashes == 1 {
                        new = Some(OsString::from(format!("--{body}")));
                    }
                }
            }
        }
        out.push(new.unwrap_or(a));
    }
    (out, warns)
}

/// `xone account` (geth `cmd/geth/accountcmd.go`). Passwords come from files only: there is no
/// prompt.
fn account() -> Command {
    let common = |c: Command| {
        c.arg(Arg::new("datadir").long("datadir").value_name("dir"))
            .arg(
                Arg::new("keydir")
                    .long("keydir")
                    .value_name("dir")
                    .help("Keystore directory (default <datadir>/keystore)."),
            )
    };
    let pw = || {
        Arg::new("password")
            .long("password")
            .value_name("file")
            .help("File whose first line is the password (mode 0600). Without it the password is typed at the terminal, hidden (twice for a new password); a non-terminal input needs this flag.")
    };
    let light = || {
        Arg::new("lightkdf")
            .long("lightkdf")
            .action(ArgAction::SetTrue)
            .help("Light scrypt (N=4096, p=6) instead of geth's standard (N=262144, p=1).")
    };
    Command::new("account")
        .about("Manage keystore accounts: new, import, list, roles, export, verify-export, delete, update, safety-export, safety-import.")
        .subcommand_required(true)
        .subcommand(common(
            Command::new("list").about("Print the accounts of the keystore directory."),
        ))
        .subcommand(common(
            Command::new("roles")
                .about(
                    "Report the node's identities without unlocking: the p2p node id (nodekey), \
the validator address and its keystore file, and the password file. Prints no secret.",
                )
                .arg(
                    Arg::new("etherbase")
                        .long("etherbase")
                        .value_name("address")
                        .help(
                            "Configured validator address (--miner.etherbase); unset: a follower.",
                        ),
                )
                .arg(
                    Arg::new("password")
                        .long("password")
                        .value_name("file")
                        .help("Configured password file; only its presence and mode are checked."),
                ),
        ))
        .subcommand(common(
            Command::new("export")
                .about(
                    "Copy keystore files (encrypted only) into a new backup directory with a \
manifest of addresses and digests. No password, no safety record, nothing decrypted.",
                )
                .arg(
                    Arg::new("out")
                        .long("out")
                        .value_name("dir")
                        .required(true)
                        .help("New or empty backup directory."),
                )
                .arg(
                    Arg::new("address")
                        .long("address")
                        .value_name("address")
                        .action(ArgAction::Append)
                        .help("Account to export (repeatable); default: all."),
                ),
        ))
        .subcommand(
            Command::new("verify-export")
                .about("Check a backup made by `account export` against its manifest.")
                .arg(Arg::new("dir").value_name("dir").required(true)),
        )
        .subcommand(
            Command::new("ledger-address")
                // a build without the `ledger` feature refuses it: not in its --help, pages or manual page
                .hide(!cfg!(feature = "ledger"))
                .about("Print the address a Ledger (Ethereum app, USB, Linux) derives at a path, and show it on the device. Reads no key, signs nothing. Needs a build with the `ledger` feature.")
                .arg(
                    Arg::new("path")
                        .long("path")
                        .value_name("path")
                        .default_value("m/44'/60'/0'/0/0")
                        .help("BIP-44 derivation path."),
                ),
        )
        .subcommand(
            Command::new("ledger-sign")
                // a build without the `ledger` feature refuses it: not in its --help, pages or manual page
                .hide(!cfg!(feature = "ledger"))
                .about("Sign an unsigned transaction (legacy or EIP-1559, JSON as eth_signTransaction takes it) on a Ledger and print the raw signed transaction and its hash. Refuses when the recovered signer is not the device address. Sends nothing. Needs a build with the `ledger` feature.")
                .arg(
                    Arg::new("tx")
                        .long("tx")
                        .value_name("file")
                        .required(true)
                        .help("JSON file with the transaction, or - for stdin."),
                )
                .arg(
                    Arg::new("path")
                        .long("path")
                        .value_name("path")
                        .default_value("m/44'/60'/0'/0/0")
                        .help("BIP-44 derivation path."),
                ),
        )
        .subcommand(
            Command::new("verify-backup")
                .about("Check that a keystore file (a backup) unlocks with its password and holds the expected address. Decrypts in memory only; writes no key file, safety record or transaction.")
                .arg(Arg::new("file").value_name("keystore-file").required(true))
                .arg(pw())
                .arg(
                    Arg::new("address")
                        .long("address")
                        .value_name("address")
                        .help("Expected address; a different key fails."),
                ),
        )
        .subcommand(common(
            Command::new("new")
                .about("Create a new key and store it encrypted.")
                .arg(pw())
                .arg(light()),
        ))
        .subcommand(common(
            Command::new("import")
                .about("Encrypt a hex private key file into the keystore.")
                .arg(Arg::new("keyfile").value_name("keyfile").required(true))
                .arg(pw())
                .arg(light()),
        ))
        .subcommand(common(
            Command::new("import-keystore")
                .about("Copy an existing encrypted keystore file (V3) into the keystore unchanged, after checking it unlocks with --password and its address matches. No raw key needed; an address already present is refused.")
                .arg(Arg::new("file").value_name("keystore-file").required(true))
                .arg(pw()),
        ))
        .subcommand(common(
            Command::new("delete")
                .about(
                    "Remove one keystore file after a verified backup, only when the node is stopped. Default is a dry run; --apply performs the removal. The signer safety record is not touched.",
                )
                .arg(
                    Arg::new("address")
                        .long("address")
                        .value_name("address")
                        .required(true)
                        .help("Exact account to remove; no default, no prefix match."),
                )
                .arg(
                    Arg::new("backup")
                        .long("backup")
                        .value_name("dir")
                        .required(true)
                        .help("Directory made by `account export`; it is verified against its manifest and must contain this address's current key file."),
                )
                .arg(
                    Arg::new("apply")
                        .long("apply")
                        .action(ArgAction::SetTrue)
                        .help("Actually remove the key file. Without this flag the command only reports what it would do."),
                ),
        ))
        .subcommand(common(
            Command::new("update")
                .about("Re-encrypt an account with a new password.")
                .arg(Arg::new("address").value_name("address").required(true))
                .arg(pw())
                .arg(
                    Arg::new("new-password")
                        .long("new-password")
                        .value_name("file")
                        .help("File whose first line is the new password (mode 0600); without it, typed twice at the terminal."),
                )
                .arg(light()),
        ))
        .subcommand(common(
            Command::new("safety-export")
                .about(
                    "Write an EIP-3076-style XDC slashing-protection interchange document (`xdc-1`) from the datadir's signer safety record. No private keys or passwords are included.",
                )
                .arg(
                    Arg::new("file")
                        .value_name("file")
                        .required(true)
                        .help("Path of the interchange JSON file to write (mode 0600)."),
                )
                .arg(
                    Arg::new("address")
                        .long("address")
                        .value_name("address")
                        .help("Expected signer identity; a mismatch is refused."),
                ),
        ))
        .subcommand(common(
            Command::new("safety-import")
                .about(
                    "Import an XDC slashing-protection interchange document into the datadir's signer safety record. Wrong genesis roots and lower history are refused; a successful import never weakens existing watermarks. Stop the node first.",
                )
                .arg(
                    Arg::new("file")
                        .value_name("file")
                        .required(true)
                        .help("Path of the interchange JSON file to read."),
                )
                .arg(
                    Arg::new("address")
                        .long("address")
                        .value_name("address")
                        .help("Signer identity to import when the document lists several."),
                ),
        ))
}

/// `xone p2p`: node keys, enode URLs and a discovery-only bootnode.
fn p2p() -> Command {
    let key = || {
        Arg::new("nodekey")
            .long("nodekey")
            .required(true)
            .value_name("file")
    };
    Command::new("p2p")
        .about("devp2p tools: node keys, enode URLs and a discovery-only bootnode.")
        .subcommand_required(true)
        .subcommand(
            Command::new("key")
                .about("Node key tools.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("generate")
                        .about(
                            "Write a new node key (hex, as <datadir>/nodekey); never overwrites.",
                        )
                        .arg(
                            Arg::new("out")
                                .long("out")
                                .required(true)
                                .value_name("file"),
                        ),
                )
                .subcommand(
                    Command::new("enode")
                        .about("Print the enode URL of a node key.")
                        .arg(key())
                        .arg(
                            Arg::new("ip")
                                .long("ip")
                                .value_name("ip")
                                .default_value("127.0.0.1"),
                        )
                        .arg(
                            Arg::new("port")
                                .long("port")
                                .value_name("port")
                                .default_value("30303"),
                        )
                        .arg(Arg::new("discport").long("discport").value_name("port")),
                ),
        )
        .subcommand(
            Command::new("header")
                .about("Dial one peer, complete the eth Status of the chain, ask it for one block header (GetBlockHeaders) and print the decoded header as JSON with its hash and the response time. Exit 1 when the peer does not answer or does not have the block.")
                .arg(Arg::new("enode").long("enode").value_name("enode").required(true).help("the peer to ask"))
                .arg(Arg::new("block").value_name("number|hash").required(true).help("block number, or 0x block hash"))
                .arg(Arg::new("chain").long("chain").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::EthereumNetwork::NAMES)).conflicts_with("network").help("Ethereum network of the peer"))
                .arg(Arg::new("network").long("network").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES)).help("XDC network of the peer (default mainnet)"))
                .arg(Arg::new("timeout").long("timeout").value_name("secs").default_value("10").help("deadline of each step"))
                .arg(Arg::new("rlp").long("rlp").action(ArgAction::SetTrue).help("also print the RLP as hex")),
        )
        .subcommand(
            Command::new("body")
                .about("Dial one peer, fetch the header of the block (by number or hash), then its body (GetBlockBodies), and print the transactions, uncles and withdrawals as JSON. Exit 1 when the peer does not answer or does not have the body.")
                .arg(Arg::new("enode").long("enode").value_name("enode").required(true).help("the peer to ask"))
                .arg(Arg::new("block").value_name("number|hash").required(true).help("block number, or 0x block hash"))
                .arg(Arg::new("chain").long("chain").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::EthereumNetwork::NAMES)).conflicts_with("network").help("Ethereum network of the peer"))
                .arg(Arg::new("network").long("network").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES)).help("XDC network of the peer (default mainnet)"))
                .arg(Arg::new("timeout").long("timeout").value_name("secs").default_value("10").help("deadline of each step"))
                .arg(Arg::new("rlp").long("rlp").action(ArgAction::SetTrue).help("also print the RLP as hex")),
        )
        .subcommand(
            Command::new("check")
                .about("Probe the given peers once each and say why each is or is not usable: bad enode, unresolved name, port refused or unreachable, handshake failed, incompatible protocol, or ok. Only the listed peers are dialled; nothing is written. Exit 0 when at least one peer is ok.")
                .arg(
                    Arg::new("enode")
                        .value_name("enode")
                        .num_args(0..)
                        .help("enode URLs to probe"),
                )
                .arg(
                    Arg::new("network")
                        .long("network")
                        .value_parser(clap::builder::PossibleValuesParser::new(
                            xone_chainspec::Network::NAMES,
                        ))
                        .help("also probe this network's built-in bootnodes"),
                )
                .arg(
                    Arg::new("datadir")
                        .long("datadir")
                        .value_name("dir")
                        .help("also probe the datadir's static-nodes.json and trusted-nodes.json"),
                )
                .arg(
                    Arg::new("timeout")
                        .long("timeout")
                        .value_name("seconds")
                        .default_value("5")
                        .help("deadline of each step of each probe"),
                ),
        )
        .subcommand(
            Command::new("bootnode")
                .about("Run discv4 only (no chain, no RLPx) until killed, like geth cmd/bootnode.")
                .arg(key())
                .arg(
                    Arg::new("addr")
                        .long("addr")
                        .value_name("ip:port")
                        .default_value("0.0.0.0:30301"),
                ),
        )
}

/// `xone network init`: the files of a private XDPoS network on one host.
fn network() -> Command {
    let n = |name: &'static str, default: &'static str| {
        Arg::new(name)
            .long(name)
            .value_name("n")
            .default_value(default)
    };
    Command::new("network")
        .about("Private XDPoS network tools.")
        .subcommand_required(true)
        .subcommand(
            Command::new("init")
                .about("Write genesis.json, forks.json and per-node config.toml, node key, static nodes and masternode key for a local private network.")
                .arg(Arg::new("out").long("out").required(true).value_name("dir"))
                .arg(n("masternodes", "4"))
                .arg(n("period", "2"))
                .arg(n("chain-id", "1337"))
                .arg(n("base-port", "30303")),
        )
        .subcommand(
            Command::new("shadowfork")
                .about("Write a private network like init whose genesis holds the head state of a stopped source datadir: every account, its code and storage, except the protocol contracts, which come from the devnet genesis so the 0x88 candidate list names the local masternodes. New chain id; static peers only, no bootnodes. Refuses a running source (datadir lock) and chain ids 50 and 51. Every account and slot needs its stored preimage. To fork at an earlier block, unwind a copy of the source first (xone db unwind).")
                .arg(Arg::new("source").long("source").required(true).value_name("datadir"))
                .arg(Arg::new("out").long("out").required(true).value_name("dir"))
                .arg(n("masternodes", "4"))
                .arg(n("period", "2"))
                .arg(Arg::new("chain-id").long("chain-id").required(true).value_name("n"))
                .arg(n("base-port", "30303")),
        )
        .subcommand(
            Command::new("up")
                .about("Start every node of a generated private network as one workspace. A failed process is reported in an aggregate result; the others stay running.")
                .arg(Arg::new("out").long("out").required(true).value_name("dir"))
                .arg(Arg::new("bin").long("bin").value_name("path").help("xone binary to launch (default: this executable)."))
                .arg(Arg::new("timeout").long("timeout").value_name("seconds").default_value("5").help("How long to wait for an early crash after spawn.")),
        )
        .subcommand(
            Command::new("status")
                .about("Show which workspace nodes are running.")
                .arg(Arg::new("out").long("out").required(true).value_name("dir")),
        )
        .subcommand(
            Command::new("down")
                .about("Stop only the processes this workspace started. Data is retained unless --purge.")
                .arg(Arg::new("out").long("out").required(true).value_name("dir"))
                .arg(Arg::new("purge").long("purge").action(clap::ArgAction::SetTrue).help("Also delete the workspace directory.")),
        )
}

fn snapshot() -> Command {
    let net =
        || {
            Arg::new("network").long("network").value_parser(
                clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES),
            )
        };
    let dir = || {
        Arg::new("datadir")
            .long("datadir")
            .required(true)
            .value_name("dir")
    };
    let secs = |n: &'static str| Arg::new(n).long(n).value_name("seconds");
    // a private chain (`xone network init`) is selected by its genesis and fork table
    let genesis = || {
        Arg::new("genesis")
            .long("genesis")
            .value_name("file")
            .conflicts_with("network")
            .help("Genesis JSON of a private chain (as --override.genesis)")
    };
    let chainspec = || {
        Arg::new("chainspec")
            .long("chainspec")
            .value_name("file")
            .requires("genesis")
            .help("Fork table of a private chain (as --chainspec)")
    };
    Command::new("snapshot")
        .about("Export, export-genesis, import, verify, publish, serve, manifest, fetch, or compare checkpoint providers for an anchored snapshot.")
        .subcommand_required(true)
        .subcommand(
            Command::new("export-genesis")
                .about("Write the state at --at as a reusable XDC genesis JSON for a new private chain. Requires a new --chain-id and --validators. The source state root is recomputed and checked before writing. The fork table is written next to the genesis file, or to --forks-out.")
                .arg(dir())
                .arg(Arg::new("out").long("out").required(true).value_name("file"))
                .arg(Arg::new("at").long("at").value_name("block").help("Block number to export (default: the current head)."))
                .arg(Arg::new("chain-id").long("chain-id").required(true).value_name("id").help("Chain id of the new private network. Must differ from the source."))
                .arg(Arg::new("validators").long("validators").required(true).value_name("addr,addr").help("Comma-separated masternode addresses for the new chain. The source validator set is not reused."))
                .arg(Arg::new("period").long("period").value_name("seconds").help("Block period of the new chain (default: the source period, at least 1)."))
                .arg(Arg::new("max-accounts").long("max-accounts").value_name("n").help("Refuse the export when the state has more than this many accounts (default 1000000)."))
                .arg(Arg::new("forks-out").long("forks-out").value_name("file").help("Where to write the fork table (default: <out>.forks.json)."))
                .arg(net())
                .arg(genesis())
                .arg(chainspec()),
        )
        .subcommand(
            Command::new("export")
                .about("Write an anchored snapshot of the datadir's own state at --at (default: the latest committed epoch switch, on V1 the highest sealed block).")
                .arg(dir())
                .arg(Arg::new("out").long("out").required(true).value_name("file"))
                .arg(Arg::new("at").long("at").value_name("block"))
                .arg(secs("max-age"))
                .arg(net())
                .arg(genesis())
                .arg(chainspec()),
        )
        .subcommand(
            Command::new("import")
                .about("Verify a snapshot against the pins and install it into an empty datadir; an interrupted run resumes. --seed fetches closed XSEG history chunks from one or more HTTP seeds first.")
                .arg(dir())
                .arg(Arg::new("in").long("in").required_unless_present_any(["seed", "fallback-providers"]).value_name("file|url").help("Local snapshot file, or an https:// URL (http:// is only allowed on loopback). Required unless --seed or --fallback-providers is set."))
                .arg(download_max_arg("snapshot archive", "2TiB", false))
                .arg(Arg::new("fallback-providers").long("fallback-providers").action(clap::ArgAction::Append).value_name("url").help("Allowlisted HTTPS checkpoint providers. Used when --in is omitted or that source is unavailable. Plaintext HTTP is only allowed on loopback."))
                .arg(Arg::new("checkpoint").long("checkpoint").value_name("0xhash").help("Pinned checkpoint hash. When set, only a provider that advertises this hash is accepted."))
                .arg(Arg::new("quorum").long("quorum").value_name("n").help("Minimum agreeing providers when no pin is set (default: majority of the allowlist)."))
                .arg(Arg::new("discover").long("discover").action(clap::ArgAction::SetTrue).help("Follow extra provider URLs advertised by the allowlist (off by default)."))
                .arg(Arg::new("token-file").long("token-file").value_name("file").help("Bearer token and HMAC key used to verify a provider's signed manifest."))
                .arg(Arg::new("seed").long("seed").action(clap::ArgAction::Append).value_name("url").help("HTTP seed base URL (repeatable). Needs --pins with one `chunk <segment> <first> <last> <0x keccak256> [bytes]` line per chunk: a chunk with no line, another range, size or digest refuses the manifest, and a chunk already in the datadir is never replaced. Chunks are assigned round-robin and verified against the pinned keccak256; a seed that sends one bad chunk is dropped. Plaintext HTTP is only allowed on loopback."))
                .arg(Arg::new("checksum").long("checksum").value_name("sha256:hex").help("Required for a URL: SHA-256 of the completed file (sha256:<64 hex>). An interrupted download resumes into the same dest; a wrong checksum is refused."))
                .arg(Arg::new("pins").long("pins").value_name("file").help("Pins file: one `<block number> <0x block hash>` line per trusted checkpoint. With --seed it also needs one `chunk <segment> <first> <last> <0x keccak256> [bytes]` line per seeded history chunk."))
                .arg(Arg::new("staging").long("staging").value_name("dir").help("Directory for the buffer of the chunks already checked (default: <datadir>/xone/snapshot.part). It may sit on another filesystem; a run with the same --staging resumes from it."))
                .arg(Arg::new("datadir.staging").long("datadir.staging").value_name("dir").help("Same as --staging."))
                .arg(secs("max-age-cap"))
                .arg(net())
                .arg(genesis())
                .arg(chainspec()),
        )
        .subcommand(
            Command::new("publish")
                .about("Stream an authenticated snapshot of the datadir to object storage, verify the uploaded bytes, then write catalog metadata and a latest pointer. Importers must still pass the immutable archive URL and --checksum plus --pins; do not trust latest alone.")
                .arg(dir())
                .arg(Arg::new("endpoint").long("endpoint").required(true).value_name("url").help("S3-compatible endpoint (https:// preferred). Plaintext HTTP is allowed only on a loopback host, unless --allow-insecure-http is set."))
                .arg(Arg::new("bucket").long("bucket").required(true).value_name("name"))
                .arg(Arg::new("prefix").long("prefix").value_name("key").help("Key prefix under the bucket. Archives are stored as <prefix>/<network>/<genesis>/<block>-<hash>.xsnap."))
                .arg(Arg::new("region").long("region").value_name("name").help("Signing region (default us-east-1)."))
                .arg(Arg::new("credentials-file").long("credentials-file").value_name("file").help("Access key and secret: a two-line file, or an AWS shared-credentials [default] profile. If omitted, credentials come from XONE_SNAPSHOT_ACCESS_KEY and XONE_SNAPSHOT_SECRET_KEY, or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (optional session token: XONE_SNAPSHOT_SESSION_TOKEN or AWS_SESSION_TOKEN). Secrets are never printed."))
                .arg(Arg::new("part-bytes").long("part-bytes").value_name("bytes").help("Multipart part size in bytes (default 8388608, minimum 5242880, the S3 minimum part size). An archive that needs more than 10,000 parts is refused; raise this for larger archives."))
                .arg(Arg::new("allow-insecure-http").long("allow-insecure-http").action(clap::ArgAction::SetTrue).help("Allow plaintext HTTP to a non-loopback endpoint. Secrets then travel unencrypted."))
                .arg(Arg::new("at").long("at").value_name("block"))
                .arg(secs("max-age"))
                .arg(net())
                .arg(genesis())
                .arg(chainspec()),
        )
        .subcommand(
            Command::new("serve")
                .about("Serve a finalized snapshot and its signed manifest over HTTP, with a bearer token, Range resume and a concurrent-download limit. Plaintext is allowed only on loopback.")
                .arg(Arg::new("in").long("in").required(true).value_name("file").help("Finalized .xsnap file to serve."))
                .arg(Arg::new("listen").long("listen").required(true).value_name("addr").help("Listen address, for example 127.0.0.1:9780."))
                .arg(Arg::new("token-file").long("token-file").required(true).value_name("file").help("Bearer token and HMAC key (one line)."))
                .arg(Arg::new("chain-id").long("chain-id").required(true).value_name("id"))
                .arg(Arg::new("anchor").long("anchor").required(true).value_name("n=0xhash").help("Anchor number and hash, <number>=<0x hash>."))
                .arg(Arg::new("state-root").long("state-root").required(true).value_name("0xhash"))
                .arg(Arg::new("pins").long("pins").value_name("file"))
                .arg(Arg::new("max").long("max").value_name("n").help("Concurrent /snapshot downloads (default 2).")),
        )
        .subcommand(
            Command::new("checkpoint")
                .about("Query an allowlist of HTTPS checkpoint providers, compare their signed anchors, and print the pinned or quorum-matching checkpoint. Dynamic discovery is off by default. A health response alone cannot select a checkpoint.")
                .arg(Arg::new("fallback-providers").long("fallback-providers").action(clap::ArgAction::Append).required(true).value_name("url").help("Allowlisted HTTPS provider base URL (repeatable). Plaintext HTTP is only allowed on loopback."))
                .arg(Arg::new("checkpoint").long("checkpoint").value_name("0xhash").help("Pinned checkpoint hash."))
                .arg(Arg::new("quorum").long("quorum").value_name("n").help("Minimum agreeing providers when no pin is set (default: majority of the allowlist)."))
                .arg(Arg::new("discover").long("discover").action(clap::ArgAction::SetTrue).help("Follow extra provider URLs advertised by the allowlist (off by default)."))
                .arg(Arg::new("token-file").long("token-file").value_name("file").help("Bearer token and HMAC key used to verify a provider's signed manifest.")),
        )
        .subcommand(
            Command::new("verify")
                .about("Verify a snapshot against the pins (anchor, checksums, trailer, proofs, state root) and install nothing. Touches no datadir; exit 0 only when every check passes.")
                .arg(Arg::new("in").long("in").required(true).value_name("file|url").help("Local snapshot file, or an https:// URL (http:// is only allowed on loopback)."))
                .arg(Arg::new("checksum").long("checksum").value_name("sha256:hex").help("Required for a URL: SHA-256 of the completed file (sha256:<64 hex>). An interrupted download resumes into the same dest; a wrong checksum is refused."))
                .arg(Arg::new("pins").long("pins").required(true).value_name("file"))
                .arg(Arg::new("staging").long("staging").value_name("dir").help("Directory for the temporary copy of the chunks read (default: the system temporary directory)."))
                .arg(secs("max-age-cap"))
                .arg(net().required(true)),
        )
        .subcommand(
            Command::new("manifest")
                .about("Write a BitTorrent metainfo (.torrent: BEP-3 SHA-1 pieces, BEP-19 url-list web seeds) for a snapshot file, so a node can fetch it piece by piece from plain HTTP hosts. A tracker is not written by this command; a metainfo from another tool may carry one.")
                .arg(Arg::new("in").long("in").required(true).value_name("file").help("Snapshot file. Its name may hold only ASCII letters, digits, '.', '_' and '-'."))
                .arg(Arg::new("out").long("out").required(true).value_name("file").help("The .torrent file to write."))
                .arg(Arg::new("url").long("url").required(true).action(ArgAction::Append).value_name("url").help("Web seed URL of the whole file; a URL ending in / gets the file name appended. Repeat for more seeds."))
                .arg(Arg::new("piece-len").long("piece-len").value_name("bytes").help("Piece length (default 4194304, at most 67108864).")),
        )
        .subcommand(
            Command::new("seed")
                .about("Seed a snapshot file to BitTorrent peers. The file is checked against the piece hashes of the .torrent first and nothing is served on a mismatch. Only handshakes for that info-hash are answered. Requests outside the file or above 16 KiB drop the peer. Upload is limited per peer and in total; only a few peers are unchoked. With --announce-staging the seeder tells the trackers of the .torrent that it has the whole file (event=completed, left=0) and repeats every 30 minutes. Runs until stopped. Off unless this command is run.")
                .arg(Arg::new("torrent").long("torrent").required(true).value_name("file").help("Metainfo file."))
                .arg(Arg::new("file").long("file").required(true).value_name("file").help("The snapshot file to serve."))
                .arg(Arg::new("listen").long("listen").value_name("addr").default_value("0.0.0.0:6881").help("TCP address to listen on."))
                .arg(Arg::new("max-conns").long("max-conns").value_name("n").default_value("20").help("Peer connections at once."))
                .arg(Arg::new("unchoke").long("unchoke").value_name("n").default_value("4").help("Peers unchoked at once."))
                .arg(Arg::new("peer-rate").long("peer-rate").value_name("bytes/s").default_value("4194304").help("Upload limit per peer (0: none)."))
                .arg(Arg::new("total-rate").long("total-rate").value_name("bytes/s").default_value("16777216").help("Upload limit in total (0: none)."))
                .arg(Arg::new("announce-staging").long("announce-staging").value_name("dir").help("Announce to the trackers of the .torrent; this directory holds the reply.")),
        )
        .subcommand(
            Command::new("fetch")
                .about("Download a snapshot from the web seeds of a .torrent with HTTP Range requests and from BitTorrent peers (HTTP tracker announce, BEP-3 peer wire, download only; no upload, no DHT). A missing piece comes from whichever source has it. Each piece is checked against its SHA-1 before it is written; a peer that sends a bad piece is banned and a bad piece is refused; a rerun resumes. The assembled file is then verified like `snapshot verify`. Nothing is installed.")
                .arg(Arg::new("torrent").long("torrent").required(true).value_name("file|url").help("Metainfo file, or an https:// URL (http:// only on loopback)."))
                .arg(Arg::new("info-hash").long("info-hash").value_name("hex").help("Pinned info-hash (40 hex digits, from the publisher). A metainfo with another info-hash is refused before anything is downloaded."))
                .arg(Arg::new("out").long("out").required(true).value_name("file").help("Where the verified snapshot is written."))
                .arg(Arg::new("pins").long("pins").required(true).value_name("file"))
                .arg(Arg::new("staging").long("staging").value_name("dir").help("Directory for the temporary copy of the chunks read (default: the system temporary directory)."))
                .arg(secs("max-age-cap"))
                .arg(download_max_arg("snapshot", "2 TiB", true))
                .arg(net().required(true)),
        )
}

pub fn command() -> Command {
    let mut c = Command::new("xone")
        .about("XDC xOneRS execution client")
        .after_help("Task help with working examples: xone tasks (first-follower, dev-chain, accounts, ...)")
        .disable_version_flag(true)
        .subcommand(
            Command::new("tasks")
                .about("Help grouped by task (first follower, dev chain, accounts, snapshot, disk, peers) with working examples and the guide to read.")
                .arg(Arg::new("topic").value_name("topic")),
        )
        .subcommand(Command::new("version").about("Print the version stamp and exit."))
        .subcommand(
            Command::new("setup")
                .about("Guided first-follower setup: collect network, datadir and endpoints, render a config and the next commands, and write them only after confirmation. Cancellation leaves the previous configuration unchanged. A follower plan never enables --mine, so mainnet Gate D stays in force. --plain and NO_COLOR emit no cursor controls.")
                .arg(
                    Arg::new("network")
                        .long("network")
                        .value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES))
                        .help("Built-in network (default: apothem). Mainnet is not qualified and needs --accept-unqualified."),
                )
                .arg(
                    Arg::new("role")
                        .long("role")
                        .default_value("follower")
                        .help("Node role. Only follower is accepted; a producer on a public network waits for Gate D."),
                )
                .arg(
                    Arg::new("install")
                        .long("install")
                        .default_value("bare")
                        .value_parser(clap::builder::PossibleValuesParser::new(["bare", "systemd", "docker"]))
                        .help("How the follower will be installed and started."),
                )
                .arg(Arg::new("datadir").long("datadir").value_name("dir").help("Chain datadir (consensus storage lives under <datadir>/xone)."))
                .arg(Arg::new("workspace").long("workspace").value_name("dir").help("Versioned operator workspace, outside consensus storage (default: ./xone-operator)."))
                .arg(Arg::new("http-addr").long("http-addr").value_name("addr").help("HTTP JSON-RPC bind address (default: 127.0.0.1)."))
                .arg(Arg::new("http-port").long("http-port").value_name("port").help("HTTP JSON-RPC port (default: 8545)."))
                .arg(Arg::new("yes").long("yes").action(clap::ArgAction::SetTrue).help("Apply the rendered config without a confirmation prompt."))
                .arg(Arg::new("dry-run").long("dry-run").action(clap::ArgAction::SetTrue).help("Render the config and next commands; write nothing."))
                .arg(Arg::new("plain").long("plain").action(clap::ArgAction::SetTrue).help("Plain terminal output with no cursor controls (also implied by NO_COLOR)."))
                .arg(Arg::new("events").long("events").value_name("path").help("Write versioned JSON-lines progress events to this file (`-` is stderr). Human output stays separate. Secrets never appear in events."))
                .arg(Arg::new("lang").long("lang").value_name("en|hi|mr").help("Language for human setup guidance. Missing translations fall back to English. Command names, error text, JSON keys and --events output stay the same in every locale. The choice is kept in the operator workspace."))
                .arg(Arg::new("accept-unqualified").long("accept-unqualified").action(clap::ArgAction::SetTrue).help("Plan a follower on a network the support matrix marks not-qualified (mainnet today). Without this flag, xone setup refuses mainnet.")),
        )
        .subcommand(
            Command::new("profile")
                .about("Portable setup profiles without secrets or host paths.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("export")
                        .about("Write a profile of a config file: every host path and secret becomes a <required:KEY> placeholder; paths inside the datadir travel relative to it. No key, keystore or password content is read.")
                        .arg(Arg::new("config").long("config").value_name("file").required(true))
                        .arg(Arg::new("out").long("out").value_name("file").required(true)),
                )
                .subcommand(
                    Command::new("import")
                        .about("Preview a profile's required keys and write a config only once each is given with --set KEY=VALUE, given paths exist here and the result validates (else exit 2, nothing written).")
                        .arg(Arg::new("in").long("in").value_name("file").required(true))
                        .arg(Arg::new("out").long("out").value_name("file").required(true))
                        .arg(Arg::new("set").long("set").value_name("KEY=VALUE").action(ArgAction::Append))
                        .arg(Arg::new("allow-missing").long("allow-missing").action(ArgAction::SetTrue).help("Accept given paths that do not exist yet"))
                        .arg(Arg::new("force").long("force").action(ArgAction::SetTrue).help("Replace an existing --out")),
                ),
        )
        .subcommand(
            Command::new("dumpconfig")
                .about("Print the effective config as TOML.")
                .arg(
                    Arg::new("schema")
                        .long("schema")
                        .action(ArgAction::SetTrue)
                        .help("Print the JSON Schema of the config file instead (docs/config/schema.json)."),
                ),
        )
        .subcommand(
            Command::new("config-diff")
                .about("Preview a config edit before saving it: validates --to, lists each changed setting with its old and new value (secrets redacted) and what applying it takes. Equivalent TOML is no change. With --save a valid --to replaces --from atomically; an invalid one changes nothing (exit 2).")
                .arg(Arg::new("from").long("from").value_name("file").help("The config in use (absent: the defaults)"))
                .arg(Arg::new("to").long("to").value_name("file").required(true).help("The edited config"))
                .arg(Arg::new("save").long("save").action(ArgAction::SetTrue).help("Replace --from with --to when it is valid"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("license")
                .about("Print the project licence, or with --notices the dependencies of this build's lockfile; offline.")
                .arg(
                    Arg::new("notices")
                        .long("notices")
                        .action(ArgAction::SetTrue)
                        .help("List the third-party packages with version, source and checksum."),
                ),
        )
        .subcommand(Command::new("doctor").about("Read-only host checks before a long sync: open-file and address-space limits against the MDBX map, vm.max_map_count, the cgroup memory limit and the datadir's disk headroom. Changes nothing; a value the platform does not expose is reported as unknown. Exit 1 when a check fails."))
        .subcommand(Command::new("checkconfig").about("Validate the effective config (flags, environment, --config file), resolve the genesis and chain spec and check them against the datadir's chain marker, without binding a port or writing anything. Exit 0 when a start would get past the configuration checks, 2 on an invalid setting, 1 on a chain mismatch."))
        .subcommand(
            Command::new("init")
                .about("Write the datadir chain marker from a genesis file and print its hash.")
                .arg(
                    Arg::new("genesis")
                        .value_name("genesis.json")
                        .required(true),
                ),
        )
        .subcommand(
            Command::new("import")
                .about(
                    "Import a geth block file into the datadir (--datadir and the network flags), through the node's block validation and durable commit, from the datadir's head on. --verify-only runs the file through the staged pipeline on an in-memory chain instead and keeps nothing.",
                )
                .arg(Arg::new("file").value_name("file").required(true))
                .arg(
                    Arg::new("verify-only")
                        .long("verify-only")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("network").long("network").value_parser(
                    clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES),
                )),
        )
        .subcommand(
            Command::new("export")
                .about("Write canonical blocks of the datadir as a geth block file. With --input, of an in-memory chain imported from that file instead (verification).")
                .arg(Arg::new("file").value_name("file").required(true))
                .arg(Arg::new("from").value_name("from"))
                .arg(Arg::new("to").value_name("to"))
                .arg(Arg::new("input").long("input").value_name("blockfile"))
                .arg(Arg::new("network").long("network").value_parser(
                    clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES),
                )),
        )
        .subcommand(
            Command::new("bench")
                .about("Offline benchmarks on a scratch datadir (--datadir and the network flags).")
                .subcommand_required(true)
                .subcommand(
                    Command::new("sync")
                        .about("Replay a geth block file (or a directory of era1 files, --chain) into the datadir as the follower imports (group commit, runs of 192 blocks) and print blocks/s, Mgas/s, bytes written per block and the per-stage time of the blocks --from..--to. Blocks below --from are imported untimed. With --witness.keep or --witness.precompute (memory state only) it then makes and keeps the witness of the last 64 blocks, after the timed import, and prints the time per witness and of debug_executionWitness for the head executed, from memory and from the datadir.")
                        .arg(Arg::new("file").value_name("file|dir").required(true))
                        .arg(Arg::new("from").long("from").value_name("block"))
                        .arg(Arg::new("to").long("to").value_name("block")),
                )
                .subcommand(
                    Command::new("big-block")
                        .about("Run heavy payloads built from real history (reth-bb): each payload is the transactions of --merge consecutive stored blocks, run as segments with their own headers on the earlier segments' state, then one state root over the merged diff. Checks every receipt and that root against the stored ones and prints Mgas/s, tx/s and the execute / state-root split per payload. Nothing is written; exit 1 on a mismatch.")
                        .arg(Arg::new("from").long("from").value_name("block").required(true).help("First block of the first payload (at least 1)."))
                        .arg(Arg::new("merge").long("merge").value_name("k").default_value("4").help("Stored blocks per payload."))
                        .arg(Arg::new("count").long("count").value_name("c").default_value("1").help("Payloads, one after another.")),
                )
                .subcommand(
                    Command::new("cold-sload")
                        .about("Execute blocks of cold SLOADs on a datadir written by xone db bloat: each block is calls that read slots no earlier block of the run read, up to the block gas limit. Every block runs on the head state and nothing is committed. Prints one JSON object: open time, p50/p99/max block time, Mgas/s, slots read and bytes read from disk. Takes its own --datadir; the network flags are not used.")
                        .arg(Arg::new("bloat-datadir").long("datadir").value_name("dir").required(true))
                        .arg(Arg::new("blocks").long("blocks").value_name("n").default_value("10")),
                )
                .subcommand(
                    Command::new("build")
                        .about("Build a block on the datadir's head many times and print p50/p99 build time, gas and transactions per block, and the time in pool selection, execution and state root. The pool is filled with signed transactions from generated senders funded in a read overlay; nothing is committed, so every iteration builds on the same parent from the same pool.")
                        .arg(Arg::new("preset").long("preset").value_name("transfers|creates|mixed").default_value("transfers").help("transfers: value transfers to new accounts; creates: contract creations that write 8 storage slots; mixed: both, alternating."))
                        .arg(Arg::new("txs").long("txs").value_name("n").default_value("5000").help("Transactions in the pool."))
                        .arg(Arg::new("senders").long("senders").value_name("n").default_value("500").help("Generated senders the transactions are spread over."))
                        .arg(Arg::new("iterations").long("iterations").value_name("n").default_value("10"))
                        .arg(Arg::new("warmup").long("warmup").value_name("n").default_value("2").help("Untimed builds before the timed ones.")),
                ),
        )
        .subcommand(
            Command::new("import-era")
                .about("Import pre-merge history from era1 files (a directory, or an http(s) URL whose index lists them) into the datadir of an Ethereum network (--chain). Every file is verified (chain links, total difficulty, accumulator root against the root in its name and --accumulators), then each block goes through the node's block validation and durable commit.")
                .arg(download_max_arg("era file", "4GiB", true))
                .arg(Arg::new("source").value_name("dir|url").required(true))
                .arg(Arg::new("accumulators").long("accumulators").value_name("file").help("Known accumulator roots, one 0x root per line in era order; a file whose root differs is refused. Mainnet has a built-in table of the 1,896 full epochs.")),
        )
        .subcommand(
            Command::new("download-era")
                .about("Download era1 history files from a mirror (an https URL, or http on a loopback host, whose index lists them) into a directory. Each file is checked against the sha256 of --checksums or of the mirror's checksums.txt, and a file without one is refused. An interrupted download resumes on the next run. With --import (and --chain) the files are then imported as by import-era.")
                .arg(download_max_arg("era file", "4GiB", true))
                .arg(Arg::new("server").value_name("url").required(true))
                .arg(Arg::new("dir").value_name("dir").required(true))
                .arg(Arg::new("epoch").long("epoch").value_name("range").help("Eras to fetch: a..b, a.., ..b or n (inclusive)."))
                .arg(Arg::new("block").long("block").value_name("range").conflicts_with("epoch").help("Fetch the eras that hold these blocks (8192 blocks an era)."))
                .arg(Arg::new("checksums").long("checksums").value_name("file").help("A pinned checksum list (`<sha256> <name>` per line, or one digest per file in listing order) used instead of the mirror's."))
                .arg(Arg::new("import").long("import").action(clap::ArgAction::SetTrue).help("Import the files after the download.")),
        )
        .subcommand(
            Command::new("init-state")
                .about("Install the state of one block of an Ethereum network (--chain) into an empty datadir from a JSONL state dump (geth `dump --iterative`; first line {\"root\": …}, then one account per line by address or by hashed key). The dump's root must be the block's state root, and the store checks the root of the rows before it writes anything. The datadir then runs as a minimal node from that block; the consensus client drives it on.")
                .arg(Arg::new("state").value_name("jsonl").required(true))
                .arg(Arg::new("block").long("block").value_name("file").required(true).help("The block as RLP [header, transactions, uncles, withdrawals?]."))
                .arg(Arg::new("receipts").long("receipts").value_name("file").help("The block's receipts as an RLP list; required when the block has transactions.")),
        )
        .subcommand(
            Command::new("export-era")
                .about("Write pre-merge blocks of the datadir of an Ethereum network (--chain) as era1 files, one per 8192 blocks, into a directory.")
                .arg(Arg::new("dir").value_name("dir").required(true))
                .arg(Arg::new("from").long("from").value_name("block"))
                .arg(Arg::new("to").long("to").value_name("block")),
        )
        .subcommand(
            Command::new("import-erae")
                .about("Import pre- and post-merge history from EraE noproofs files (.ere / .erae) in a directory into the datadir of an Ethereum network (--chain). With --remote-url, missing epoch files are downloaded from that https mirror (or http on a loopback host) first, checked against --checksums or the mirror's checksums_sha256.txt, and an interrupted download resumes on the next run. Every file is verified (layout, chain links, total difficulty and accumulator when present, and sha256 against --checksums or the directory's checksums_sha256.txt when that file exists), then each block goes through the node's block validation and durable commit. Proof-profile files are refused.")
                .arg(download_max_arg("era file", "4GiB", true))
                .arg(Arg::new("dir").value_name("dir").required(true))
                .arg(Arg::new("from").long("from").value_name("block"))
                .arg(Arg::new("to").long("to").value_name("block").help("Last block included (0 or omitted: no bound)."))
                .arg(Arg::new("checksums").long("checksums").value_name("file").help("A pinned checksum list (`<sha256> <filename>` per line) used instead of the directory's or the mirror's checksums_sha256.txt."))
                .arg(Arg::new("remote-url").long("remote-url").value_name("url").help("Download missing EraE files from this mirror before the import.")),
        )
        .subcommand(
            Command::new("import-era-cl")
                .about("Import post-merge history from consensus-layer .era files (<network>-<era>-<root>.era, as served by beacon-node era mirrors) in a directory into the datadir of an Ethereum network (--chain). The execution payload of each signed beacon block is rebuilt into an execution block whose hash must match the payload's block hash and link to its parent; each block then goes through the node's block validation and durable commit. Beacon signatures and states are not checked. Pre-merge slots carry no execution payload and are skipped.")
                .arg(Arg::new("dir").value_name("dir").required(true))
                .arg(Arg::new("from").long("from").value_name("block"))
                .arg(Arg::new("to").long("to").value_name("block").help("Last block included (0 or omitted: no bound).")),
        )
        .subcommand(
            Command::new("download-erae")
                .about("Download EraE history files (.ere / .erae) from a mirror (an https URL, or http on a loopback host, whose index lists them) into a directory. Each file is checked against the sha256 of --checksums or of the mirror's checksums_sha256.txt, and a file without one is refused. An interrupted download resumes on the next run. With --import (and --chain) the files are then imported as by import-erae. Proof-profile files are refused on import.")
                .arg(download_max_arg("era file", "4GiB", true))
                .arg(Arg::new("server").value_name("url").required(true))
                .arg(Arg::new("dir").value_name("dir").required(true))
                .arg(Arg::new("epoch").long("epoch").value_name("range").help("Eras to fetch: a..b, a.., ..b or n (inclusive)."))
                .arg(Arg::new("block").long("block").value_name("range").conflicts_with("epoch").help("Fetch the eras that hold these blocks (8192 blocks an era)."))
                .arg(Arg::new("checksums").long("checksums").value_name("file").help("A pinned checksum list (`<sha256> <name>` per line, or one digest per file in listing order) used instead of the mirror's."))
                .arg(Arg::new("import").long("import").action(clap::ArgAction::SetTrue).help("Import the files after the download.")),
        )
        .subcommand(
            Command::new("export-erae")
                .about("Write blocks of the datadir of an Ethereum network (--chain) as EraE noproofs files (.ere), one per 8192 blocks, into a directory, including post-merge history. Also writes checksums_sha256.txt.")
                .arg(Arg::new("dir").value_name("dir").required(true))
                .arg(Arg::new("from").long("from").value_name("block"))
                .arg(Arg::new("to").long("to").value_name("block")),
        )
        .subcommand(snapshot())
        .subcommand(account())
        .subcommand(
            Command::new("db")
                .about("Inspect the datadir's database.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("stats")
                        .about("Per-table entries, pages and bytes of chain.mdbx, and the sizes of the segment, journal and checkpoint directories. Read-only; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("metadata")
                        .about("Print what a datadir holds: chain id, network, genesis, schema, head, committed block, finalized and safe hashes, stage checkpoints, archive or full, state window, transaction index floor and frozen segment ranges. Read-only; works while the node runs. A value the datadir does not record prints as unknown.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("One JSON object instead of key: value lines.")),
                )
                .subcommand(
                    Command::new("dump")
                        .about("Write the head state as geth dump --iterative JSONL, the input of xone init-state: a {\"root\"} line, then one account per line in hashed-key order with balance, nonce, root, codeHash, code and storage. Keyed by address and slot where the preimage is stored, else by the hashed key. Read-only; one read transaction (stop the node for a large state).")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("out").long("out").value_name("file").help("Write here instead of stdout."))
                        .arg(Arg::new("start").long("start").value_name("hash").help("First hashed account key (from the next: line of an earlier run)."))
                        .arg(Arg::new("limit").long("limit").value_name("n").help("Stop after n accounts and print the next key; 0 or unset is no limit."))
                        .arg(Arg::new("nocode").long("nocode").action(ArgAction::SetTrue).help("Leave out contract code."))
                        .arg(Arg::new("nostorage").long("nostorage").action(ArgAction::SetTrue).help("Leave out storage.")),
                )
                .subcommand(
                    Command::new("bloat")
                        .about("Write a large synthetic state into an empty datadir on the disk-state store: a dev chain (id 1337) whose genesis holds --accounts reader contracts of --slots-per-account storage slots each, all derived from --seed, so the same flags give the same state and genesis hash. The plan is kept in bloat.json for xone bench cold-sload. The genesis is built in memory (about 100 bytes per slot).")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").required(true))
                        .arg(Arg::new("accounts").long("accounts").value_name("n").default_value("1000"))
                        .arg(Arg::new("slots-per-account").long("slots-per-account").value_name("n").default_value("10000"))
                        .arg(Arg::new("seed").long("seed").value_name("n").default_value("0"))
                        .arg(Arg::new("gas-limit").long("gas-limit").value_name("gas").default_value("30000000").help("Block gas limit of the genesis; cold-sload fills each block to it.")),
                )
                .subcommand(
                    Command::new("segments")
                        .about("List or check the frozen history files (headers, bodies, receipts). Read-only; works while the node runs.")
                        .subcommand_required(true)
                        .subcommand(
                            Command::new("ls")
                                .about("Each segment file with its first and last block, frame count, size and format version.")
                                .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("One JSON object instead of a table.")),
                        )
                        .subcommand(
                            Command::new("verify")
                                .about("Read every frame of every segment file, check its CRC-32C and that each header hashes to the canonical hash in chain.mdbx. A torn tail is allowed only in the active file. Prints each bad frame and exits 1.")
                                .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("One JSON object instead of a table.")),
                        ),
                )
                .subcommand(
                    Command::new("inspect")
                        .about("Dump rows of one chain.mdbx table as hex key/value lines. Read-only; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("table").long("table").value_name("name").required(true))
                        .arg(Arg::new("prefix").long("prefix").value_name("hex").help("Only keys that start with this hex prefix (optional 0x)."))
                        .arg(Arg::new("limit").long("limit").value_name("n").default_value("100")),
                )
                .subcommand(
                    Command::new("checksum")
                        .about("Print a content checksum of one chain.mdbx table, so two hosts can compare a table without copying a datadir. Read-only; works while the node runs. The digest is keccak256 of length-prefixed key/value rows in key order over the selected range.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("table").long("table").value_name("name").required(true))
                        .arg(Arg::new("from").long("from").value_name("hexkey").help("First key included (inclusive, optional 0x)"))
                        .arg(Arg::new("to").long("to").value_name("hexkey").help("Key where the walk stops (exclusive)"))
                        .arg(Arg::new("limit").long("limit").value_name("n").help("Stop after this many rows (summary says truncated)")),
                )
                .subcommand(
                    Command::new("get")
                        .about("Print the value of one key in a chain.mdbx table as hex. Exit 1 if the key is missing. Read-only; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("table").long("table").value_name("name").required(true))
                        .arg(Arg::new("key").long("key").value_name("hex").required(true)),
                )
                .subcommand(
                    Command::new("compact-history")
                        .about("Rewrite closed history segment files below the committed floor as zstd-compressed XSEG v2. The node must not be running.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("compact")
                        .about("Rewrite chain.mdbx without free pages. Takes the datadir lock: the node must be stopped. Replaces the database in place; --keep-old leaves the previous copy as chain.mdbx.old. --if-due skips the work when the last compaction is still within the interval. This is the foreground alternative to --db.autocompact.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("keep-old").long("keep-old").action(ArgAction::SetTrue))
                        .arg(Arg::new("if-due").long("if-due").action(ArgAction::SetTrue).help("Do nothing when the last compaction is still within the interval."))
                        .arg(Arg::new("interval").long("interval").value_name("secs").help("Minimum interval in seconds for --if-due (default 86400).")),
                )
                .subcommand(
                    Command::new("copy")
                        .about("Make a coherent physical copy of chain data for recovery. Copies chain.mdbx (compacted) and non-custody files under <datadir>/xone to <to>/xone, then writes COPY.manifest last. Custody files (nodekey, keystore, safety, jwt, passwords) are not copied, so the destination can be opened as a follower. The node must be stopped, or pass --online for a hot copy.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("to").long("to").value_name("dir").required(true).help("Destination datadir (must be empty or new)."))
                        .arg(Arg::new("chain-id").long("chain-id").value_name("n").help("Chain id recorded in the manifest (default 0)."))
                        .arg(Arg::new("online").long("online").action(ArgAction::SetTrue).help("Copy while the node runs: one read transaction of chain.mdbx fixes the copy point; segment files are cut to its manifest and newer ones left out.")),
                )
                .subcommand(
                    Command::new("backup")
                        .about("Send a chain-data copy made by `db copy` to an object store through the commands of an adapter file (put, get, optional list; $FILE and $NAME in the environment). Files go in sha256-named parts, stored once, so a rerun resumes; MANIFEST.json goes last. No cloud SDK is linked; samples are in ops/backup-adapters/.")
                        .arg(Arg::new("from").long("from").value_name("dir").required(true).help("The copy datadir (holds xone/COPY.manifest)."))
                        .arg(Arg::new("to").long("to").value_name("adapter.toml").required(true))
                        .arg(Arg::new("part-mb").long("part-mb").value_name("n").help("Part size in MiB (default 64).")),
                )
                .subcommand(
                    Command::new("restore")
                        .about("Rebuild a copy from an object store through an adapter file: each part is checked against its sha256 before it is written, then the copy is checked as by verify-copy. A changed byte stops the restore.")
                        .arg(Arg::new("from").long("from").value_name("adapter.toml").required(true))
                        .arg(Arg::new("to").long("to").value_name("dir").required(true).help("New or empty directory.")),
                )
                .subcommand(
                    Command::new("verify-copy")
                        .about("Verify a physical chain-data copy: read <datadir>/xone/COPY.manifest and check every listed file's length and keccak256 digest. Exit 1 if the copy is incomplete or altered.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("recover")
                        .about("Finish MDBX recovery after an unclean stop (kill -9, crash, full disk) of a node that commits without fsync, so the read-only db commands open chain.mdbx again. Opens chain.mdbx read-write with the node's default geometry (its maximum raised to fit a larger file) and closes it: no sync, no network, no replay. Takes the datadir lock, so the node must not be running. Refuses when less than one growth step (64 MiB) is free: free some space first.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("compact-code")
                        .about("Rewrite large Bytecodes rows as bounded compressed records. Legacy and raw rows still read. The node must not be running.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("analyze-code")
                        .about("Write or refresh persisted jumpdest analysis for every Bytecodes row, so a restart can load analysed code without repeating the scan. Damaged code rows are skipped. The node must not be running.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("unwind")
                        .about("Roll a stopped node's chain head back to block N. Uses the same unwind as a peer reorg (Core::unwind_to). Refuses to go below the committed block or above the current head. The node must not be running.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("to").long("to").value_name("n").required(true).help("Block number to become the new head."))
                        .arg(Arg::new("network").long("network").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(["mainnet", "apothem", "devnet", "net2040"])).help("Built-in XDC network of the datadir (default: the network its chain marker records)."))
                        .arg(Arg::new("chain").long("chain").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::EthereumNetwork::NAMES)).conflicts_with("network").help("Built-in Ethereum network of the datadir (default: the network its chain marker records).")),
                )
                .subcommand(
                    Command::new("reconstruct")
                        .about("Rebuild historical post-states from a complete retained block history. Starts at the nearest verified state, replays in bounded batches, writes a versioned frontier atomically, and refuses a gap or a request that would move the frontier backward. The node must be stopped.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("from").long("from").value_name("n").help("First block (default: 0)."))
                        .arg(Arg::new("to").long("to").value_name("n").help("Last block (default: the current head)."))
                        .arg(Arg::new("batch").long("batch").value_name("n").help("Blocks per atomic commit (default 64).")),
                )
                .subcommand(
                    Command::new("prune")
                        .about("Delete bodies, receipts and (via receipts) logs below the configured retention of a stopped datadir. Floors cannot rise into the consensus lookback. The node must not be running.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("history.bodies").long("history.bodies").value_name("n").help("Blocks of bodies to keep; 0 keeps all."))
                        .arg(Arg::new("history.receipts").long("history.receipts").value_name("n").help("Blocks of receipts to keep; 0 keeps all."))
                        .arg(Arg::new("history.logs").long("history.logs").value_name("n").help("RPC log window; receipts on disk follow --history.receipts."))
                        .arg(Arg::new("network").long("network").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(["mainnet", "apothem", "devnet", "net2040"])).help("Built-in XDC network of the datadir (default: the network its chain marker records)."))
                        .arg(Arg::new("chain").long("chain").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::EthereumNetwork::NAMES)).conflicts_with("network").help("Built-in Ethereum network of the datadir (default: the network its chain marker records)."))
                        // test hook: reach the restart-after-header-pruning path on a short chain
                        .arg(Arg::new("test.headers-below").long("test.headers-below").value_name("n").hide(true)),
                )
                .subcommand(
                    Command::new("stage-run")
                        .about("Reproduce one sync stage over a block range on a copy of the datadir. Refuses the original, a live lock, a signer safety record, a missing prerequisite, or a checkpoint that is not from-1. Copies --datadir to --copy first, then runs the stage on the copy.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("copy").long("copy").value_name("dir").required(true).help("Empty destination for the isolated copy; must not already exist."))
                        .arg(Arg::new("stage").long("stage").value_name("name").required(true).help("headers, bodies, senders, execution or finish"))
                        .arg(Arg::new("from").long("from").value_name("n").required(true))
                        .arg(Arg::new("to").long("to").value_name("n").required(true)),
                )
                .subcommand(
                    Command::new("ots-index")
                        .about("The address-appearance index behind --ots.index.")
                        .subcommand_required(true)
                        .subcommand(
                            Command::new("build")
                                .about("Build or rebuild the --ots.index database of a stopped datadir (<datadir>/xone/otsindex) so it covers block 1 to the head, instead of waiting for the background backfill at the next start. Keeps what is already covered: it adds the blocks above the covered range, then the blocks below it, and a rerun continues where an earlier run stopped. --rebuild drops every row first. Indexes the transaction senders, targets and log emitters of each block; with --ots.index.frames it also traces each block and indexes the from and to of every call frame, which needs the parent state of each block, so on a pruned datadir it stops at the first block it cannot trace and exits 1 (the blocks written before it stay). Changing --ots.index.frames drops the rows, as it does at node start. Prints progress to stderr, a summary line to stdout. The node must be stopped.")
                                .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                                .arg(Arg::new("ots.index.frames").long("ots.index.frames").action(ArgAction::SetTrue).help("Also index call-frame from/to (internal calls, trace_filter), as the node flag of the same name."))
                                .arg(Arg::new("rebuild").long("rebuild").action(ArgAction::SetTrue).help("Drop every row first and index all blocks again."))
                                .arg(Arg::new("genesis").long("genesis").value_name("file").help("Genesis JSON of a private chain (as --override.genesis)."))
                                .arg(Arg::new("chainspec").long("chainspec").value_name("file").requires("genesis").help("Fork table of a private chain (as --chainspec).")),
                        ),
                )
                .subcommand(
                    Command::new("scrub")
                        .about("Offline cryptographic check of stored state rows: every HashedAccounts and HashedStorages value is decoded, keys have the expected length, and a damaged row is reported. Read-only; works while the node runs. Exit 1 if any row fails.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("limit").long("limit").value_name("n").help("Stop after this many errors (default 20).")),
                )
                .subcommand(
                    Command::new("re-execute")
                        .about("Run a stored block range again in parallel chunks, each from the state of its first block's parent, and compare gas used and every receipt with the stored ones. Prints one JSON line per bad block and a summary. Stops at the first bad block unless --keep-going. Exit 1 if any block is bad. The node must be stopped.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("from").long("from").value_name("n").required(true).help("First block (at least 1)."))
                        .arg(Arg::new("to").long("to").value_name("n").required(true).help("Last block."))
                        .arg(Arg::new("tasks").long("tasks").value_name("n").help("Worker threads (default 4)."))
                        .arg(Arg::new("chunk").long("chunk").value_name("n").help("Blocks per chunk (default 5000)."))
                        .arg(Arg::new("genesis").long("genesis").value_name("file").help("Genesis JSON of a private chain (as --override.genesis)."))
                        .arg(Arg::new("chainspec").long("chainspec").value_name("file").requires("genesis").help("Fork table of a private chain (as --chainspec)."))
                        .arg(Arg::new("network").long("network").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(["mainnet", "apothem", "devnet", "net2040"])).conflicts_with("genesis").help("Built-in XDC network of the datadir (default: the network its chain marker records)."))
                        .arg(Arg::new("chain").long("chain").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::EthereumNetwork::NAMES)).conflicts_with_all(["network", "genesis"]).help("Built-in Ethereum network of the datadir (default: the network its chain marker records)."))
                        .arg(Arg::new("keep-going").long("keep-going").action(ArgAction::SetTrue).help("List every bad block instead of stopping at the first.")),
                )
                .subcommand(
                    Command::new("reward-backfill")
                        .about("Write the Rewards rows (--store-reward) of epoch switches imported before the flag was on, for blocks --from to --to (default: the whole chain). Each row is recomputed by the code an import runs, from the state of the parent block and the stored signing window, so it needs an archive datadir (--gcmode archive) with bodies and receipts for the window; a pruned datadir is refused. A row that exists is kept unless --overwrite. Each row is its own transaction; run again to resume. The node must be stopped.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("from").long("from").value_name("n").help("First block (default 1)."))
                        .arg(Arg::new("to").long("to").value_name("n").help("Last block (default the head)."))
                        .arg(Arg::new("overwrite").long("overwrite").action(ArgAction::SetTrue).help("Replace a row that exists."))
                        .arg(Arg::new("genesis").long("genesis").value_name("file").help("Genesis JSON of a private chain (as --override.genesis)."))
                        .arg(Arg::new("chainspec").long("chainspec").value_name("file").requires("genesis").help("Fork table of a private chain (as --chainspec).")),
                )
                .subcommand(
                    Command::new("shadow-replay")
                        .about("Run stored blocks under a candidate chain spec and report what its rules would change. Each block runs on the same parent state with the datadir's spec (control, which must reproduce the stored receipts) and with the candidate; the control result is carried forward. Per transaction it compares status, halt reason, return data and logs, per block the net state change without the senders' and fee recipient's balances; gas-only differences are counted. Prints one JSON line per finding and a summary. With --expect, a finding that a rule of the expectations file matches is marked with that rule's id and counted as expected, every other finding is `unexplained`; the summary's findings counts the unexplained ones. Nothing is written. The node must be stopped.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("candidate").long("candidate").value_name("file").required(true).help("The candidate spec: a fork table of one network (--chainspec format) or a geth genesis JSON, for the datadir's chain id."))
                        .arg(Arg::new("from").long("from").value_name("n").required(true).help("First block (at least 1)."))
                        .arg(Arg::new("to").long("to").value_name("n").required(true).help("Last block."))
                        .arg(Arg::new("out").long("out").value_name("file").help("Also write the findings and the summary as one JSON file."))
                        .arg(Arg::new("expect").long("expect").value_name("file").help("Expectations of the fork (conformance/shadow/<fork>.toml): [[rule]] tables with an id and matchers kind, to, create, from_block, to_block, detail. A rule with no matcher is refused."))
                        .arg(Arg::new("fail-on-unexplained").long("fail-on-unexplained").action(ArgAction::SetTrue).help("Exit 1 when a finding is not explained by an expectation rule (every finding, without --expect)."))
                        .arg(Arg::new("genesis").long("genesis").value_name("file").help("Genesis JSON of a private chain (as --override.genesis)."))
                        .arg(Arg::new("chainspec").long("chainspec").value_name("file").requires("genesis").help("Fork table of a private chain (as --chainspec).")),
                )
                .subcommand(
                    Command::new("verify-state")
                        .about("Recompute the head state root from the stored HashedAccounts and HashedStorages rows and compare it with the head header's state root. Opens the store read-only. Exit 1 on a mismatch or an unreadable row.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("orphans")
                        .about("Count storage rows whose account is not in the account table; with --code also the bytecode rows no account of the head state names. Read-only, bounded, removes nothing; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("code").long("code").action(ArgAction::SetTrue))
                        .arg(Arg::new("sample").long("sample").value_name("n").help("Examples to list (default 10).")),
                )
                .subcommand(
                    Command::new("usage")
                        .about("All node-related disk use in one report: the datadir, its parts, the external segment tree and any extra --path (staging, logs, volumes), with apparent and allocated bytes; missing or unreadable paths are named. Read-only.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("ancient").long("datadir.ancient").value_name("dir"))
                        .arg(Arg::new("path").long("path").value_name("dir").action(ArgAction::Append)),
                )
                .subcommand(
                    Command::new("preimages")
                        .about("Export or import the address and slot preimages, independently of chain data: a versioned file of length-prefixed records, each checked against its keccak.")
                        .subcommand_required(true)
                        .subcommand(
                            Command::new("export")
                                .about("Stream every preimage of the datadir to a file. Read-only; works while the node runs.")
                                .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                                .arg(Arg::new("out").long("out").value_name("file").required(true)),
                        )
                        .subcommand(
                            Command::new("import")
                                .about("Add the preimages of a file to the datadir; ones already present are counted and kept, a damaged or truncated file is refused.")
                                .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                                .arg(Arg::new("in").long("in").value_name("file").required(true)),
                        ),
                )
                .subcommand(
                    Command::new("inspect-trie")
                        .about("Shape of the persisted state tries, read-only and streamed: account-trie nodes per depth with their bytes, storage-trie totals, and the contracts with the largest storage tries. Memory is bounded by --top whatever the state size; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("top").long("top").value_name("n").default_value("20").help("Contracts ranked by storage-trie bytes"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("One JSON document instead of the table")),
                )
                .subcommand(
                    Command::new("trie-stored")
                        .about("TrieNodes as stored, read-only: its layout (DUP_SORT or unique keys), its rows, the rows stored as packed branches (mask and hashes), and the bytes of the stored values. One JSON line; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("changes")
                        .about("Changes of one account, or one storage slot with --slot, over a block range, read-only: one JSON line per changing block with the value before and after it, then a summary. Reads the archive history index when the datadir has one, else the retained changesets; works while the node runs.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("address").long("address").value_name("0x..").required(true))
                        .arg(Arg::new("slot").long("slot").value_name("0x..").help("Storage slot (32-byte hex); without it the account itself"))
                        .arg(Arg::new("from").long("from").value_name("n").default_value("0").help("First block (inclusive)"))
                        .arg(Arg::new("to").long("to").value_name("n").help("Last block (inclusive); default the newest"))
                        .arg(Arg::new("limit").long("limit").value_name("n").default_value("100").help("At most this many changes (summary says truncated)")),
                )
                .subcommand(
                    Command::new("diff")
                        .about("Compare the rows of two datadirs' chain.mdbx, read-only: one JSON line per changed, missing_right or extra_right row, then a summary. Different schema or genesis gives one incompatible line and exit 3; differences exit 1; identical exit 0.")
                        .arg(Arg::new("left").long("left").value_name("datadir").required(true))
                        .arg(Arg::new("right").long("right").value_name("datadir").required(true))
                        .arg(Arg::new("table").long("table").value_name("name").action(ArgAction::Append).help("Table to compare (repeatable); default all"))
                        .arg(Arg::new("from").long("from").value_name("hexkey").help("First key compared (inclusive)"))
                        .arg(Arg::new("to").long("to").value_name("hexkey").help("Key where comparison stops (exclusive)"))
                        .arg(Arg::new("max-diffs").long("max-diffs").value_name("n").default_value("100").help("Stop after this many difference lines (summary says truncated)")),
                ),
        )
        .subcommand(
            Command::new("evm")
                .about("EVM tools on the xOneRS executor.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("t8n")
                        .about("geth's state transition tool (t8n): apply the transactions of --input.txs to --input.alloc in the block of --input.env and write the result and the post alloc in geth's formats. Frontier to ConstantinopleFix, txs.rlp input (the standalone EVM tool issue part 1). Exit codes as geth: 2 EVM, 3 config, 10 JSON, 11 IO, 12 RLP.")
                        .args(
                            [
                                ("input.alloc", "alloc.json"),
                                ("input.env", "env.json"),
                                ("input.txs", "txs.rlp"),
                                ("state.fork", "GrayGlacier"),
                                ("state.chainid", "1"),
                                ("state.reward", "0"),
                                ("output.basedir", ""),
                                ("output.result", "result.json"),
                                ("output.alloc", "alloc.json"),
                            ]
                            .map(|(n, d)| {
                                Arg::new(n)
                                    .long(n)
                                    .value_name("value")
                                    .default_value(d)
                                    .allow_hyphen_values(true)
                            }),
                        )
                        .arg(
                            Arg::new("state.eth")
                                .long("state.eth")
                                .action(ArgAction::SetTrue)
                                .help("Use Ethereum fork rules so official EEST fixtures can run."),
                        ),
                )
                .subcommand(
                    Command::new("statetest")
                        .about("Run a GeneralStateTests / EEST state_test fixture and print geth's [{name,pass,fork,stateRoot}] line. With --state.eth, Istanbul and later run under Ethereum rules. Exit 1 if a case fails or none ran.")
                        .arg(Arg::new("file").value_name("fixture.json").required(true))
                        .arg(
                            Arg::new("state.chainid")
                                .long("state.chainid")
                                .value_name("value")
                                .default_value("1"),
                        )
                        .arg(
                            Arg::new("state.eth")
                                .long("state.eth")
                                .action(ArgAction::SetTrue)
                                .help("Use Ethereum fork rules (EIP-2028 at Istanbul, EIP-2929 at Berlin, no XDCx precompiles) so official EEST fixtures can run."),
                        )
                        .arg(
                            Arg::new("json")
                                .long("json")
                                .action(ArgAction::SetTrue)
                                .help("Print the EIP-3155 trace of each case to stderr, one JSON object per opcode, then {\"output\",\"gasUsed\"} and {\"stateRoot\"}, as geth's `evm statetest --json` (the goevmlab xone driver)."),
                        ),
                )
                .subcommand(
                    Command::new("blocktest")
                        .about("Run a BlockchainTests fixture and print geth's [{name,pass,fork}] line. With --state.eth, Istanbul and later run under Ethereum rules. Block RLP uses this client's header encoding. Exit 1 if a case fails or none ran.")
                        .arg(Arg::new("file").value_name("fixture.json").required(true))
                        .arg(
                            Arg::new("state.chainid")
                                .long("state.chainid")
                                .value_name("value")
                                .default_value("1"),
                        )
                        .arg(
                            Arg::new("state.eth")
                                .long("state.eth")
                                .action(ArgAction::SetTrue)
                                .help("Use Ethereum fork rules so official EEST fixtures can run."),
                        )
                        .arg(
                            Arg::new("exec.parallel")
                                .long("exec.parallel")
                                .action(ArgAction::SetTrue)
                                .help("Run each block that has a blockAccessList on the BAL-scheduled parallel path; a mismatch falls back to serial."),
                        ),
                )
                .subcommand(
                    Command::new("t9n")
                        .visible_alias("transaction")
                        .about("Run EEST transaction_tests fixtures (geth evm t9n): per fork, decode the bytes, recover the sender, compute the hash and intrinsic gas, apply the fork's validity rules and compare with the fixture. One JSON row per case on stdout; exit 1 when a case fails.")
                        .arg(Arg::new("file").required(true).value_name("file|dir").help("A fixture file or a directory of them."))
                        .arg(Arg::new("state.chainid").long("state.chainid").value_name("id").default_value("1"))
                        .arg(Arg::new("state.eth").long("state.eth").action(clap::ArgAction::SetTrue).help("Accepted for the EEST gate; t9n always applies Ethereum rules.")),
                )
                .subcommand(
                    Command::new("run")
                        .about("Run EVM bytecode under the rules of a network and block (or an Ethereum fork) and print the return data, the gas used and the status; --trace prints each step, --bench times repeated runs (geth evm run).")
                        .arg(Arg::new("code").value_name("hex").help("The bytecode, hex."))
                        .args(
                            [
                                ("codefile", "File with the bytecode as hex; - reads stdin."),
                                ("input", "Call data, hex (default empty)."),
                                ("gas", "Gas limit of the call (default 10000000)."),
                                ("value", "Value sent, wei (default 0)."),
                                ("sender", "Caller address."),
                                ("receiver", "Address that holds the code."),
                                ("chain", "Built-in network whose rules apply (default mainnet)."),
                                ("block", "Block number whose rules apply (default: past every scheduled fork)."),
                                ("fork", "Ethereum fork name (Frontier to Amsterdam) with Ethereum rules, instead of --chain/--block."),
                            ]
                            .map(|(n, h)| Arg::new(n).long(n).value_name("value").help(h).allow_hyphen_values(true)),
                        )
                        .args(
                            [
                                ("create", "Run the code as init code (a contract creation)."),
                                ("trace", "Print a step trace (pc, op, gas, cost, depth, stack)."),
                                ("bench", "Repeat the run (at least 10 times, about 1 s) and print the time per run."),
                                ("json", "Print one JSON object."),
                            ]
                            .map(|(n, h)| Arg::new(n).long(n).help(h).action(clap::ArgAction::SetTrue)),
                        ),
                )
                .subcommand(
                    Command::new("witness")
                        .about("Export a block execution witness or replay a block from one, without the original database.")
                        .subcommand_required(true)
                        .subcommand(
                            Command::new("export")
                                .about("Execute a t8n-style prestate and write a versioned XEW1 witness JSON.")
                                .args(
                                    [
                                        ("input.alloc", "alloc.json"),
                                        ("input.env", "env.json"),
                                        ("input.txs", "txs.rlp"),
                                        ("state.fork", "Frontier"),
                                        ("state.chainid", "1"),
                                        ("output", "witness.json"),
                                    ]
                                    .map(|(n, d)| {
                                        Arg::new(n)
                                            .long(n)
                                            .value_name("value")
                                            .default_value(d)
                                            .allow_hyphen_values(true)
                                    }),
                                ),
                        )
                        .subcommand(
                            Command::new("replay")
                                .about("Replay a witness file with no other state and print the roots and receipts. A missing required item is a non-zero exit.")
                                .arg(Arg::new("input").long("input").value_name("witness.json").default_value("witness.json"))
                                .arg(Arg::new("state.fork").long("state.fork").value_name("fork").default_value("Frontier"))
                                .arg(Arg::new("state.chainid").long("state.chainid").value_name("n").default_value("1")),
                        ),
                )
                .subcommand(
                    Command::new("opcode-perf")
                        .about("Run the adversarial opcode and precompile corpus: check each fixture's correctness oracle, then print cold/warm gas-normalized timings, variance, input shape, and machine/build provenance. No cross-chain speed claim is made.")
                        .arg(
                            Arg::new("corpus")
                                .long("corpus")
                                .value_name("corpus.json")
                                .default_value("conformance/vectors/opcode-perf/corpus.json"),
                        )
                        .arg(
                            Arg::new("repeats")
                                .long("repeats")
                                .value_name("n")
                                .default_value("5")
                                .help("Timed runs per fixture in each of the cold and warm modes"),
                        ),
                ),
        )
        .subcommand(p2p())
        .subcommand(network())
        .subcommand(
            Command::new("sync-status")
                .about("Show a running node's sync progress over its RPC: empty, syncing (block, target, %), caught up or stale head, and why it is not progressing.")
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545"))
                .arg(Arg::new("interval").long("interval").value_name("secs").default_value("10"))
                .arg(Arg::new("count").long("count").value_name("n").default_value("1").help("Samples to print; 0 watches until interrupted (two or more detect no progress)"))
                .arg(Arg::new("max-age").long("max-age").value_name("secs").default_value("60").help("A head older than this is stale"))
                .arg(Arg::new("json").long("json").action(clap::ArgAction::SetTrue).help("One JSON object per sample: stage (empty, syncing, caught-up, stale-head, no-progress or unreachable), head, head_time, head_age_s, target, behind, peers")),
        )
        .subcommand(
            Command::new("verify")
                .about("Verify chain blocks without holding the state.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("stateless")
                        .about("Check a range of blocks from RPC endpoints: fetch each block and its debug_executionWitness, execute it on the witness only, compare the state root, receipts root, gas used and bloom with the header, and check that the headers link by parent hash from a trusted anchor hash and that the validators made them (XDPoS V1 seals, V2 quorum certificates and leader signatures, from the masternodes of the anchor's epoch). One JSON line per block in --report; a failed block is recorded and the run goes on. Exit 0 when every block is ok, 1 when one failed, 2 on a bad argument or an unusable endpoint. No code cache or --follow yet.")
                        .arg(Arg::new("rpc").long("rpc").value_name("url").action(clap::ArgAction::Append).required(true).help("Endpoint that serves the blocks (repeatable; tried in order). http:// or https:// (certificate checked against the built-in web roots, plus --tls-ca)."))
                        .arg(Arg::new("witness-rpc").long("witness-rpc").value_name("url").action(clap::ArgAction::Append).help("Endpoint that serves debug_executionWitness (repeatable; default: --rpc)."))
                        .arg(Arg::new("anchor").long("anchor").value_name("0xhash").conflicts_with("block-list").help("Trusted hash of block --from minus 1; the first block must name it as its parent. Required on a first run (a progress file in --data-dir replaces it)."))
                        .arg(Arg::new("from").long("from").value_name("n").conflicts_with("block-list").help("First block (at least 1). Required on a first run; a resumed run starts after the progress file."))
                        .arg(Arg::new("to").long("to").value_name("n").conflicts_with("block-list").help("Last block (default: the head of the first --rpc that answers)."))
                        .arg(Arg::new("data-dir").long("data-dir").value_name("dir").conflicts_with("block-list").help("Keep progress.json here (temp file and rename): the last block of a contiguous run of ok blocks and its hash. A run that finds it resumes after that block."))
                        .arg(Arg::new("block-list").long("block-list").value_name("file").help("Verify only the blocks in this file (numbers or a-b ranges, separated by newlines, spaces or commas; # starts a comment). No anchor: the headers are not linked or sealed, and the summary says anchored false."))
                        .arg(Arg::new("tls-ca").long("tls-ca").value_name("file.pem").help("Also trust the CA certificates in this PEM file for https endpoints (a private CA)."))
                        .arg(Arg::new("code-cache-mb").long("code-cache-mb").value_name("mb").default_value("256").help("With --data-dir and --state proofs: keep fetched contract code in <data-dir>/codes, at most this many MB (least recently used files go first); every file is checked against its code hash on read. 0 turns the cache off."))
                        .arg(Arg::new("rps").long("rps").value_name("n").help("At most n RPC calls per second in all, over every worker (default: no limit)."))
                        .arg(Arg::new("workers").long("workers").value_name("n").help("Parallel workers (default: the cores of this machine)."))
                        .arg(Arg::new("timeout").long("timeout").value_name("secs").default_value("30").help("Per RPC call."))
                        .arg(Arg::new("report").long("report").value_name("file.jsonl").help("Write one JSON line per block, in block order."))
                        .arg(Arg::new("state").long("state").value_parser(clap::builder::PossibleValuesParser::new(["witness", "proofs"])).default_value("witness").help("Where the witness comes from: witness (debug_executionWitness of --witness-rpc) or proofs (built from a prestateTracer trace, batched eth_getProof and eth_getCode of --witness-rpc at the parent block; every proof is checked against the parent state root; accesses the trace missed are fetched one by one and counted)."))
                        .arg(Arg::new("follow").long("follow").action(ArgAction::SetTrue).conflicts_with_all(["to", "block-list"]).help("Keep going: when the run reaches the head, poll it (--poll) and verify new blocks as they come. Stops with exit 1 at the first block that is not ok, with the progress file at the last ok block. A reorg below the last block checked is found by hash; the run goes back to the last block both chains share (within 256 blocks), checks the new blocks and lowers the progress pointer."))
                        .arg(Arg::new("poll").long("poll").value_name("secs").help("With --follow: seconds between looks at the head (default 2)."))
                        .arg(Arg::new("no-seal-check").long("no-seal-check").action(ArgAction::SetTrue).help("Do not check the validators' seals and certificates on the headers (needed for a chain without XDPoS seals, such as a subnet; the blocks then prove only that their headers link)."))
                        .arg(Arg::new("network").long("network").value_parser(clap::builder::PossibleValuesParser::new(["mainnet", "apothem", "devnet", "net2040"])).help("Built-in XDC network (default: the node default)."))
                        .arg(Arg::new("genesis").long("genesis").value_name("file").help("Genesis file of a private chain."))
                        .arg(Arg::new("chainspec").long("chainspec").value_name("file").requires("genesis").help("Fork table of a private chain (as --chainspec of the node).")),
                ),
        )
        .subcommand(
            Command::new("invariants")
                .about("Check the rules of the XDC system contracts (0x88 validator, 0x89 block signer, 0x90 randomize) at one block through view calls over a node's RPC; each rule has an ID and its contract source and is reported pass or fail with the values read. Exit 1 when one fails, 2 when the node cannot be read.")
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545"))
                .arg(Arg::new("block").long("block").value_name("number|hash|tag").default_value("latest").help("The block to check; its hash pins every read"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
        )
        .subcommand(
            Command::new("wallet-info")
                .about("Print the wallet_addEthereumChain (EIP-3085) descriptor of a running node after checking over its RPC that it serves the intended chain; a mismatch exports nothing (exit 2). Credentials, query and fragment never enter the exported URL.")
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("The node's RPC, used only for the check"))
                .arg(Arg::new("public-url").long("public-url").value_name("url").help("The RPC URL the wallet should use (default: --rpc)"))
                .arg(Arg::new("chain-id").long("chain-id").value_name("n").conflicts_with("network"))
                .arg(Arg::new("network").long("network").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES))),
        )
        .subcommand(
            Command::new("rpc")
                .about("Tools for an RPC endpoint.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("check")
                        .about("Read-only check of an RPC endpoint before an application uses it: chain id (--network or --chain-id), client version, modules, and each required method probed without parameters. A wrong chain is exit 2; an unreachable endpoint or a missing required method is exit 1 and no ready report. Credentials in the URL are neither sent nor printed.")
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545"))
                        .arg(Arg::new("chain-id").long("chain-id").value_name("n").conflicts_with("network"))
                        .arg(Arg::new("network").long("network").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES)))
                        .arg(Arg::new("require").long("require").value_name("m1,m2").help("Methods the application needs (default: the usual read and send set)")),
                ),
        )
        .subcommand(
            Command::new("attach")
                .about("Connect a line REPL to a running node over IPC (default <datadir>/xone.ipc) or --rpc, mapping geth-console calls such as eth.blockNumber and XDPoS.getMasternodes() to JSON-RPC. No JavaScript engine: method calls and literals only. --exec runs one command and exits 1 on an RPC error.")
                .arg(Arg::new("endpoint").value_name("ipc-or-url").help("IPC path or http:// URL (default: <datadir>/xone.ipc)"))
                .arg(Arg::new("datadir").long("datadir").value_name("dir").help("Datadir whose xone.ipc is used when no endpoint is given (default: xone-data)"))
                .arg(Arg::new("ipcpath").long("ipcpath").value_name("path").help("IPC socket path"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").help("HTTP JSON-RPC endpoint instead of IPC"))
                .arg(Arg::new("exec").long("exec").value_name("cmd").help("Run this command and exit")),
        )
        .subcommand(
            Command::new("rpcdaemon")
                .about("Run a read-only JSON-RPC worker in a separate process against the node's authenticated pinned state service. Killing this process does not stop the node. Remote access requires --rpc.state-token (or <datadir>/rpc-state.token). Stale view IDs after a reorg are refused.")
                .arg(Arg::new("rpc.state-url").long("rpc.state-url").value_name("addr-or-path").required(true).help("State service address (host:port) or Unix socket path"))
                .arg(Arg::new("rpc.state-token").long("rpc.state-token").value_name("token").help("Shared token; default is <datadir>/rpc-state.token"))
                .arg(Arg::new("datadir").long("datadir").value_name("dir").help("Datadir used to find rpc-state.token (default: xone-data)"))
                .arg(Arg::new("http.addr").long("http.addr").value_name("addr").help("HTTP listen address (default 127.0.0.1)"))
                .arg(Arg::new("http.port").long("http.port").value_name("port").help("HTTP listen port (default 8545)")),
        )
        .subcommand(
            Command::new("upgrade")
                .about("Stage a signed upgrade binary, switch at a halt height, or roll back.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("prepare")
                        .about("Verify a release signature and checksum and stage the binary under <datadir>/upgrades/<name>/")
                        .arg(Arg::new("binary").required(true).value_name("binary").help("Path to the new xone binary"))
                        .arg(Arg::new("at").long("at").required(true).value_name("block").help("Fork/halt block height for the switch"))
                        .arg(Arg::new("name").long("name").value_name("name").help("Upgrade name (default: block-<at>)"))
                        .arg(Arg::new("sums").long("sums").value_name("SHA256SUMS").help("Release SHA256SUMS manifest that lists <binary> (required unless --gpg)"))
                        .arg(Arg::new("sig").long("sig").value_name("file").help("Signature of --sums: minisign (default <sums>.minisig), or with --gpg a detached GPG signature of --sums or the binary"))
                        .arg(Arg::new("pubkey").long("pubkey").value_name("file").help("minisign public key file (default: the pinned release key keys/xone-release.minisign.pub, built in)"))
                        .arg(Arg::new("gpg").long("gpg").action(ArgAction::SetTrue).help("Verify a packager GPG signature (--sig, --keyring) instead of the minisign release signature"))
                        .arg(Arg::new("keyring").long("keyring").value_name("pub.gpg").requires("gpg").help("With --gpg: public key file to import into an isolated GPG keyring"))
                        .arg(Arg::new("sha256").long("sha256").value_name("hex").help("Expected SHA-256 digest of <binary>"))
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Node datadir"))
                        .arg(Arg::new("force").long("force").action(ArgAction::SetTrue).help("Replace an existing staged upgrade plan"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
                )
                .subcommand(
                    Command::new("status")
                        .about("Print the staged or active upgrade plan")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Node datadir"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
                )
                .subcommand(
                    Command::new("rollback")
                        .about("Roll back the upgrade plan to the previous binary without touching xone/safety/")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Node datadir"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
                )
                .subcommand(
                    Command::new("run")
                        .about("Supervise a node across a staged --halt.block upgrade and switch binaries when it exits at the halt (code 6)")
                        .after_help("Not for validators: with a staged plan, a node that mines (--mine, XONE_MINE, GETH_MINE or mine in the --config file, resolved as the node does) is refused before it starts (exit 78), because the node refuses --halt.block with --mine. Upgrade a validator at a fork height by a manual stop at the halt height, binary swap and start (ops/upgrade-rollback.md), or by the binary's own fork gate.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Node datadir"))
                        .arg(Arg::new("bin").long("bin").value_name("path").help("xone binary for a first upgrade or no plan (default: current executable); a staged plan with a previousBinary runs that"))
                        .arg(Arg::new("auto-rollback").long("auto-rollback").action(ArgAction::SetTrue).help("Automatically roll back to previousBinary if the upgraded binary exits non-zero (not when a signal killed it)"))
                        .arg(Arg::new("args").num_args(0..).trailing_var_arg(true).allow_hyphen_values(true).help("Arguments passed to the supervised xone process")),
                ),
        )
        .subcommand(
            Command::new("signer")
                .about("Switch or clear a running node's validator signing identity over local IPC without a restart.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("set-identity")
                        .about("Load a local keystore or remote signer URL onto a running node over IPC")
                        .arg(Arg::new("source").required(true).value_name("keystore-or-url").help("Local keystore v3 file path or remote signer http(s) URL"))
                        .arg(Arg::new("password").long("password").value_name("file").help("Password file (mode 0600) for a local keystore"))
                        .arg(Arg::new("address").long("address").value_name("0xADDR").help("Expected signer address when using a remote signer URL"))
                        .arg(Arg::new("handover").long("handover").value_name("secs").value_parser(clap::value_parser!(u64)).help("Planned key handover: wait this many seconds (0 = none) instead of the quiet window; a signature of the key seen from another peer still closes the fence for the full window"))
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Datadir containing xone.ipc"))
                        .arg(Arg::new("ipcpath").long("ipcpath").value_name("path").help("IPC socket path (default: <datadir>/xone.ipc)"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
                )
                .subcommand(
                    Command::new("clear-identity")
                        .about("Clear the active signing identity and put the node into standby/follow mode over IPC")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Datadir containing xone.ipc"))
                        .arg(Arg::new("ipcpath").long("ipcpath").value_name("path").help("IPC socket path (default: <datadir>/xone.ipc)"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
                ),
        )
        .subcommand(
            Command::new("exit")
                .about("Stop a running node gracefully, optionally waiting for a safe restart window with no upcoming validator turn or epoch switch.")
                .arg(Arg::new("wait-for-restart-window").long("wait-for-restart-window").action(ArgAction::SetTrue).help("Poll xone_restartWindow over IPC until idleSeconds >= --min-idle"))
                .arg(Arg::new("min-idle").long("min-idle").value_name("secs").default_value("30").help("Minimum idle seconds required before stopping a validator"))
                .arg(Arg::new("timeout").long("timeout").value_name("secs").default_value("600").help("Maximum seconds to wait for a restart window"))
                .arg(Arg::new("interval").long("interval").value_name("secs").default_value("1").help("Polling interval in seconds"))
                .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Datadir containing xone.ipc and xone.pid"))
                .arg(Arg::new("ipcpath").long("ipcpath").value_name("path").help("IPC socket path (default: <datadir>/xone.ipc)"))
                .arg(Arg::new("pid").long("pid").value_name("pid").help("Override target process ID"))
                .arg(Arg::new("dry-run").long("dry-run").action(ArgAction::SetTrue).help("Wait for the window and print it without sending SIGTERM"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
        )
        .subcommand(
            Command::new("wait-ready")
                .about("Wait for a running node to be ready (RPC up, right network, not syncing) with a deadline; exit 0 ready, 1 timeout, 2 wrong network.")
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545"))
                .arg(Arg::new("readyz").long("readyz").value_name("url").help("Also require this /readyz endpoint to answer 200"))
                .arg(Arg::new("chain-id").long("chain-id").value_name("n").conflicts_with("network"))
                .arg(Arg::new("network").long("network").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES)))
                .arg(Arg::new("timeout").long("timeout").value_name("secs").default_value("300"))
                .arg(Arg::new("interval").long("interval").value_name("secs").default_value("2"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print the final status as one JSON line")),
        )
        .subcommand(
            Command::new("dumpgenesis")
                .about("Print the genesis JSON of a built-in network (geth dumpgenesis).")
                .arg(
                    Arg::new("network")
                        .long("network")
                        .required(true)
                        .value_parser(clap::builder::PossibleValuesParser::new(
                            xone_chainspec::Network::NAMES,
                        )),
                ),
        )
        .subcommand(
            Command::new("completions")
                .about("Print the shell completion script for bash, zsh or fish (also in docs/cli/completions).")
                .arg(
                    Arg::new("shell")
                        .required(true)
                        .value_parser(["bash", "zsh", "fish"]),
                ),
        )
        .subcommand(Command::new("manpage").about("Print the xone(1) manual page as roff (also docs/cli/xone.1)."))
        .subcommand(
            Command::new("genesis-hash")
                .about("Print the genesis block hash of a built-in network.")
                .arg(
                    Arg::new("network")
                        .long("network")
                        .required(true)
                        .value_parser(clap::builder::PossibleValuesParser::new(
                            xone_chainspec::Network::NAMES,
                        )),
                ),
        );
    for x in FLAGS {
        let mut a = Arg::new(x.name)
            .long(x.name)
            .aliases(x.aliases.iter().chain(x.deprecated))
            .help(x.meaning);
        a = match x.value {
            Some(v) => a.value_name(v).num_args(1).action(ArgAction::Set),
            // geth bools: `-http`, `-http=false`
            None => a
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("true")
                .action(ArgAction::Set),
        };
        if x.name == "version" {
            a = a.short('V');
        }
        c = c.arg(a);
    }
    c
}

/// The completion script of `shell` (`bash`, `zsh` or `fish`), generated from [`command`] so
/// every flag and subcommand is in it. `None` for another shell.
pub fn completion(shell: &str) -> Option<Vec<u8>> {
    use clap_complete::Shell;
    let sh = match shell {
        "bash" => Shell::Bash,
        "zsh" => Shell::Zsh,
        "fish" => Shell::Fish,
        _ => return None,
    };
    let mut out = Vec::new();
    clap_complete::generate(sh, &mut command(), "xone", &mut out);
    Some(out)
}

/// The `xone(1)` manual page as roff, generated from [`command`].
pub fn manpage() -> Vec<u8> {
    let mut out = Vec::new();
    // writing into a Vec cannot fail
    let _ = clap_mangen::Man::new(command()).render(&mut out);
    out
}

/// the size limit of a downloading command. `always`: the limit applies even when the
/// server declares a length (the file is read whole into memory).
fn download_max_arg(what: &str, default: &str, always: bool) -> Arg {
    let when = if always {
        "it applies to every download"
    } else {
        "it applies when the server declares no length (a declared length is the limit otherwise)"
    };
    Arg::new("download.max-size")
        .long("download.max-size")
        .value_name("size")
        .help(format!(
            "Largest {what} to download, in bytes or with a K, M, G or T suffix (default {default}); {when}."
        ))
}

/// `docs/cli/commands.md` (an index) and one page per subcommand under
/// `docs/cli/commands/`, each the subcommand's `--help` from the clap tree, so a new command or
/// argument shows in the docs diff. Paths are relative to `docs/cli`.
#[cfg(test)]
pub fn command_pages() -> Vec<(String, String)> {
    fn walk(
        c: &Command,
        path: &str,
        depth: usize,
        index: &mut String,
        out: &mut Vec<(String, String)>,
    ) {
        for sub in c.get_subcommands().filter(|s| !s.is_hide_set()) {
            let name = format!("{path} {}", sub.get_name());
            let file = format!("commands/{}.md", name.replace(' ', "-"));
            let about = sub
                .get_about()
                .map(|a| a.to_string().lines().next().unwrap_or_default().to_owned())
                .unwrap_or_default();
            index.push_str(&format!(
                "{}- [`{name}`]({file}): {about}\n",
                "  ".repeat(depth)
            ));
            let help = sub.clone().bin_name(&name).render_long_help().to_string();
            let help: String = help
                .lines()
                .map(|l| l.trim_end().to_owned() + "\n")
                .collect();
            out.push((
                file,
                format!(
                    "# {name}\n\nGenerated from the clap tree by the `command_pages_are_current` test; \
do not edit by hand.\n\n```text\n{help}```\n"
                ),
            ));
            walk(sub, &name, depth + 1, index, out);
        }
    }
    let mut index = String::from(
        "# xone subcommands\n\nGenerated from the clap tree in `bin/xone/src/flags.rs` by the \
`command_pages_are_current` test (`UPDATE_DOCS=1 cargo test -p xone command_pages` rewrites it). \
Node flags: [flags.md](flags.md).\n\n",
    );
    let mut out = vec![];
    walk(&command(), "xone", 0, &mut index, &mut out);
    out.insert(0, ("commands.md".to_owned(), index));
    out
}

/// The body of `docs/cli/flags.md`.
#[cfg(test)]
pub fn render_doc() -> String {
    let mut s = String::from(
        "# xone flags\n\nGenerated from `bin/xone/src/flags.rs` by the `flags_doc_is_current` test; \
do not edit by hand (`UPDATE_DOCS=1 cargo test -p xone flags_doc` rewrites it).\n\n\
Every flag takes `--name` or `-name` (geth style), `--name value` or `--name=value`. A boolean is \
`--name` or `--name=false`. A flag always wins over the `--config` file. An unknown flag exits 2.\n\n\
Every flag is also an environment variable: `XONE_<NAME>`, the name upper-cased with dots and \
dashes as `_` (`--http.api` is `XONE_HTTP_API`, the config file `XONE_CONFIG`). A flag geth-XDC has \
(its source below is a geth file) also reads `GETH_<NAME>` when `XONE_<NAME>` is unset, with a \
warning. Precedence: command line, then environment, then the `--config` file, then the default. \
An empty variable is unset; a bad value exits 2 naming the variable.\n\n\
Source column: file:line in geth-XDC (`XDCIndia/go-ethereum` at `6fc8e8c2`; `flags.go` is \
`cmd/utils/flags.go`), then the `join.sh` launch lines that pass the flag (ItWorksinMyLocal \
`24b915e`, geth line 570, xone line 682).\n\n\
| Flag | Aliases | Default | Meaning | Source |\n|---|---|---|---|---|\n",
    );
    for x in FLAGS {
        let al: Vec<String> = x
            .aliases
            .iter()
            .map(|a| format!("`-{a}`"))
            .chain(x.deprecated.iter().map(|a| format!("`-{a}` (deprecated)")))
            .collect();
        let name = match x.value {
            Some(v) => format!("`--{} {}`", x.name, v),
            None => format!("`--{}`", x.name),
        };
        let al = if x.name == "version" {
            "`-V`".to_owned()
        } else {
            al.join(", ")
        };
        s += &format!(
            "| {name} | {al} | {} | {} | {} |\n",
            x.default.replace('|', "\\|"),
            x.meaning,
            x.source
        );
    }
    s + "\nSubcommands: every `xone` subcommand, with its arguments and flags, is in [commands.md](commands.md) (generated from the same command tree).\n"
}
