//! The flag table. One list drives the clap command, the single-dash normaliser and the
//! generated `docs/cli/flags.md`, so they cannot disagree.

use std::ffi::OsString;

use clap::{Arg, ArgAction, ArgGroup, Command};

// default, example and source feed the generated doc and the tests only.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy)]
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
    /// The flag exists in canonical XinFinOrg/XDPoSChain, whose `XDC` binary reads `XDC_<NAME>`
    /// (`flags.AutoEnvVars(app.Flags, "XDC")`). Set in `f` from `CANONICAL`, not from `source`.
    pub canonical: bool,
    /// Only the XDCIndia fork has the flag; it reads `GETH_<NAME>` (`cmd/geth/main.go`). Set in `f`
    /// from `FORK_ONLY`.
    pub fork_only: bool,
}

/// Flags of XinFinOrg/XDPoSChain `cmd/utils/flags.go` (checked at v2.7.1); each reads `XDC_<NAME>`.
const CANONICAL: &[&str] = &[
    "datadir",
    "networkid",
    "syncmode",
    "gcmode",
    "cache",
    "port",
    "maxpeers",
    "maxpendpeers",
    "nodiscover",
    "netrestrict",
    "nat",
    "bootnodes",
    "identity",
    "http",
    "http.addr",
    "http.port",
    "http.api",
    "http.corsdomain",
    "http.vhosts",
    "ws",
    "ws.addr",
    "ws.port",
    "ws.api",
    "ws.origins",
    "ipcdisable",
    "ipcpath",
    "mine",
    "miner.etherbase",
    "unlock",
    "password",
    "keystore",
    "miner.gaslimit",
    "ethstats",
    "verbosity",
    "log.format",
    "log.vmodule",
    "config",
    "metrics",
    "metrics.addr",
    "metrics.port",
    "dev",
    "dev.period",
    "pprof",
    "pprof.addr",
    "pprof.port",
    "rpc.gascap",
    "rpc.pending-block",
    "rpc.txfeecap",
    "txpool.pricelimit",
    "txpool.accountslots",
    "txpool.globalslots",
    "txpool.accountqueue",
    "txpool.globalqueue",
    "txpool.lifetime",
    "txpool.nolocals",
    "txpool.journal",
    "txpool.rejournal",
    "txpool.pricebump",
    "store-reward",
    "log.file",
    "gpo.maxprice",
    "gpo.ignoreprice",
    "metrics.influxdb.endpoint",
    "metrics.influxdb.database",
    "metrics.influxdb.username",
    "metrics.influxdb.password",
    "metrics.influxdb.tags",
    "metrics.influxdbv2",
    "metrics.influxdb.token",
    "metrics.influxdb.bucket",
    "metrics.influxdb.organization",
];

/// Flags only the XDCIndia fork of geth-XDC has; each reads `GETH_<NAME>` only.
const FORK_ONLY: &[&str] = &[
    "datadir.ancient",
    "synctarget",
    "exitwhensynced",
    "history.transactions",
    "discovery.port",
    "eth.requiredblocks",
    "graphql",
    "http.rpcprefix",
    "ws.rpcprefix",
    "authrpc.addr",
    "authrpc.port",
    "authrpc.vhosts",
    "authrpc.jwtsecret",
    "debug.logslowblock",
    "debug.logslowblock.tx",
    "override.genesis",
    "xdcmainnet",
    "apothem",
    "xdcdevnet",
    "rpc.xdc-prefix",
    "rpc.evmtimeout",
    "rpc.batch-request-limit",
    "rpc.batch-response-max-size",
    "txpool.locals",
];

const fn listed(list: &[&str], name: &str) -> bool {
    let mut i = 0;
    while i < list.len() {
        let (a, b) = (list[i].as_bytes(), name.as_bytes());
        if a.len() == b.len() {
            let mut j = 0;
            while j < a.len() && a[j] == b[j] {
                j += 1;
            }
            if j == a.len() {
                return true;
            }
        }
        i += 1;
    }
    false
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
        canonical: listed(CANONICAL, name),
        fork_only: listed(FORK_ONLY, name),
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
        "Blockchain sync mode. full executes from genesis. snap, on an empty datadir, downloads the state at a pivot over snap/1 with every range proven, from any snap/1 peer (geth-XDC included; the store is keyed by hash, no preimages are needed), installs it as an anchored datadir and executes from pivot+1 (spec/snap/pivot.md); on a datadir that holds a chain it continues that chain. fast is an alias of snap, as in geth-XDC. light is refused at startup: light-follow is not implemented in this release (docs/ops/light.md). beam is accepted for old configs and runs full sync.",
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
        "snap.pin-chain",
        B,
        "false",
        "true",
        "With --snap.pins, not on XDC mainnet: a pin of an older epoch-switch header also covers the pivot's newer one when the headers between them link, each epoch switch on the way carries a QC of its parent signed by the masternodes of the switch before it, and lists the masternodes that the 0x88 pool of its gap block (proven against that block's state root, from an xOne peer or --snap.gap-rpc) seats less its penalties. The headers are read from the pivot peer. Config: [sync] snap_pin_chain.",
        "xone; weak-subjectivity pin",
    ),
    f(
        "snap.builtin-root",
        B,
        "false",
        "true",
        "XDC mainnet snap sync with no --snap.pins entry: take the trust root from the epoch-switch header built into this release and walk it to each pivot as --snap.pin-chain does (QC of each switch checked against the list before it, its list against the 0x88 pool of its gap block). --snap.pins overrides the built-in root. Config: [sync] snap_builtin_root.",
        "xone; weak-subjectivity pin",
    ),
    f(
        "snap.fallback-full-after",
        N,
        "0",
        "3",
        "--syncmode snap on an empty datadir: go on in full sync after this many waits in a row end without a usable snap/1 pivot (a 120 s peer wait with no snap/1 server, or a pivot wait that gave up, which otherwise exits 9). The count is kept in <datadir>/snap-fallback.state across restarts; once a pivot was taken on the datadir it no longer switches, and a finished snap sync removes the file. 0 is off. Config: [sync] snap_fallback_full_after.",
        "xone; snap sync without a snap/1 server",
    ),
    f(
        "snap.gap-rpc",
        P,
        "unset",
        "http://127.0.0.1:8545",
        "Optional when a snap/1 peer from an xOne node serves the gap-block state from its window. Otherwise (geth-XDC peers, or xOne peers whose window no longer holds that state) it is the fallback for --syncmode snap: any archive RPC that serves eth_getProof. The 0x88 state of the gap blocks below the pivot is read from it (geth serves snap/1 only for recent state); every account and slot proof is verified against the header's state root, so the RPC is not trusted. Several URLs separated by commas are tried in order; each request is retried with backoff on HTTP 429, 5xx or a dropped connection, and a source without the state (out of its window) hands the block to the next. Unset and no xOne peer: the start fails with a typed error naming both.",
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
        "Alias of --syncmode light, which is refused at startup: light-follow is not implemented in this release (docs/ops/light.md).",
        "xone",
    ),
    f(
        "light.checkpoint",
        Some("<hash>"),
        "unset",
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "Pinned header hash for --syncmode light. Unused: light mode is refused at startup in this release (docs/ops/light.md).",
        "xone",
    ),
    f(
        "light.upstream",
        Some("<url>"),
        "unset",
        "https://rpc.example",
        "Archive for proofs in light mode. Unused: light mode is refused at startup in this release (docs/ops/light.md).",
        "xone",
    ),
    f(
        "state.disk",
        B,
        "false",
        "true",
        "Read the head state and its Merkle tries from the MDBX tables (behind bounded caches, trie nodes by position) instead of holding them in memory; checkpoints and the snap install carry no state rows. A memory-state datadir starts with it; one written with it must be started with it. A node on disk state still serves snap/1, through snapserve windows (the head and blocks at or above the kept-changeset base); snapshot export streams hashed state from the tables and writes hashed keys when a preimage is missing. Unset: on for --chain mainnet, sepolia and hoodi and for a new XDC mainnet or Apothem datadir; off for --dev, devnet and a custom genesis, and an existing datadir keeps the mode it was made with (state-mode file, else memory); --state.disk=false keeps the memory state (docs/ops/disk-state.md).",
        "xone",
    ),
    f(
        "state.trie-cache",
        N,
        "0",
        "200",
        "Megabytes that keep the storage tries of recently written contracts in memory across block flushes, pruned like the account trie, the least recently written going first. A kept trie is used again only when its root is the storage root in the account's leaf. This memory is on top of --cache and not counted by its cap. An eighth more holds decoded trie nodes by hash, sized as nodes in memory with their stubs (changed nodes are kept as they leave memory, so a block that reads them again skips the row read, hash check and decode). With --state.disk only. 0 is off: the storage tries are read again from the rows each block.",
        "xone",
    ),
    f(
        "state.warm-start",
        B,
        "false",
        "true",
        "At a clean stop, write the keys (hashed accounts, storage slots, code hashes and kept storage tries, never their values) of the disk-state caches with the head block to <datadir>/hot-keys.bin; at the next start, when the head is the same, read those keys into the account, slot, code and kept-trie caches for up to 15 s before the import begins. Code hashes cover the revm code cache only; the default engine's code cache is not written or warmed. Every value comes from the database, so the file cannot change a result; a file taken at another head, torn or damaged is ignored and logged. Metrics: xone_warm_start_keys (account and slot keys), xone_warm_start_codes, xone_warm_start_tries, xone_warm_start_ms, xone_warm_start_ignored_total. With --state.disk only. Off: caches start cold after every restart.",
        "xone",
    ),
    f(
        "state.keccak-lanes",
        B,
        "false",
        "true",
        "Hash the children of one trie branch together while the state root is committed. On a CPU with AVX2, four independent node hashes share one Keccak permutation; otherwise each node uses the one-lane hash. The state root is the same either way. Off: one node at a time, which is the path every chain uses unless this flag is set.",
        "xone",
    ),
    f(
        "sync.overlap",
        B,
        "false",
        "true",
        "A block of an import run executes, and its state root is computed, over the head plus the block whose commit is in flight, while that commit writes its rows; the block's history and RPC visibility follow the commit. Off: each block waits for its parent's commit. With --state.disk it is ignored (it made the import slower there), and a start warns.",
        "xone",
    ),
    f(
        "sync.batch-blocks",
        N,
        "0",
        "64",
        "During catch-up (a block 60 s or more behind the clock), up to this many blocks share one MDBX write transaction, written in key order per table at the end, instead of one transaction each; a batch also ends at 512 MiB of rows and at each steady point. The blocks of a batch are published as each one commits; a crash of the process returns to the last written batch and the restart executes the rest again. A block at the tip, a node that signs (--mine), an unwind and a snapshot install write one transaction per block. 0 or 1: one transaction per block.",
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
        "MDBX kernel readahead policy. auto (default) and off disable kernel readahead, which is better for random tip and RPC reads; on enables it for bulk sequential scans.",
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
        "engine.maxreorgdepth",
        N,
        "0",
        "0",
        "geth's Engine API reorg-depth cap, for start lines that pass it: 0 is no limit, which is how this node runs; a positive depth is refused at start (forkchoiceUpdated rewinds are not capped).",
        "geth cmd/utils/flags.go engine.maxreorgdepth",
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
        "Deprecated, refused at startup: use `xone snapshot checkpoint --fallback-providers`. Allowlist of HTTPS checkpoint providers compared before a fallback snapshot import.",
        "xone",
    ),
    f(
        "snapshot.checkpoint",
        S,
        "unset",
        "0x1111111111111111111111111111111111111111111111111111111111111111",
        "Deprecated, refused at startup: the node does not pin a checkpoint; use `xone snapshot checkpoint --checkpoint`.",
        "xone",
    ),
    f(
        "snapshot.checkpoint-quorum",
        N,
        "0",
        "2",
        "Deprecated, refused at startup: use `xone snapshot checkpoint --quorum`.",
        "xone",
    ),
    f(
        "snapshot.discover",
        B,
        "false",
        "false",
        "Deprecated, refused at startup: use `xone snapshot checkpoint --discover`.",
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
        "maxpendpeers",
        N,
        "64",
        "128",
        "Most inbound connections in handshake at once (0 = default 64); a further inbound connection is refused before the handshake and counted as busy. Dials of this node keep their own pool of 64. Config: [p2p] max_pending_peers.",
        "flags.go:651 (XDPoSChain) ; geth",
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
        "net.eth73",
        B,
        "false",
        "true",
        "Offer eth/73 (EIP-8408 indexed cell requests, a Draft EIP) above eth/72, and answer GetCells from the held custody cells (as --net.serve-cells). Default off: the offered eth versions stay as they are.",
        "not in geth-XDC at the pin",
    ),
    f(
        "net.eth-tx-sender-announce",
        B,
        "false",
        "true",
        "Offer the EIP-8077 eth version (a Draft EIP; transaction announcements carry each sender and nonce) above eth/72, as local devnet version 90: the EIP assigns no number yet. Default off: the offered eth versions stay as they are.",
        "not in geth-XDC at the pin",
    ),
    f(
        "net.serve-cells",
        B,
        "false",
        "true",
        "Answer inbound GetCells (eth/72 and eth/73) from the verified blob cells this node holds, within the response soft limit and --p2p.maxupload. Default off: inbound GetCells get no answer, and eth/72 announcements offer no column (an all-zero cell mask).",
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
        "rlpx.pq",
        S,
        "off",
        "on",
        "Hybrid RLPx handshake, BEP-708 v5 (secp256k1 plus X25519MLKEM768). off: today's ECIES handshake only. compat: offer v5 to peers whose ENR has pqkex and answer v5 when offered. on: always offer v5. strict: refuse anything that is not v5. Experimental and devnet-only: needs a binary built with the rlpx-pq feature (only the -pq release artifact), and anything but off is refused on every built-in network except devnets 551 and 2040 and QNet 5051 (chains 50, 51, 1, 11155111, 560048, 5551 and any later built-in id) (docs/pq/hybrid-kem.md). On QNet (--network qnet) the default is strict and any other mode is refused. A v4 peer always gets a v4 session unless strict. Config: [p2p] rlpx_pq.",
        "BEP-708 ; xone",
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
        "p2p.client-enr",
        B,
        "false",
        "true",
        "Advertise the EIP-7636 client entry (client name and version, no build or commit) in the discv4 and discv5 node records of an Ethereum-rules network. Default off: EIP-7636 is Withdrawn at ethereum/EIPs 637db1d1. XDC networks send the same records with or without it. Entries in peers' records are always read (admin_peers enrClient, xone_enr_client_total). Config: [p2p] client_enr.",
        "xone",
    ),
    f(
        "peers.nopersist",
        B,
        "false",
        "true",
        "Neither read nor write the persistent peer table.",
        "reth --no-persist-peers ; xone",
    ),
    Flag {
        aliases: &["banned-node-ids"],
        ..f(
            "peers-denylist",
            P,
            "",
            "/d/denylist.txt",
            "Node denylist: a file with one enode URL, 64-byte node key or 32-byte geth-XDC `enode.ID` (keccak of the key) per line (`#` starts a comment), or a comma list of them. Each listed node is refused in and out like admin_banPeer, static and trusted marks included. An invalid entry (the line number is shown) or more than 4096 entries stops the start. admin_bannedPeers reports each ban's id, source (flag, file or rpc) and the Unix time it was applied. Runtime bans are written back only with --peers-denylist.persist.",
            "geth-XDC --peers-denylist ; besu --banned-node-ids ; xone",
        )
    },
    f(
        "peers-denylist.persist",
        B,
        "false",
        "true",
        "Write admin_banPeer and admin_unbanPeer back to the --peers-denylist file (one hex id per line, replaced atomically, mode 0600), so a restart keeps them. The flag must name a file; a comma list is refused. A rewrite drops comments and enode URLs and stores the hex id. Off by default.",
        "xone",
    ),
    f(
        "permissions.nodes",
        P,
        "",
        "/d/allowed-nodes.json",
        "Node allowlist: a JSON array of enode URLs (a TOML `nodes = [...]` file still reads but is deprecated: perm_* and reload rewrite the file as JSON). When set, any other node is refused in and out, and every static and trusted node must be listed.",
        "besu --permissions-nodes-config-file ; xone",
    ),
    f(
        "builder.disallow",
        P,
        "unset",
        "/d/disallow.json",
        "Builder-submission disallow list: a JSON array of 0x addresses, read once at start (a malformed file is refused). flashbots_validateBuilderSubmissionV3 to V6 then refuse a block whose fee recipient, transaction sender or transaction recipient is listed, with `block accesses blacklisted address: <address>`.",
        "reth --builder.disallow",
    ),
    f(
        "rpc.send-policy",
        P,
        "",
        "/d/send-policy.rules",
        "Send policy for guarded senders of eth_sendRawTransaction. Off by default. Read at start (a bad file is refused) and again when the file contents change (about once a second) and on SIGHUP. A bad or missing file on reload refuses every guarded sender of the last good file until a valid file is loaded; other senders are not affected. One rule per line: `from <addr>` opens a guarded sender, then `to <addr> [max wei]`, `token <addr>`, `grant <addr>`, `fee <max wei>` and `cap <max wei> <seconds>` (rolling sum of value plus the fee ceiling; an entry counts while its age is less than seconds). Contract creation is refused. The error names the broken rule.",
        "nethermind SendPolicy plugin ; xone",
    ),
    f(
        "rpc.send-policy.journal",
        P,
        "<rule-file>.journal",
        "/d/send-policy.rules.journal",
        "Journal for the --rpc.send-policy rolling cap: one line per accepted submission (time, sender, value plus fee ceiling, transaction hash). Entries whose age is at least the cap's seconds stop counting. A restart loads the file, so the window continues. Default is the rule file name with .journal beside it. Used only with --rpc.send-policy. Config: rpc_send_policy_journal.",
        "nethermind SendPolicy plugin ; xone",
    ),
    f(
        "rpc.send-policy.warn-only",
        B,
        "false",
        "true",
        "With --rpc.send-policy: log the broken rule and still submit the transaction. The spend is still written to the journal. A rule file that does not parse still refuses every guarded sender. Off by default. Config: rpc_send_policy_warn_only.",
        "nethermind SendPolicy plugin ; xone",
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
        "nodekey",
        P,
        "<datadir>/nodekey",
        "/secrets/nodekey",
        "devp2p identity key file: 64 hex digits, mode 0600 or narrower (a wider mode is refused). The datadir nodekey is neither read nor written. Not with --nodekeyhex.",
        "flags.go:914 ; geth,xone",
    ),
    f(
        "nodekeyhex",
        S,
        "unset",
        "<64 hex digits>",
        "devp2p identity key as 64 hex digits. A secret: hidden in dumpconfig, never logged; prefer --nodekey (a command line is visible to other local users). The datadir nodekey is neither read nor written. Not with --nodekey.",
        "flags.go:914 ; geth,xone",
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
        "exec.backend",
        Some("revm|evm2"),
        "evm2 (revm without evm2-backend)",
        "revm",
        "Engine of the block executor's transactions. Default: evm2 on every network, the XDC networks and Ethereum chains alike, in a build with the `evm2-backend` feature (on by default); --exec.backend revm keeps revm. evm2 runs each plain EVM transaction of every block this node executes on evm2 1.0.0, on the same block state; in a build without the feature, evm2 is a startup error and the default is revm. System calls, EIP-8141 frame transactions, special transactions, traced runs, eth_simulateV1, the --exec.parallel path and transactions evm2 refuses or the wide-balance guard flags stay on revm. A transaction evm2 rejects that revm runs is logged as a divergence.",
        "xone",
    ),
    f(
        "vmtrace",
        Some("<name>"),
        "unset",
        "supply",
        "Built-in live tracer run on every block this node executes. supply writes one JSON line per block: minted, destroyed, net delta, coinbase delta, base fee total and accounts changed, from raw balance deltas (XDPoS rewards show in the epoch-switch block). Records go through a bounded queue and are dropped and counted when the writer falls behind; import never waits. An unknown name stops start.",
        "geth --vmtrace",
    ),
    f(
        "vmtrace.jsonconfig",
        Some("<json>"),
        "unset",
        "{\"path\":\"/d/supply.jsonl\",\"maxSize\":268435456}",
        "JSON config of --vmtrace. supply: path (default <datadir>/xone/supply.jsonl) and maxSize in bytes (default 256 MiB); at maxSize the file moves to <path>.1.",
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
        "debug.engine-record",
        B,
        "false",
        "true",
        "Record each engine_* call and its response (method, params, response, ms, time) as JSONL in <datadir>/engine-record/engine-record.jsonl, rotated at 64 MiB x 4 files. Never records the JWT or any header. Off by default.",
        "reth --debug.engine-api-store",
    ),
    f(
        "engine.vops-profiles",
        B,
        "false",
        "true",
        "Devnet only: engine_getInclusionListV1 offers only what the EIP-8369 VOPS Profile 1 covers (no blob or frame transaction; sender nonce, balance and code class checked against the head state). EIP-8369 is Informational and Draft, and FOCIL is not scheduled. Refused on Ethereum mainnet, Sepolia, Hoodi and XDC networks. No effect unless bogotaTime is scheduled. Default off: the offered list does not change.",
        "not in geth-XDC at the pin",
    ),
    f(
        "debug.engine.skip-fcu",
        N,
        "0",
        "3",
        "Testing only: answer the first n engine_forkchoiceUpdated calls SYNCING without running them. Refused on XDC mainnet, Apothem and Ethereum mainnet. 0: off.",
        "reth --debug.skip-fcu",
    ),
    f(
        "debug.engine.skip-new-payload",
        N,
        "0",
        "3",
        "Testing only: answer the first n engine_newPayload calls SYNCING without running them. Refused on XDC mainnet, Apothem and Ethereum mainnet. 0: off.",
        "reth --debug.skip-new-payload",
    ),
    f(
        "debug.engine.reorg-every",
        N,
        "0",
        "5",
        "Testing only, with --debug.engine.reorg-depth: before every n-th engine_forkchoiceUpdated, send one that rewinds the head --debug.engine.reorg-depth blocks (never to or below the finalized block), so the node unwinds and then adopts the real head again. Refused on XDC mainnet, Apothem and Ethereum mainnet. 0: off.",
        "reth --debug.reorg-frequency",
    ),
    f(
        "debug.engine.reorg-depth",
        N,
        "0",
        "2",
        "Testing only: the rewind depth of --debug.engine.reorg-every. Both must be set, or neither. 0: off.",
        "reth --debug.reorg-depth",
    ),
    f(
        "snapshot.interval",
        N,
        "0",
        "900",
        "Write an anchored snapshot every this many blocks, at the latest block with a proof (the committed epoch switch on V2). The export holds no chain lock: disk state is read through one MDBX read transaction, and memory state has the anchor's rows copied under a short lock (memory for one copy of the state). Files are xone-<chain>-<block>.snap with a .snap.json manifest (block, hash, state root, bytes, sha256). A file stays importable for (keep + 1) x interval x the block time (2 s on chains 50 and 51, else 12 s), between 1 and 7 days. 0: off.",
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
        "rpc.tls.policy",
        S,
        "compatible",
        "pq-only",
        "TLS policy for the HTTP and WebSocket listeners: compatible, tls13, pq-only (X25519MLKEM768 only), or mlkem1024 (MLKEM1024 only).",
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
        "Archive JSON-RPC endpoint (https, or http on a loopback host) for reads below this node's history or state floor: block, transaction-by-position, log, state and trace reads that the node refuses as missing history are forwarded, and the answer is passed through. Writes, admin calls and the by-hash transaction reads eth_getTransactionByHash and eth_getRawTransactionByHash (null, not a refusal, when the index is pruned) are never forwarded; eth_getTransactionReceipt is forwarded when its receipts are pruned. At most 8 at a time, 10 s timeout.",
        "xone; op-geth --rollup.historicalrpc",
    ),
    f(
        "rpc.txforward",
        Some("<url>"),
        "unset",
        "https://relay.example.org",
        "Trusted JSON-RPC endpoint (https, or http on a loopback host) for transactions: each eth_sendRawTransaction that the local pool accepts is also sent there, and the upstream hash or error is returned. A transaction the node refuses is not forwarded. Up to 3 attempts, 10 s timeout each, at most 8 at a time; a retry happens only when the request was never sent (a connect failure), so a failure after the body was written is returned at once.",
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
        "rpc.validator",
        B,
        "false",
        "true",
        "Validator role for the RPC surface: every transaction-submission method (eth_sendRawTransaction, eth_sendRawTransactionSync, eth_sendTransaction, personal_sendTransaction) is refused on every listener, IPC included. Peers still deliver transactions and the node still includes them in blocks. Needs --mine; refused with --http, --ws, --graphql, --rpc.txforward and --dev. IPC serves only eth, net, web3, txpool, admin, XDPoS, perm, miner and health (no debug); --ipc.api may name only those. Config: rpc_validator.",
        "none (xone only)",
    ),
    f(
        "rpc.trace-workers",
        N,
        "half the cores",
        "4",
        "Deprecated and ignored: JavaScript tracers were removed. Accepted with a warning for one release.",
        "geth eth/tracers/api.go traceBlockParallel (runtime.NumCPU workers)",
    ),
    f(
        "rpc.trace-parallel-min-txs",
        N,
        "8",
        "32",
        "Deprecated and ignored: JavaScript tracers were removed. Accepted with a warning for one release.",
        "xone",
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
        "Path of the JWT secret file for authenticated RPC. On Unix use mode 0600 or 0400; a group- or world-readable or writable file still loads, with one warning that names the path and the mode. A file that is not a 32-byte hex secret is refused. When the node creates a missing authrpc secret, it writes mode 0600.",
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
        "mine.mainnet",
        B,
        "false",
        "true",
        "Acknowledge real block production on XDC mainnet (chain id 50). --mine on chain 50 is refused without it. Every other producer check still applies: quiet window, keystore and password or remote signer, safety record, single-signer fence, --signer.allow-http refusal. Not qualified: xone has not been measured as a mainnet producer.",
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
        "Keystore file of the validator key. Block production (--mine) needs it with --password, and on chain id 50 also --mine.mainnet (--mine.shadow needs neither). Without --mine the key is not loaded and the node warns.",
        "flags.go:124 ; xone",
    ),
    f(
        "mine.pq-key",
        P,
        "unset",
        "/d/pq/0xaa-seal.json",
        "Devnet only: the ML-DSA-65 seal keystore <prefix>-seal.json of this masternode; <prefix>-vote.json and <prefix>-timeout.json are read too (each mode 0600, the --password password, never logged). The producer then signs votes, timeouts and seals hybrid (ECDSA + ML-DSA-65) in each epoch whose role-key registry holds its key. Refused on chain ids 50 and 51, on a build without the pq-devnet feature and on a chain spec without pqDevnet.",
        "xone",
    ),
    // lab only: a `pq-profiles-lab` build; not in docs/cli/flags.md (`LAB_ONLY_FLAGS`)
    #[cfg(feature = "pq-profiles-lab")]
    f(
        "mine.pq-profile-key",
        P,
        "unset",
        "/d/pq/profile-key.json",
        "Lab only, a pq-profiles-lab build: the PQ keystore file (0600) of the key that signs under the post-quantum signature profile row of a custom genesis; the --password password opens it, and it is never logged. A row with nextKeysets takes one file per key set, comma-separated; each key is matched to its key set by its public key, and an epoch whose key set has no loaded key is not signed. The leaf log is pq-leaf.log beside the safety record (pq-leaf-v<N>.log for a later key set). A chain with a profile row needs it with --mine, a chain without a row refuses it, and a remote signer is refused.",
        "xone",
    ),
    // lab only: a `pq-profiles-lab` build; not in docs/cli/flags.md (`LAB_ONLY_FLAGS`)
    #[cfg(feature = "pq-profiles-lab")]
    f(
        "mine.pq-leaf-log-strict",
        B,
        "true",
        "false",
        "Lab only, a pq-profiles-lab build: refuse to start the profile signer when its leaf log is behind the safety record (the record has signed a round that no log line or restore floor covers: the log is an older copy). On by default. Set false to start and warn. Restore such a log with xone pq profile-leaf-restore, which writes the chain floor.",
        "xone",
    ),
    f(
        "pq.epoch-prover",
        B,
        "false",
        "true",
        "Run the off-critical-path epoch prover daemon on a non-masternode full node (XDPoS PQ v0.5 section 5.9). Off by default. Refused at start on a validator/masternode signer (--mine or --mine.shadow), and refused while --pq.epoch-prover.backend=none.",
        "xone",
    ),
    f(
        "pq.epoch-prover.threads",
        N,
        "1",
        "2",
        "Worker threads of the epoch prover daemon, 1 to 4. Read only with --pq.epoch-prover.",
        "xone",
    ),
    f(
        "pq.epoch-prover.backend",
        S,
        "none",
        "none",
        "Epoch prover backend: none (default, no prover configured), option-b (built-in cryptographic PQ-quorum Option B prover and verifier for 0xe6-0xe8), or external (a backend registered by the embedding caller).",
        "xone",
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
        "signer.tls.policy",
        S,
        "compatible",
        "pq-only",
        "TLS policy for the HTTPS remote-signer client: compatible, tls13, pq-only (X25519MLKEM768 only), or mlkem1024 (MLKEM1024 only).",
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
        "miner.coldstart",
        B,
        "false",
        "true",
        "ADR-010 cold start, private networks only (refused on chain ids 50 and 51): until a valid vote or timeout is heard, connected time with at least 3 peers counts toward the quiet window, so a network whose signers were all stopped at once restarts. A signer on the same key elsewhere that is not connected to this node is not seen. The safety record still refuses a second signature for any round. xone network init sets it.",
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
    Flag {
        aliases: &["miner.maxblobs"],
        ..f(
            "builder.max-blobs",
            N,
            "the active fork's maximum",
            "3",
            "Most blobs in an Engine API payload this node builds (Ethereum rules; XDC chains build no Engine API payloads). Unset is the active fork's maximum from the blob schedule, BPO forks included. A value above that maximum is clamped to it, with one log line; 0 builds payloads without blobs. A blob transaction that would go over is left out of that payload and stays in the pool; other transactions still fill the block.",
            "reth --builder.max-blobs ; geth --miner.maxblobs",
        )
    },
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
        "debug.logslowblock.tx",
        Some("<duration>"),
        "-1ns",
        "10ms",
        "With --debug.logslowblock, add a slow_txs list (index, hash, gas_used, ms; at most 16) to the line of a slow block for each transaction that took at least this long; a negative value is off. Times come from serial execution: a block run by --exec.parallel lists none.",
        "core/blockchain_stats.go:183",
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
        "override.osaka",
        Some("<unix-seconds>"),
        "unset",
        "1761677592",
        "Set the Osaka fork time of an Ethereum chain (--chain or an Ethereum --override.genesis), overriding the bundled value. Must be after genesis and keep the fork order. Refused on XDC chains and with --chainspec. Not saved in the datadir: give it on every start, a restart without it returns to the bundled time. Logs a WARN with the old and new time.",
        "flags.go ; xone",
    ),
    f(
        "override.bpo1",
        Some("<unix-seconds>"),
        "unset",
        "1762365720",
        "Set the BPO1 fork time of an Ethereum chain; as --override.osaka.",
        "flags.go ; xone",
    ),
    f(
        "override.bpo2",
        Some("<unix-seconds>"),
        "unset",
        "1762955544",
        "Set the BPO2 fork time of an Ethereum chain; as --override.osaka.",
        "flags.go ; xone",
    ),
    f(
        "override.bpo3",
        Some("<unix-seconds>"),
        "unset",
        "1763000000",
        "Set the BPO3 fork time of an Ethereum chain; as --override.osaka.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "override.bpo4",
        Some("<unix-seconds>"),
        "unset",
        "1763100000",
        "Set the BPO4 fork time of an Ethereum chain; as --override.osaka.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "override.bpo5",
        Some("<unix-seconds>"),
        "unset",
        "1763200000",
        "Set the BPO5 fork time of an Ethereum chain; as --override.osaka.",
        "not in geth-XDC; xone-defined",
    ),
    f(
        "override.amsterdam",
        Some("<unix-seconds>"),
        "unset",
        "1797361944",
        "Set the Amsterdam fork time of an Ethereum chain; as --override.osaka.",
        "flags.go ; xone",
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
        "chainspec.strict",
        B,
        "false",
        "true",
        "Refuse to init or start a chain whose reward schedule has a gap (a tiered reward or penalty fork row before any V2 config that pays or penalises, or a flat reward that is never paid). Without it each gap is a WARN.",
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
        "XDC net2040 end-to-end devnet profile (chain 2040). Retired on 2026-12-01: no public peers, so a node started with it does not sync.",
        "chainspec genesis/net2040.json ; xone",
    ),
    f(
        "network",
        S,
        "unset",
        "apothem",
        "Built-in XDC network by name: mainnet, apothem, devnet, net2040 (retired on 2026-12-01, no public peers) or qnet (alias 5051); same as the profile flags. `--network mainnet` is XDC chain 50, not Ethereum. qnet is XDC QNet, chain 5051, a hybrid-PQ XDPoS devnet: it needs a binary built with the pq-devnet and rlpx-pq features (the release binary xone-rs-v<version>-linux-<arch>-pq; refused otherwise), runs with --rlpx.pq strict (the default there; weaker modes are refused) and no discovery, dials its built-in bootnodes, and syncs full (--syncmode snap is refused there until snap can anchor on hybrid QCs).",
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
        "1000000000000000000000000 (1e6 XDC)",
        "0x3635c9adc5dea00000",
        "Wei per --dev funded account, decimal or 0x hex: at most 1,000,000 XDC per account and 10,000,000 XDC for all --dev.accounts together, carved from the treasury so the supply stays XDC mainnet's. Refused without --dev.",
        "xone",
    ),
    f(
        "metrics.push.url",
        S,
        "",
        "http://127.0.0.1:9091",
        "Push the /metrics page to this Prometheus Pushgateway (http:// or https://, no credentials in the URL). Off when empty.",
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
        "Push metrics as InfluxDB line protocol to this HTTP endpoint (http:// or https://, no credentials in the URL). Off when empty. The password, if any, comes from --metrics.influxdb.password (a file).",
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
        "metrics.influxdb.allow-plaintext",
        B,
        "false",
        "true",
        "Send the InfluxDB password or token over http:// to a non-loopback host, with a warning (private networks only). Without it such a start is refused; https:// and loopback are never refused.",
        "xone",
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
        "rpc.record",
        P,
        "",
        "/d/rpc-record",
        "Record every dispatched RPC request (method, params, transport, time) as JSONL in this directory, rotated at 64 MiB x 4 files. Never records headers, admin_*, personal_*, perm_* or signing calls, parity_setEngineSigner*, or methods the node does not serve. Off when empty.",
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
        "pprof.push.allow-plaintext",
        B,
        "false",
        "true",
        "Send the XONE_PPROF_PUSH_AUTH header over http:// to a non-loopback host, with a warning (private networks only). Without it such a start is refused; https:// and loopback are never refused.",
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
        "rpc.pending-block",
        Some("<mode>"),
        "full",
        "empty",
        "What the pending tag returns: full (the pool's block, run), empty (a header on the head, no transactions, no run) or none (pending is latest; the pending block is null). Config: [limits] rpc_pending_block.",
        "xone",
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
        "rpc.proof-views-mb",
        N,
        "0",
        "4096",
        "Memory in MB the state views of eth_getProof, eth_getMultiProof and snap serving may use together. With 0 one view is held and a call at another block copies the whole state again; above 0 views at several blocks (archive blocks below the state window too) are held, least recently used dropped first; the cap counts view rows, not the proof tries built on them, so real use can reach about 1.5x. Config: [limits] rpc_proof_views_mb.",
        "not in geth-XDC at the pin",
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
        "rpc.logquerylimit",
        N,
        "1000",
        "2000",
        "Most addresses, and alternatives in one topic position, of a log filter (eth_getLogs, eth_newFilter, eth_subscribe logs); 0 is no cap. Config: [limits] rpc_log_query_limit.",
        "flags.go:441 (XDPoSChain, as --rpc-logquerylimit)",
    ),
    f(
        "rpc.max-filters",
        N,
        "1024",
        "4096",
        "Most polling filters (eth_newFilter and kin) per transport. Config: [limits] rpc_filters_max.",
        "not in geth-XDC at the pin",
    ),
    f(
        "rpc.max-subscriptions-per-connection",
        N,
        "128",
        "512",
        "Most eth_subscribe subscriptions on one connection. Config: [limits] rpc_subs_per_conn.",
        "not in geth-XDC at the pin",
    ),
    f(
        "rpc.evm-memory-limit",
        Some("<bytes>"),
        "0",
        "67108864",
        "Most bytes of EVM memory one eth_call, eth_estimateGas or trace may use; a call that needs more fails like an out of memory error (0 = no cap beyond gas). Config: [limits] rpc_call_memory_bytes.",
        "not in geth-XDC at the pin",
    ),
    f(
        "http.readtimeout",
        Some("<duration>"),
        "30s",
        "1m",
        "Time to receive the whole body of an HTTP-RPC request, such as 30s. Config: [limits] rpc_http_read_timeout_ms.",
        "flags.go:549 (XDPoSChain, as --http-readtimeout)",
    ),
    f(
        "http.readheadertimeout",
        Some("<duration>"),
        "30s",
        "10s",
        "Time to receive the head of an HTTP-RPC request; it also bounds an idle keep-alive connection. Config: [limits] rpc_http_read_header_timeout_ms.",
        "flags.go:549 (XDPoSChain, as --http-readheadertimeout)",
    ),
    f(
        "http.writetimeout",
        Some("<duration>"),
        "30s",
        "1m",
        "Longest time an RPC write (HTTP, WebSocket or IPC) may make no progress before the connection is closed. Config: [limits] rpc_http_write_timeout_ms.",
        "flags.go:549 (XDPoSChain, as --http-writetimeout)",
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
        "Where --rpc.bucket.rate and --rpc.bucket.burst bind: client (each client has its own bucket, all clients together are bound by --rpc.bucket.global.*) or transport (one bucket for the whole transport, the rule before v0.2.12). Config: [limits] rpc_bucket_scope.",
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
        "txpool.max-tx-gas",
        N,
        "0",
        "30000000",
        "Refuse a pool transaction whose gas is above this, on top of the protocol cap (RPC and gossip; a gossiping peer is not penalised). Local senders follow the same rule; special transactions (to 0x89 or 0x90) are exempt. 0: protocol cap only. Config: [txpool] max_tx_gas.",
        "reth --txpool.max-tx-gas",
    ),
    f(
        "txpool.max-tx-size",
        Some("<size>"),
        "131072",
        "65536",
        "Refuse a pool transaction larger than this many bytes (RPC and gossip; a gossiping peer is not penalised). At most 131072, the default and the fixed limit; a larger flag value is refused at start, a larger config value is clamped to it. Bytes, or a size with a 1024-based K or M suffix. Special transactions are exempt. Config: [txpool] max_tx_size.",
        "nethermind TxPool.MaxTxSize",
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

/// A geth-XDC spelling of an existing xOneRS flag. Names only, from
/// XinFinOrg/XDPoSChain `cmd/utils/flags.go`, `cmd/utils/flags_legacy.go` and
/// `internal/debug/flags.go` at 03a7b9f (LGPL; cited, not copied). Our `name`
/// stays primary in help and docs.
pub(crate) struct GethSpelling {
    /// xOneRS primary flag name.
    pub name: &'static str,
    /// Current hyphenated or dotted geth-XDC spellings.
    pub aliases: &'static [&'static str],
    /// Legacy compacted spellings; accepted with a warning that names `name`.
    pub deprecated: &'static [&'static str],
}

pub(crate) const GETH_SPELLINGS: &[GethSpelling] = &[
    GethSpelling {
        name: "authrpc.addr",
        aliases: &["authrpc-addr"],
        deprecated: &[],
    },
    GethSpelling {
        name: "authrpc.jwtsecret",
        aliases: &["authrpc-jwtsecret"],
        deprecated: &[],
    },
    GethSpelling {
        name: "authrpc.port",
        aliases: &["authrpc-port"],
        deprecated: &[],
    },
    GethSpelling {
        name: "authrpc.vhosts",
        aliases: &["authrpc-vhosts"],
        deprecated: &[],
    },
    GethSpelling {
        name: "dev.period",
        aliases: &["dev-period"],
        deprecated: &[],
    },
    GethSpelling {
        name: "discovery.v5",
        aliases: &["discovery-v5"],
        deprecated: &["discv5"],
    },
    GethSpelling {
        name: "gpo.blocks",
        aliases: &["gpo-blocks"],
        deprecated: &["gpoblocks"],
    },
    GethSpelling {
        name: "gpo.ignoreprice",
        aliases: &["gpo-ignoreprice"],
        deprecated: &[],
    },
    GethSpelling {
        name: "gpo.maxprice",
        aliases: &["gpo-maxprice"],
        deprecated: &[],
    },
    GethSpelling {
        name: "gpo.percentile",
        aliases: &["gpo-percentile"],
        deprecated: &["gpopercentile"],
    },
    GethSpelling {
        name: "http",
        aliases: &[],
        deprecated: &["rpc"],
    },
    GethSpelling {
        name: "http.addr",
        aliases: &["http-addr"],
        deprecated: &["rpcaddr"],
    },
    GethSpelling {
        name: "http.api",
        aliases: &["http-api"],
        deprecated: &["rpcapi"],
    },
    GethSpelling {
        name: "http.corsdomain",
        aliases: &["http-corsdomain"],
        deprecated: &["rpccorsdomain"],
    },
    GethSpelling {
        name: "http.port",
        aliases: &["http-port"],
        deprecated: &["rpcport"],
    },
    GethSpelling {
        name: "http.rpcprefix",
        aliases: &["http-rpcprefix"],
        deprecated: &[],
    },
    GethSpelling {
        name: "http.vhosts",
        aliases: &["http-vhosts"],
        deprecated: &["rpcvhosts"],
    },
    GethSpelling {
        name: "log.file",
        aliases: &["log-file"],
        deprecated: &[],
    },
    GethSpelling {
        name: "log.format",
        aliases: &["log-format"],
        deprecated: &[],
    },
    GethSpelling {
        name: "log.vmodule",
        aliases: &["log-vmodule"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.addr",
        aliases: &["metrics-addr"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.bucket",
        aliases: &["metrics-influxdb.bucket"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.database",
        aliases: &["metrics-influxdb.database"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.endpoint",
        aliases: &["metrics-influxdb.endpoint"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.organization",
        aliases: &["metrics-influxdb.organization"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.password",
        aliases: &["metrics-influxdb.password"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.tags",
        aliases: &["metrics-influxdb.tags"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.token",
        aliases: &["metrics-influxdb.token"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdb.username",
        aliases: &["metrics-influxdb.username"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.influxdbv2",
        aliases: &["metrics-influxdbv2"],
        deprecated: &[],
    },
    GethSpelling {
        name: "metrics.port",
        aliases: &["metrics-port"],
        deprecated: &[],
    },
    GethSpelling {
        name: "miner.etherbase",
        aliases: &["miner-etherbase"],
        deprecated: &["etherbase"],
    },
    GethSpelling {
        name: "miner.gaslimit",
        aliases: &["miner-gaslimit"],
        deprecated: &["targetgaslimit"],
    },
    GethSpelling {
        name: "pprof.addr",
        aliases: &["pprof-addr"],
        deprecated: &["pprofaddr"],
    },
    GethSpelling {
        name: "pprof.port",
        aliases: &["pprof-port"],
        deprecated: &["pprofport"],
    },
    GethSpelling {
        name: "rpc.allow-unprotected-txs",
        aliases: &["rpc-allow-unprotected-txs"],
        deprecated: &[],
    },
    GethSpelling {
        name: "rpc.batch-request-limit",
        aliases: &["rpc-batch-request-limit"],
        deprecated: &[],
    },
    GethSpelling {
        name: "rpc.batch-response-max-size",
        aliases: &["rpc-batch-response-max-size"],
        deprecated: &[],
    },
    GethSpelling {
        name: "rpc.logquerylimit",
        aliases: &["rpc-logquerylimit"],
        deprecated: &[],
    },
    GethSpelling {
        name: "http.readtimeout",
        aliases: &["http-readtimeout"],
        deprecated: &["rpcreadtimeout"],
    },
    GethSpelling {
        name: "http.readheadertimeout",
        aliases: &["http-readheadertimeout"],
        deprecated: &[],
    },
    GethSpelling {
        name: "http.writetimeout",
        aliases: &["http-writetimeout"],
        deprecated: &["rpcwritetimeout"],
    },
    GethSpelling {
        name: "rpc.evmtimeout",
        aliases: &["rpc-evmtimeout"],
        deprecated: &[],
    },
    GethSpelling {
        name: "rpc.gascap",
        aliases: &["rpc-gascap"],
        deprecated: &[],
    },
    GethSpelling {
        name: "rpc.rangelimit",
        aliases: &["rpc-rangelimit"],
        deprecated: &[],
    },
    GethSpelling {
        name: "rpc.txfeecap",
        aliases: &["rpc-txfeecap"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.accountqueue",
        aliases: &["txpool-accountqueue"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.accountslots",
        aliases: &["txpool-accountslots"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.globalqueue",
        aliases: &["txpool-globalqueue"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.globalslots",
        aliases: &["txpool-globalslots"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.journal",
        aliases: &["txpool-journal"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.lifetime",
        aliases: &["txpool-lifetime"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.nolocals",
        aliases: &["txpool-nolocals"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.pricebump",
        aliases: &["txpool-pricebump"],
        deprecated: &[],
    },
    GethSpelling {
        name: "txpool.pricelimit",
        aliases: &["txpool-pricelimit", "miner-gasprice"],
        deprecated: &["gasprice"],
    },
    GethSpelling {
        name: "txpool.rejournal",
        aliases: &["txpool-rejournal"],
        deprecated: &[],
    },
    GethSpelling {
        name: "ws.addr",
        aliases: &["ws-addr"],
        deprecated: &["wsaddr"],
    },
    GethSpelling {
        name: "ws.api",
        aliases: &["ws-api"],
        deprecated: &["wsapi"],
    },
    GethSpelling {
        name: "ws.origins",
        aliases: &["ws-origins"],
        deprecated: &["wsorigins"],
    },
    GethSpelling {
        name: "ws.port",
        aliases: &["ws-port"],
        deprecated: &["wsport"],
    },
    GethSpelling {
        name: "ws.rpcprefix",
        aliases: &["ws-rpcprefix"],
        deprecated: &[],
    },
];

fn geth_spelling(name: &str) -> Option<&'static GethSpelling> {
    GETH_SPELLINGS.iter().find(|s| s.name == name)
}

fn extra_aliases(name: &str) -> &'static [&'static str] {
    geth_spelling(name).map(|s| s.aliases).unwrap_or(&[])
}

fn extra_deprecated(name: &str) -> &'static [&'static str] {
    geth_spelling(name).map(|s| s.deprecated).unwrap_or(&[])
}

/// The flag whose primary name, alias, or deprecated spelling is `name`.
pub(crate) fn lookup_flag(name: &str) -> Option<&'static Flag> {
    FLAGS.iter().find(|x| {
        x.name == name
            || x.aliases.contains(&name)
            || x.deprecated.contains(&name)
            || extra_aliases(x.name).contains(&name)
            || extra_deprecated(x.name).contains(&name)
    })
}

/// Value type of an accepted-but-ignored geth-XDC flag, matching the checks
/// in XinFinOrg/XDPoSChain `cmd/utils/flags.go` at 03a7b9f (LGPL; types and
/// accepted values cited, not copied).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IgnoredKind {
    /// `Uint64Flag`, and must be > 0 when set (`fastsyncpivotnumber`).
    UintPositive,
    /// 32-byte hash, geth `UnmarshalText` (`0x` and 64 hex digits).
    Hash,
    /// `exit|rewind-and-update|update-config-only|ignore-mismatch`.
    Policy,
    String,
    /// `IntFlag`: `strconv.ParseInt` with base 0, so a sign and a `0x` prefix are allowed.
    Int,
    Bool,
}

/// A geth-XDC flag with no xone setting: accepted, its value is parsed, and
/// it is ignored with a warning. Only the names in [`IGNORED_FLAGS`].
pub(crate) struct IgnoredFlag {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub kind: IgnoredKind,
    /// Extra text after "is ignored", or empty.
    pub note: &'static str,
}

pub(crate) const IGNORED_FLAGS: &[IgnoredFlag] = &[
    IgnoredFlag {
        name: "chain-config-mismatch-policy",
        aliases: &[],
        kind: IgnoredKind::Policy,
        note: "",
    },
    IgnoredFlag {
        name: "debugdatadir",
        aliases: &[],
        kind: IgnoredKind::String,
        note: "",
    },
    IgnoredFlag {
        name: "fastsyncpivothash",
        aliases: &[],
        kind: IgnoredKind::Hash,
        note: "the pivot is chosen by snap sync",
    },
    IgnoredFlag {
        name: "fastsyncpivotnumber",
        aliases: &[],
        kind: IgnoredKind::UintPositive,
        note: "the pivot is chosen by snap sync",
    },
    IgnoredFlag {
        name: "fastsyncpivotroot",
        aliases: &[],
        kind: IgnoredKind::Hash,
        note: "the pivot is chosen by snap sync",
    },
    IgnoredFlag {
        name: "cache-blocklogs",
        aliases: &["cache.blocklogs"],
        kind: IgnoredKind::Int,
        note: "xone sizes its caches with --cache and its own cache flags",
    },
    IgnoredFlag {
        name: "cache-database",
        aliases: &["cache.database"],
        kind: IgnoredKind::Int,
        note: "xone sizes its caches with --cache and its own cache flags",
    },
    IgnoredFlag {
        name: "cache-gc",
        aliases: &["cache.gc"],
        kind: IgnoredKind::Int,
        note: "xone sizes its caches with --cache and its own cache flags",
    },
    IgnoredFlag {
        name: "cache-prefetch",
        aliases: &[],
        kind: IgnoredKind::Bool,
        note: "xone sizes its caches with --cache and its own cache flags",
    },
    IgnoredFlag {
        name: "cache-preimages",
        aliases: &[],
        kind: IgnoredKind::Bool,
        note: "xone sizes its caches with --cache and its own cache flags",
    },
    IgnoredFlag {
        name: "cache-trie",
        aliases: &["cache.trie"],
        kind: IgnoredKind::Int,
        note: "xone sizes its caches with --cache and its own cache flags",
    },
    IgnoredFlag {
        name: "fdlimit",
        aliases: &[],
        kind: IgnoredKind::Int,
        note: "the open-file limit is raised to the hard limit at start",
    },
    IgnoredFlag {
        name: "nocompaction",
        aliases: &[],
        kind: IgnoredKind::Bool,
        note: "",
    },
    IgnoredFlag {
        name: "datadir.staging",
        aliases: &[],
        kind: IgnoredKind::String,
        note: "deprecated, it has no effect; removal in a later release",
    },
    IgnoredFlag {
        name: "sync.commit-per-run",
        aliases: &[],
        kind: IgnoredKind::Bool,
        note:
            "deprecated, it has no effect (the commit journal is gone); removal in a later release",
    },
    IgnoredFlag {
        name: "XDCx-datadir",
        aliases: &["XDCx.datadir"],
        kind: IgnoredKind::String,
        note: "",
    },
];

/// geth-XDC flags that xone refuses, as (name, aliases, reason), in the order of the second
/// table of `docs/ops/migrate-from-geth-xdc.md` (a test keeps the two equal). An unknown flag
/// error names the reason for these, not only the generic text.
pub(crate) const UNSUPPORTED_GETH_XDC: &[(&str, &[&str], &str)] = &[
    ("allow-builtin-config-override", &[], "no equivalent"),
    ("announce-txs", &[], "no equivalent"),
    ("bootnodesv4", &[], "no equivalent (use --bootnodes)"),
    ("bootnodesv5", &[], "no equivalent (use --bootnodes)"),
    ("crypto-kzg", &[], "no equivalent"),
    ("delete-all-bad-blocks", &[], "no equivalent"),
    ("devnet", &[], "use --xdcdevnet or --network devnet"),
    (
        "enable-0x-prefix",
        &[],
        "no equivalent (--rpc.xdc-prefix / --enable-xdc-prefix is the inverse setting)",
    ),
    ("exec", &[], "JavaScript console, not a node start flag"),
    (
        "http-idletimeout",
        &["rpcidletimeout"],
        "no equivalent (--http.readheadertimeout bounds an idle keep-alive connection)",
    ),
    ("incompletes", &[], "dump tool, not a node start flag"),
    ("iterative", &[], "dump tool, not a node start flag"),
    ("jspath", &[], "JavaScript console, not a node start flag"),
    ("light-peers", &["lightpeers"], "no equivalent"),
    ("light-serv", &["lightserv"], "no equivalent"),
    ("lightkdf", &[], "no equivalent"),
    ("limit", &[], "dump tool, not a node start flag"),
    ("log-backtrace", &[], "no equivalent"),
    (
        "log-compress",
        &[],
        "no equivalent (--log.file.compress is a different flag)",
    ),
    ("log-debug", &[], "no equivalent"),
    ("log-json", &[], "no equivalent (use --log.format json)"),
    ("log-maxage", &[], "no equivalent"),
    (
        "log-maxbackups",
        &[],
        "no equivalent (--log.file.max-files is a different flag)",
    ),
    (
        "log-maxsize",
        &[],
        "no equivalent (--log.file.max-size is a different flag)",
    ),
    ("log-rotate", &[], "no equivalent"),
    (
        "mainnet",
        &["xinfin"],
        "use --xdcmainnet or --network mainnet; not aliased, so --chain mainnet stays Ethereum",
    ),
    ("metrics-expensive", &[], "no equivalent"),
    (
        "metrics-influxdb",
        &[],
        "no equivalent (--metrics.influxdb.endpoint and related keys exist)",
    ),
    ("metrics-influxdb-interval", &[], "no equivalent"),
    (
        "miner-extradata",
        &["extradata"],
        "no equivalent (--builder.extradata is a different Engine API setting)",
    ),
    ("miner-threads", &["minerthreads"], "no ethash thread flag"),
    ("nocode", &[], "dump tool, not a node start flag"),
    ("nostorage", &[], "dump tool, not a node start flag"),
    ("nousb", &[], "no local USB wallet"),
    ("pcscdpath", &[], "no local smart-card wallet"),
    ("peers-allowlist", &[], "no equivalent"),
    ("periodicprofile", &[], "no equivalent"),
    (
        "pprof-blockprofilerate",
        &["blockprofilerate"],
        "no equivalent",
    ),
    ("pprof-cpuprofile", &["cpuprofile"], "no equivalent"),
    ("pprof-memprofilerate", &["memprofilerate"], "no equivalent"),
    ("preload", &[], "JavaScript console, not a node start flag"),
    ("rpc.enabledeprecatedpersonal", &[], "no equivalent"),
    ("set-head", &[], "no equivalent as a start flag"),
    ("show-deprecated-flags", &[], "no equivalent"),
    ("start", &[], "dump tool, not a node start flag"),
    (
        "testnet",
        &["apothem"],
        "use --apothem or --network apothem; not aliased",
    ),
    ("trace", &[], "no equivalent as a start flag"),
    ("usb", &[], "no local USB wallet"),
    ("vmdebug", &[], "no equivalent"),
    (
        "vmtrace-config",
        &[],
        "no equivalent (--vmtrace.jsonconfig is a different flag)",
    ),
    ("XDCx-dbName", &["XDCx.dbName"], "no XDCx order-book store"),
];

/// For a clap unknown-argument error on a flag of [`UNSUPPORTED_GETH_XDC`]: the error text with
/// the reason.
pub(crate) fn unsupported_geth_xdc(e: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    let Some(ContextValue::String(arg)) = e.get(ContextKind::InvalidArg) else {
        return None;
    };
    let flag = arg.split_once('=').map_or(arg.as_str(), |(f, _)| f);
    let name = flag.trim_start_matches('-');
    let (_, _, why) = UNSUPPORTED_GETH_XDC
        .iter()
        .find(|(n, a, _)| *n == name || a.contains(&name))?;
    Some(format!(
        "{flag} is a geth-XDC flag that xone does not support: {why} (see docs/ops/migrate-from-geth-xdc.md)"
    ))
}

pub(crate) fn lookup_ignored(name: &str) -> Option<&'static IgnoredFlag> {
    IGNORED_FLAGS
        .iter()
        .find(|x| x.name == name || x.aliases.contains(&name))
}

/// geth `Uint64Flag` / `strconv.ParseUint` with base 0: decimal or a `0x` hex
/// value that fits in 64 bits.
fn parse_geth_uint(v: &str) -> Result<u64, String> {
    let t = v.trim();
    if t.is_empty() || t.starts_with('+') || t.starts_with('-') {
        return Err(format!("invalid uint `{v}`"));
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map_err(|_| format!("invalid uint `{v}`"));
    }
    t.parse::<u64>().map_err(|_| format!("invalid uint `{v}`"))
}

/// geth `IntFlag` / `strconv.ParseInt` with base 0: an optional sign, then decimal or `0x` hex,
/// within 64 bits.
fn parse_geth_int(v: &str) -> Result<(), String> {
    let t = v.trim();
    let (neg, body) = match t.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if body.starts_with(['+', '-']) {
        return Err(format!("invalid int `{v}`"));
    }
    let n = parse_geth_uint(body).map_err(|_| format!("invalid int `{v}`"))?;
    let limit = if neg { 1u64 << 63 } else { (1u64 << 63) - 1 };
    if n > limit {
        return Err(format!("invalid int `{v}`"));
    }
    Ok(())
}

fn parse_geth_bool(v: &str) -> Result<(), String> {
    match v {
        "true" | "false" | "1" | "0" => Ok(()),
        _ => Err(format!("invalid bool `{v}`")),
    }
}

fn parse_geth_uint_positive(v: &str) -> Result<u64, String> {
    let n = parse_geth_uint(v)?;
    if n == 0 {
        return Err("must be greater than 0".to_owned());
    }
    Ok(n)
}

/// 32-byte hash as geth `common.Hash.UnmarshalText` via the pin's
/// `hexutil.UnmarshalFixedText`: a `0x`/`0X` or `xdc`/`XDC` prefix and 64
/// hex digits.
fn parse_geth_hash(v: &str) -> Result<(), String> {
    let hex = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .or_else(|| v.strip_prefix("xdc"))
        .or_else(|| v.strip_prefix("XDC"))
        .ok_or_else(|| format!("invalid hash `{v}`"))?;
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid hash `{v}`"));
    }
    Ok(())
}

const CHAIN_CONFIG_MISMATCH_POLICIES: &[&str] = &[
    "exit",
    "rewind-and-update",
    "update-config-only",
    "ignore-mismatch",
];

fn parse_mismatch_policy(v: &str) -> Result<(), String> {
    if CHAIN_CONFIG_MISMATCH_POLICIES.contains(&v) {
        Ok(())
    } else {
        Err(format!(
            "invalid policy `{v}`: use exit, rewind-and-update, {rest}",
            rest = "update-config-only or ignore-mismatch"
        ))
    }
}

fn ignored_spelling_used(flag: &IgnoredFlag, args: &[OsString]) -> &'static str {
    let names = std::iter::once(flag.name).chain(flag.aliases.iter().copied());
    let names: Vec<_> = names.collect();
    for a in args {
        let Some(s) = a.to_str() else { continue };
        let body = if let Some(b) = s.strip_prefix("--") {
            b
        } else if let Some(b) = s.strip_prefix('-') {
            b
        } else {
            continue;
        };
        let name = body.split('=').next().unwrap_or(body);
        if let Some(&n) = names.iter().find(|n| **n == name) {
            return n;
        }
    }
    flag.name
}

/// One warning per ignored geth-XDC flag present on the command line.
/// A value that does not match the geth-XDC type is an error.
pub(crate) fn ignored_warnings(
    m: &clap::ArgMatches,
    args: impl IntoIterator<Item = OsString>,
) -> Result<Vec<String>, String> {
    let args: Vec<OsString> = args.into_iter().collect();
    let mut out = Vec::new();
    for x in IGNORED_FLAGS {
        if !m.contains_id(x.name) {
            continue;
        }
        let v = m
            .get_one::<String>(x.name)
            .map(String::as_str)
            .unwrap_or("");
        let parsed = match x.kind {
            IgnoredKind::UintPositive => parse_geth_uint_positive(v).map(|_| ()),
            IgnoredKind::Hash => parse_geth_hash(v),
            IgnoredKind::Policy => parse_mismatch_policy(v),
            IgnoredKind::String => Ok(()),
            IgnoredKind::Int => parse_geth_int(v),
            IgnoredKind::Bool => parse_geth_bool(v),
        };
        parsed.map_err(|e| format!("invalid value `{v}` for --{}: {e}", x.name))?;
        let name = ignored_spelling_used(x, &args);
        if x.note.is_empty() {
            out.push(format!("flag --{name} is ignored"));
        } else {
            out.push(format!("flag --{name} is ignored; {}", x.note));
        }
    }
    Ok(out)
}

/// `XONE_<NAME>`: the flag's name upper-cased, dots and dashes to `_` (geth `flags.AutoEnvVars`
/// with the `XONE` prefix).
pub fn env_name(name: &str) -> String {
    env_with("XONE", name)
}

/// `XDC_<NAME>` for a flag canonical XDPoSChain has (its `XDC` binary reads it); `None` otherwise.
pub fn xdc_env_name(x: &Flag) -> Option<String> {
    x.canonical.then(|| env_with("XDC", x.name))
}

/// `GETH_<NAME>` (deprecated) for a flag the XDCIndia geth-XDC fork has, so an existing fork env
/// file keeps working; `None` for an xone-only flag.
pub fn geth_env_name(x: &Flag) -> Option<String> {
    (x.canonical || x.fork_only).then(|| env_with("GETH", x.name))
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
    "XONE_PQ_SIZE_BUDGET",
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
    // ci/release.sh: build and check the local container image (auto, 1 or 0)
    "XONE_BUILD_IMAGE",
    // ci/publish.sh: whether the pushed image moves `:latest` (auto, 1 or 0)
    "XONE_DOCKER_LATEST",
    // ci/release.sh: the key id `SHA256SUMS.minisig` must be signed by (default the first release key)
    "XONE_PUBLISH_KEY_ID",
    // ci/release.sh: the public snapshot commit a non-dry run is built from and names in public outputs
    "XONE_PUBLIC_SHA",
    // ci/release.sh: the source repository the provenance names; only the public repository URL is accepted
    "XONE_SOURCE_URI",
    // ci/release.sh: the second builder's sha256 of the x86_64 musl binary (`xone:reproducible`)
    "XONE_SECOND_BUILDER_SHA256",
    // ci/release.sh: the single marked dry-run build of ci/test-release.sh, never a release
    "XONE_RELEASE_TEST_MODE",
    // ci/publish.sh self-test: allows the XONE_PUBLIC_REPO_URL override with --skip-r2 --skip-docker
    "XONE_PUBLISH_SELFTEST",
    // ci/publish.sh self-test: the public repository URL read in place of the real one; refused for a publish
    "XONE_PUBLIC_REPO_URL",
    // ci/release.sh: the commit `engine_getClientVersionV1` reports, read at build time
    "XONE_GIT_SHA",
    // crates/xone-node/src/setup.rs: the `xone setup` language, between `--lang` and the saved choice
    "XONE_LANG",
    // crates/xone-node/src/publish.rs: `xone snapshot publish` object-store credentials
    "XONE_SNAPSHOT_ACCESS_KEY",
    "XONE_SNAPSHOT_SECRET_KEY",
    "XONE_SNAPSHOT_SESSION_TOKEN",
    // bin/xone/src/cmd/evm/blocktest.rs: print the built access list and post-state
    "XONE_BLOCKTEST_DUMP",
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
        .chain(IGNORED_FLAGS.iter().map(|x| env_name(x.name)))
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

/// One warning per `XONE_<NAME>` variable of an ignored (deprecated) flag that is set, worded
/// like the flag's own warning.
pub fn ignored_env_warnings(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let names: Vec<String> = names.into_iter().collect();
    IGNORED_FLAGS
        .iter()
        .filter(|x| names.contains(&env_name(x.name)))
        .map(|x| match x.note {
            "" => format!("variable {} is ignored", env_name(x.name)),
            n => format!("variable {} is ignored; {n}", env_name(x.name)),
        })
        .collect()
}

/// Applies the environment to `cfg` for every flag not given on the command line (`on_cli`):
/// `XONE_<NAME>`, else `XDC_<NAME>` (canonical XDPoSChain), else `GETH_<NAME>` (deprecated, the
/// XDCIndia fork); the last two warn once. A bad `XONE_` value is an error (exit 2); a bad `XDC_`
/// or `GETH_` value warns and is ignored, because those variables may be set for another program.
/// Precedence is command line > environment > `--config` file > default; the caller applies the
/// command line after this. `config` and `version` are not configuration values (`XONE_CONFIG` is
/// read by the caller).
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
        if let Some(v) = get(&xone) {
            cfg.set(x.name, &v).map_err(|e| format!("{xone}: {e}"))?;
            continue;
        }
        let (xdc, geth) = (xdc_env_name(x), geth_env_name(x));
        for (var, note) in [
            (xdc, "from canonical XDPoSChain"),
            (geth, "deprecated, only the XDCIndia fork reads it"),
        ] {
            let Some((var, v)) = var.and_then(|n| get(&n).map(|v| (n, v))) else {
                continue;
            };
            match cfg.set(x.name, &v) {
                Ok(()) => warns.push(format!(
                    "using {var} for --{} ({note}); prefer {xone}",
                    x.name
                )),
                Err(e) => warns.push(format!("ignoring {var} for --{}: {e}", x.name)),
            }
            break;
        }
    }
    Ok(warns)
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
                if name.len() > 1 {
                    if let Some(x) = lookup_flag(name) {
                        if x.deprecated.contains(&name) || extra_deprecated(x.name).contains(&name)
                        {
                            warns.push(format!("flag -{name} is deprecated, use --{}", x.name));
                        }
                        if dashes == 1 {
                            new = Some(OsString::from(format!("--{body}")));
                        }
                    } else if lookup_ignored(name).is_some() && dashes == 1 {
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
        .about("Manage keystore accounts: new, import, list, roles, export, verify-export, sign-message, verify-message, delete, update, safety-export, safety-import.")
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
            Command::new("sign-message")
                .about("Sign a text message (EIP-191 personal_sign, as geth `ethkey signmessage`) with a keystore key and print the address and the 65-byte r||s||v signature (v 27 or 28). Decrypts in memory only; the key and password are never printed.")
                .arg(Arg::new("keystore").long("keystore").value_name("file").required(true).help("Keystore file of the signing key."))
                .arg(pw())
                .arg(Arg::new("msg").long("msg").value_name("text").conflicts_with("msgfile").help("Message text."))
                .arg(Arg::new("msgfile").long("msgfile").value_name("file").help("File whose bytes are the message."))
                .group(ArgGroup::new("message").args(["msg", "msgfile"]).required(true))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print JSON.")),
        )
        .subcommand(
            Command::new("verify-message")
                .about("Check that a signature of `account sign-message` (EIP-191, 65 bytes, v 27 or 28, low S) over a message was made by an address (0x or xdc prefix). Prints valid or invalid; exits 1 when it does not match.")
                .arg(Arg::new("address").value_name("address").required(true))
                .arg(Arg::new("signature").value_name("signature-hex").required(true))
                .arg(Arg::new("msg").long("msg").value_name("text").conflicts_with("msgfile").help("Message text."))
                .arg(Arg::new("msgfile").long("msgfile").value_name("file").help("File whose bytes are the message."))
                .group(ArgGroup::new("message").args(["msg", "msgfile"]).required(true)),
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
                .arg(n("base-port", "30303"))
                .arg(
                    Arg::new("v2")
                        .long("v2")
                        .action(clap::ArgAction::SetTrue)
                        .help("Start in XDPoS V2 (switchBlock 0) instead of V1 with the switch at block 2700. A V1 chain of more than one masternode stops after its first checkpoint, block 900 (later V1 blocks need an M2 co-signature), unless V2 starts there (--switch-block 900)."),
                )
                .arg(
                    Arg::new("switch-block")
                        .long("switch-block")
                        .value_name("block")
                        .conflicts_with("v2")
                        .help("The XDPoS V2 switch block: 0 (as --v2) or 900 (V1 for the first epoch, then V2). A later switch is refused: V1 blocks after the first epoch need an M2 co-signature, which the producer does not build."),
                )
                .arg(
                    Arg::new("upgrades")
                        .long("upgrades")
                        .value_name("profile")
                        .default_value("private-latest")
                        .value_parser(["devnet", "mainnet", "all", "private-latest"])
                        .help("Upgrade schedule. private-latest (default): the canonical WP v0.5 ladder on 900-block epochs through block 10,800, with mainnet tokenomics and a 420,000,000 genesis gas limit, as XDC mainnet's block 1. all: every upgrade XDC mainnet has, then Prague (1100) and Osaka (1200). mainnet: the mainnet upgrades only, in mainnet order, 100 blocks apart (block 100 to 1000), and none it lacks; XDPoS reward and V2 config from mainnet. devnet: the pinned geth-XDC devnet schedule (for geth-XDC peers). private-latest: the same canonical ladder, V1 to block 900 and V2 from 901."),
                )
                .arg(
                    Arg::new("pq")
                        .long("pq")
                        .action(clap::ArgAction::SetTrue)
                        .hide(!xone_node::PQ_DEVNET_BUILD)
                        .help("With --upgrades private-latest, in a pq-devnet build only: PQ precompiles, Bogota and WP v0.5 Stage 1 from block 5400 (pqBlock), hybrid QCs and WP v0.5 Stage 2 from block 6300 (pqConsensusBlock), an ML-DSA-65 keystore per masternode and role under NET/pq and the role-key registry prefilled with their keys."),
                )
                .arg(
                    Arg::new("pq-pair")
                        .long("pq-pair")
                        .value_name("pair")
                        .requires("pq")
                        .value_parser(["mldsa65", "mldsa87"])
                        .hide(!xone_node::PQ_DEVNET_BUILD)
                        .help("With --pq: the hybrid consensus pair. mldsa65 (default when left out): ML-DSA-65 role keys (id 0x0002), no policy row. mldsa87: ML-DSA-87 role keys (id 0x0003) and the registry prefilled with them, and the chain PQ policy row xonePqPolicy with pair ecdsa+mldsa87, account scheme [3], minCategory 5, registration 1800, hybrid 3600."),
                )
                .arg(
                    Arg::new("keys")
                        .long("keys")
                        .value_name("DIR")
                        .help("Key sets made beforehand instead of fresh ones: DIR/v<i>/validator.key (hex secp256k1 secret) for masternode i from 0; with --pq also DIR/password (mode 0600) and DIR/pq/<address>-{seal,vote,timeout}.json. A DIR/v<masternodes> set is refused."),
                )
                .arg(
                    Arg::new("pq-backup")
                        .long("pq-backup")
                        .value_name("BLOCK")
                        .num_args(0..=1)
                        .default_missing_value("5400")
                        .requires("pq")
                        .hide(!xone_node::PQ_DEVNET_BUILD)
                        .help("With --pq: the SLH-DSA-SHA2-128s consensus backup. pqBackupSwitchBlock BLOCK (5400 when left out; a multiple of the epoch 900 after 6300) in the genesis config, an SLH-DSA-SHA2-128s keystore per masternode at NET/pq/<address>-backup.json (with --keys: DIR/pq/<address>-backup.json) and its commitment in the role-key registry. From the switch epoch votes and timeouts count only with the backup key, which the node picks up beside --mine.pq-key."),
                )
                .arg(
                    Arg::new("pq-v05")
                        .long("pq-v05")
                        .action(clap::ArgAction::SetTrue)
                        .requires("pq")
                        .conflicts_with("pq-backup")
                        .hide(!xone_node::PQ_DEVNET_BUILD)
                        .help("With --pq, in a pq-devnet build only: a v0.5 network. the canonical WP v0.5 rows are kept (pqVerifyBlock and pqV05Stage1Block at 5400), the v0.5 PQRegistry 0x...009b is installed with each masternode's seal key as its candidate key, and the legacy role-key registry 0x...5051 is not installed."),
                )
                .arg(
                    Arg::new("faucet")
                        .long("faucet")
                        .value_name("ADDR[:WEI]")
                        .help("With --upgrades private-latest: one more funded genesis account, 0x or xdc address, at most 1,000,000 XDC (10^24 wei, the default when WEI is left out), carved from the treasury. A larger amount is refused before any file is written."),
                )
                .arg(
                    Arg::new("treasury")
                        .long("treasury")
                        .value_name("ADDR")
                        .help("Required: the operator account that holds XDC mainnet's total supply less the 0x88 stakes (10,000,000 XDC per masternode) and the test funds (the dev account and --faucet, at most 10,000,000 XDC together). Never the zero address or mainnet's supply holder or foundation wallet."),
                )
                .arg(
                    Arg::new("foundation")
                        .long("foundation")
                        .value_name("ADDR")
                        .help("The foundation wallet that receives 10% of each reward (XDPoS foudationWalletAddr). Default: the devnet genesis's. Never the zero address."),
                )
                .arg(
                    Arg::new("rewards")
                        .long("rewards")
                        .value_name("profile")
                        .default_value("mainnet")
                        .value_parser(["mainnet", "devnet"])
                        .help("Epoch reward and V2 tier rewards. mainnet (default): XDC mainnet's (5,000 XDC per 900-block checkpoint, tier rewards 0). devnet: opt-in for upgrade tests with --upgrades devnet or private-latest, the devnet fork table's (7,125 XDC, tier rewards from round 50,000); NOT mainnet-like, forks.json and the output say so."),
                ),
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
        .subcommand(
            Command::new("engine")
                .about("Engine API tools.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("replay")
                        .about("Feed the engine_* calls recorded by --debug.engine-record to a node started on a COPY of a datadir, and print each response that differs from the recorded one. Give the node flags before `engine` (--chain or a network flag, --datadir <copy>, and free --authrpc.port, --http.port, --port when a node runs on this host); the node starts as a child process, without discovery or peers, and stops at the end. A datadir that another process uses is refused. Exit 1 when a response differs. No call is skipped or changed; getPayload answers can differ because a payload is built again.")
                        .arg(Arg::new("record").value_name("record.jsonl").required(true).help("The record file (<datadir>/engine-record/engine-record.jsonl)."))
                        .arg(Arg::new("to").long("to").value_name("seq").help("Last line (sequence number) to replay.")),
                ),
        )
        .subcommand(Command::new("version").about("Print the version stamp and exit."))
        .subcommand(
            Command::new("setup")
                .about("Guided first-follower setup: collect network, datadir and endpoints, render a config and the next commands, and write them only after confirmation. Cancellation leaves the previous configuration unchanged. A follower plan never enables --mine, so mainnet Gate D stays in force. --plain and NO_COLOR emit no cursor controls.")
                .arg(
                    Arg::new("network")
                        .long("network")
                        .value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES))
                        .help("Built-in network (default: apothem). Mainnet and the retired net2040 are not qualified and need --accept-unqualified."),
                )
                .arg(
                    Arg::new("role")
                        .long("role")
                        .default_value("follower")
                        .help("Node role. Only follower is accepted; start a producer with --mine (and --mine.mainnet on XDC mainnet)."),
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
                .arg(Arg::new("accept-unqualified").long("accept-unqualified").action(clap::ArgAction::SetTrue).help("Plan a follower on a network the support matrix marks not-qualified (mainnet and the retired net2040 today). Without this flag, xone setup refuses them.")),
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
                    "Import a geth block file into the datadir (--datadir and the network flags), through the node's block validation and durable commit, from the datadir's head on. --verify-only imports the file the same way into a new temporary datadir instead (from the genesis of --network, default apothem, or of --override.genesis) and removes it afterwards; nothing is kept.",
                )
                .arg(Arg::new("file").value_name("file").required(true))
                .arg(
                    Arg::new("verify-only")
                        .long("verify-only")
                        .help("Import into a temporary datadir, removed afterwards, with the node's validation and executor; keep nothing")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("no-compact")
                        .long("no-compact")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("network").long("network").value_parser(
                    clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES),
                )),
        )
        .subcommand(
            Command::new("export")
                .about("Write canonical blocks of the datadir as a geth block file. With --input, of a temporary datadir that file is first imported into (as import --verify-only does), removed afterwards.")
                .arg(Arg::new("file").value_name("file").required(true))
                .arg(Arg::new("from").value_name("from"))
                .arg(Arg::new("to").value_name("to"))
                .arg(Arg::new("input").long("input").value_name("blockfile").help("Import this file into a temporary datadir (removed afterwards) and export from it"))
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
                        .arg(Arg::new("to").long("to").value_name("block"))
                        .arg(
                            Arg::new("exec.backend")
                                .long("exec.backend")
                                .value_name("revm|evm2")
                                .default_value("revm")
                                .value_parser(xone_evm::api::Engine::NAMES)
                                .help("Engine of the block executor's transactions. revm (default) as before; evm2 runs each plain EVM transaction on evm2 1.0.0 (needs a build with `--features evm2-backend`, a startup error otherwise). System calls, EIP-8141 frame transactions, traced runs and transactions evm2 refuses stay on revm; the counts are printed after the figures."),
                        ),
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
                    Command::new("clear")
                        .about("Empty one optional table that the node refills or does not need (CodeAnalysis, LogIndex, SelectiveReceipts, TxStateHist, Witnesses, Rewards). Refuses any other table and a running node. Canonical tables (headers, bodies, state) and the segment families are refused by design, with no override flag and no --segment option: the node has no way to rebuild them, so use `xone db drop --chain-data` to resync from genesis. Prints the row count and changes nothing without --yes. Clearing LogIndex also drops its coverage row, and the node rebuilds the index from the first retained block once its head is fresh.")
                        .arg(Arg::new("table").value_name("table").required(true))
                        .arg(Arg::new("yes").long("yes").action(clap::ArgAction::SetTrue).help("Confirm the clear."))
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("drop")
                        .about("Remove the chain data of a stopped node (database, segments, checkpoints, indexes) so it syncs again from genesis. Keeps the keystore, node key, config, chain marker, signer safety record and key-manager state. Refuses a running node and a segment tree outside the datadir. Lists the paths and changes nothing without --yes.")
                        .arg(Arg::new("chain-data").long("chain-data").action(clap::ArgAction::SetTrue).required(true).help("Remove the chain data (the only drop there is)."))
                        .arg(Arg::new("yes").long("yes").action(clap::ArgAction::SetTrue).help("Confirm the drop."))
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("compact-code")
                        .about("Rewrite large Bytecodes rows as bounded compressed records. Legacy and raw rows still read. The node must not be running.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir")),
                )
                .subcommand(
                    Command::new("analyze-code")
                        .about("Deprecated, does nothing: the node analyses code when it loads it and never read the stored jumpdest analysis. Still refuses a running node or a newer schema. Removed in a later release.")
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
                        .about("Deprecated, has no effect: the node never writes stage checkpoints, so no stage can run. Exits 1 with a deprecation error before it reads or copies the datadir. Removed in a later release.")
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
                    Command::new("verify-history")
                        .about("Re-derive the transactions root, withdrawals root, receipts root and logs bloom of every stored block from the body and receipts on disk and compare them with the canonical header (the checks an import runs). Blocks below the first stored body are pruned history and are counted and skipped; a block above it that lacks its body or receipts is a mismatch. Prints one JSON line per mismatch (at most --limit) and a summary. Nothing is written. Exit 1 if any block is bad. The node must be stopped.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("from").long("from").value_name("n").help("First block (default 0)."))
                        .arg(Arg::new("to").long("to").value_name("n").help("Last block (default the head)."))
                        .arg(Arg::new("threads").long("threads").value_name("n").help("Worker threads (default 4)."))
                        .arg(Arg::new("chunk").long("chunk").value_name("n").help("Blocks per chunk (default 2000)."))
                        .arg(Arg::new("limit").long("limit").value_name("n").help("List at most this many mismatches; all are counted (default 20)."))
                        .arg(Arg::new("genesis").long("genesis").value_name("file").help("Genesis JSON of a private chain (as --override.genesis)."))
                        .arg(Arg::new("chainspec").long("chainspec").value_name("file").requires("genesis").help("Fork table of a private chain (as --chainspec)."))
                        .arg(Arg::new("network").long("network").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(["mainnet", "apothem", "devnet", "net2040"])).conflicts_with("genesis").help("Built-in XDC network of the datadir (default: the network its chain marker records)."))
                        .arg(Arg::new("chain").long("chain").value_name("name").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::EthereumNetwork::NAMES)).conflicts_with_all(["network", "genesis"]).help("Built-in Ethereum network of the datadir (default: the network its chain marker records)."))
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
                    Command::new("repair-trie")
                        .about("Compare the stored TrieNodes rows with the rows rebuilt from HashedAccounts and HashedStorages and report each wrong, missing or stale row as JSON. Read-only unless --repair: then, only when the rebuilt root equals the head header's state root, rewrite the wrong and missing rows and delete the stale ones. The rebuild runs in a scratch database (about the size of the hashed state). Takes the datadir lock: the node must be stopped. Exit 1 when rows differ and --repair is not given, or when the hashed state does not give the head root. A datadir with no TrieNodes row and no trieroot marker keeps the trie in memory (--state.disk off): it is reported as memory_state with exit 0, and nothing is rebuilt or written. TrieNodes rows of an older layout (schema before 5, or legacy path keys) are refused.")
                        .arg(Arg::new("datadir").long("datadir").value_name("dir"))
                        .arg(Arg::new("repair").long("repair").action(ArgAction::SetTrue).help("Write the fixes (default: report only)."))
                        .arg(Arg::new("workers").long("workers").value_name("n").help("Rebuild threads (default the cores less one, at most 10)."))
                        .arg(Arg::new("scratch").long("scratch").value_name("dir").help("Directory under which the scratch database is made, as a child xone-repair-trie-<pid>.tmp (default <datadir>/xone). Only that child is removed at the end; the directory and its other files are kept.")),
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
                        )
                        .arg(
                            Arg::new("exec.backend")
                                .long("exec.backend")
                                .value_name("revm|evm2")
                                .default_value("revm")
                                .value_parser(xone_evm::api::Engine::NAMES)
                                .help("Execution engine. revm (default) runs the block executor as before. evm2 runs each case through xone_evm::api::run_tx on evm2 1.0.0, Ethereum and XDC rules (a wide balance is refused); it needs a build with `--features evm2-backend` and is a startup error otherwise. Here evm2 covers the api::run_tx path; `xone evm blocktest` and `xone bench sync` take --exec.backend for the block executor, and the node, t8n and every other command stay on revm."),
                        )
                        .arg(
                            Arg::new("exec.api")
                                .long("exec.api")
                                .action(ArgAction::SetTrue)
                                .help("Run each case through xone_evm::api::run_tx (one transaction on the prestate, no block rules) instead of the block executor. Implied by --exec.backend evm2 and --exec.diff."),
                        )
                        .arg(
                            Arg::new("exec.diff")
                                .long("exec.diff")
                                .action(ArgAction::SetTrue)
                                .help("With the api path, run each case on both revm and evm2 and report every case whose result, logs or state root differ; exit 1 on any divergence. An EIP-8141 frame transaction (type 6) has no api form: it runs on the block executor on both engines and its state root, logs hash and rejection are compared. Needs `--features evm2-backend`."),
                        )
                        .arg(
                            Arg::new("exec.block")
                                .long("exec.block")
                                .action(ArgAction::SetTrue)
                                .conflicts_with_all(["exec.api", "exec.diff", "exec.trace", "json"])
                                .help("Run each case on the block executor (the default path) with the --exec.backend engine, as `xone evm blocktest --exec.backend` does. evm2 needs `--features evm2-backend`."),
                        )
                        .arg(
                            Arg::new("exec.trace")
                                .long("exec.trace")
                                .value_name("call")
                                .value_parser(["call"])
                                .help("With the api path, trace each case with the executor's callTracer (withLog; 4byteTracer reads the same tree); with --exec.diff, a tree that differs between the engines is a divergence. A case evm2 hands to revm (wide balance) is traced on revm."),
                        )
                        .arg(
                            Arg::new("exec.trace.out")
                                .long("exec.trace.out")
                                .value_name("file.jsonl")
                                .requires("exec.trace")
                                .help("With --exec.trace, write each case's traces on the first engine as one JSON line {name, fork, index, callTrace, prestate, prestateDiff} (the tracers' debug form), for comparison with a reference client."),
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
                        )
                        .arg(
                            Arg::new("exec.diff")
                                .long("exec.diff")
                                .action(ArgAction::SetTrue)
                                .help("Run each case on revm and on evm2 and fail the cases whose outcome differs (one passes, or the failure text differs); prints DIVERGENCE with both. Needs `--features evm2-backend`; --exec.backend is ignored."),
                        )
                        .arg(
                            Arg::new("exec.backend")
                                .long("exec.backend")
                                .value_name("revm|evm2")
                                .default_value("revm")
                                .value_parser(xone_evm::api::Engine::NAMES)
                                .help("Engine of the block executor's transactions. revm (default) as before; evm2 runs each plain EVM transaction on evm2 1.0.0 (needs a build with `--features evm2-backend`, a startup error otherwise). System calls, EIP-8141 frame transactions, traced runs and transactions evm2 refuses stay on revm; the counts go to stderr."),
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
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)"))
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
                        .arg(Arg::new("follow.derive-pool").long("follow.derive-pool").action(ArgAction::SetTrue).conflicts_with_all(["no-seal-check", "block-list"]).help("Check a V2 epoch switch past the anchor's epoch instead of stopping there: its list must be the 0x88 candidate pool at its gap block (eth_getProof of the first --rpc, every proof checked against that block's state root) without the penalties the switch header lists, cut to maxMasternodes. The penalties are the header's own, not recomputed: they must name every member of the old list and every miner below the epoch minimum, no one at or above it, and no one outside the old list and the previous switch's penalties (the sign-tx comeback is not checked). Off by default."))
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
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)"))
                .arg(Arg::new("block").long("block").value_name("number|hash|tag").default_value("latest").help("The block to check; its hash pins every read"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
        )
        .subcommand(
            Command::new("wallet-info")
                .about("Print the wallet_addEthereumChain (EIP-3085) descriptor of a running node after checking over its RPC that it serves the intended chain; a mismatch exports nothing (exit 2). Credentials, query and fragment never enter the exported URL.")
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("The node's RPC, used only for the check: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)"))
                .arg(Arg::new("public-url").long("public-url").value_name("url").help("The RPC URL the wallet should use (default: --rpc)"))
                .arg(Arg::new("chain-id").long("chain-id").value_name("n").conflicts_with("network"))
                .arg(Arg::new("network").long("network").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES))),
        )
        .subcommand(
            pq_lab(Command::new("pq")
                .about("Post-quantum tools for a PQ devnet (QNet 5051); register, revoke, keygen, account-keygen, send, convert and signer only in a pq-devnet build.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("register")
                        .about("Register the validator's three ML-DSA-65 role keys (seal, vote, timeout) in the PQ role-key registry 0x...5051 of a running chain: read targetEpoch(), sign each proof of possession, send register(role, key, pop) from the ECDSA key, wait for the receipts and read the records back (MATCH per role). A role already registered is skipped. Registry calls pass --rpc.txfeecap on a PQ chain.")
                        .arg(Arg::new("keystore").long("keystore").value_name("file").required(true).help("ECDSA keystore of the validator (the sender)"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file of the ECDSA keystore and the PQ keystores"))
                        .arg(Arg::new("pq.keyfile").long("pq.keyfile").value_name("file").required(true).help("The <prefix>-seal.json ML-DSA-65 keystore (0600); its -vote.json and -timeout.json siblings are read too, as --mine.pq-key"))
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://")),
                )
                .subcommand(
                    Command::new("revoke")
                        .about("Revoke one role key of the validator (seal, vote or timeout) in the PQ role-key registry 0x...5051 of a running chain, for a lost or stolen key: the current key of the role signs revoke(role, auth), the ECDSA key sends it, and the key stops counting from targetEpoch(). The candidate and its other role keys are unchanged; a revoked role stays revoked. A role already revoked is reported and nothing is sent. Registry calls pass --rpc.txfeecap on a PQ chain.")
                        .arg(Arg::new("keystore").long("keystore").value_name("file").required(true).help("ECDSA keystore of the validator (the sender)"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file of the ECDSA keystore and the PQ keystores"))
                        .arg(Arg::new("pq.keyfile").long("pq.keyfile").value_name("file").required(true).help("The <prefix>-seal.json ML-DSA-65 keystore (0600); the key of --role is read from it or its -vote.json and -timeout.json siblings"))
                        .arg(Arg::new("role").long("role").value_name("role").required(true).value_parser(["seal", "vote", "timeout"]).help("The role whose current key is revoked"))
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://")),
                )
                .subcommand(
                    Command::new("keygen")
                        .about("Make the validator's three role keys (seal, vote, timeout), ML-DSA-65 unless --scheme mldsa87, each from its own operating-system random seed, as <prefix>-seal.json, <prefix>-vote.json and <prefix>-timeout.json (xone-pq-2, mode 0600) under one password. No file is written if any of the three is already there. Prints each file and the keccak256 of its public key; never a seed or the password. The files are what xone pq register --pq.keyfile <prefix>-seal.json and --mine.pq-key read.")
                        .arg(Arg::new("out").long("out").value_name("prefix").required(true).help("Path prefix of the three key files: <prefix>-seal.json, <prefix>-vote.json, <prefix>-timeout.json"))
                        .arg(Arg::new("scheme").long("scheme").value_name("scheme").default_value("mldsa65").value_parser(["mldsa65", "mldsa87"]).help("Hybrid consensus scheme of the three keys: mldsa65 (id 0x0002, default; the keys xone pq register sends to the registry 0x...5051) or mldsa87 (id 0x0003, the ecdsa+mldsa87 pair; the registry does not take them, they go in the genesis)"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file (mode 0600) that encrypts all three keys"))
                        .arg(Arg::new("lightkdf").long("lightkdf").action(clap::ArgAction::SetTrue).help("scrypt N = 2^12 instead of 2^18 (test keys only)")),
                )
                .subcommand(
                    Command::new("account-keygen")
                        .about("Make one type 0x50 account key of any scheme the PQ keystore stores (ML-DSA-44, -65, -87 or one of the twelve SLH-DSA sets), from the operating-system random source, as an xone-pq-2 file (mode 0600) read back with its key pair check. An existing file is never overwritten. Prints the file, the scheme and the keccak256 of the public key; never the secret or the password. The file is what xone pq send --key reads.")
                        .arg(Arg::new("scheme").long("scheme").value_name("id|name").required(true).help("Account scheme: an id (8, 0x8, 0x15) or a name with case and dashes ignored (mldsa44, mldsa65, mldsa87, slh-dsa-sha2-128s ... slh-dsa-shake-256f)"))
                        .arg(Arg::new("out").long("out").value_name("file").required(true).help("The key file to write, mode 0600; an existing file is refused"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file (mode 0600) that encrypts the key"))
                        .arg(Arg::new("lightkdf").long("lightkdf").action(clap::ArgAction::SetTrue).help("scrypt N = 2^12 instead of 2^18 (test keys only)")),
                )
                .subcommand(
                    Command::new("send")
                        .about("Sign and send one type 0x50 transaction on a PQ devnet from the account of the ECDSA --keystore with its PQ --key (any scheme xone pq account-keygen makes). The account's entry in the registry 0x...5050 picks the mode: none sends mode 0, which registers the key; the same key sends mode 1; another key is refused. The registry entry and the nonce are read at the pending block (the head state on a node that builds no pending block). The secp256k1 part signs keccak256(M_c), the PQ part M_c || sender (pure, empty context); the encoding, the recovered sender and the devnet verifier of the scheme are checked before the send. Waits for the receipt and fails unless its status is 0x1. Refused on chain ids 1, 50 and 51.")
                        .arg(Arg::new("keystore").long("keystore").value_name("file").required(true).help("ECDSA keystore of the account (the sender)"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file of the ECDSA keystore and the PQ key"))
                        .arg(Arg::new("key").long("key").value_name("file").required(true).help("The PQ account key (xone-pq-2, mode 0600)"))
                        .arg(Arg::new("scheme").long("scheme").value_name("id|name").help("Refuse to send unless the key is of this scheme"))
                        .arg(Arg::new("to").long("to").value_name("address").required(true).help("Recipient"))
                        .arg(Arg::new("value").long("value").value_name("wei").help("Amount in wei, decimal or 0x hex (default 0)"))
                        .arg(Arg::new("data").long("data").value_name("hex").help("Call data (default empty)"))
                        .arg(Arg::new("gas").long("gas").value_name("n").help("Gas limit (default: eth_estimateGas of the 0x50 call plus a fifth)"))
                        .arg(Arg::new("max-fee").long("max-fee").value_name("wei").help("maxFeePerGas (default: eth_gasPrice)"))
                        .arg(Arg::new("priority-fee").long("priority-fee").value_name("wei").help("maxPriorityFeePerGas (default: the fee cap)"))
                        .arg(Arg::new("no-wait").long("no-wait").action(clap::ArgAction::SetTrue).help("Print the hash and do not wait for the receipt"))
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://")),
                )
                .subcommand(
                    Command::new("signer")
                        .about("The reference remote signer for --signer.remote on a PQ devnet: one process holds the validator's ECDSA key and its three ML-DSA-65 role keys (seal, vote, timeout) and serves the signing envelope on a Unix socket (mode 0600, in a directory of this user closed to others). It signs secp256k1 for the node's domains and ML-DSA-65 only for xone/vote-v2, xone/timeout-v2 and xone/seal-v2, under one fence persisted in --state-dir. The node then runs with --signer.remote unix:<socket> and no --mine.pq-key. Refused on chain ids 1, 50 and 51.")
                        .arg(Arg::new("keystore").long("keystore").value_name("file").required(true).help("ECDSA keystore of the validator"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file of the ECDSA keystore and the PQ keystores"))
                        .arg(Arg::new("pq.keyfile").long("pq.keyfile").value_name("file").required(true).help("The <prefix>-seal.json ML-DSA-65 keystore (0600); its -vote.json and -timeout.json siblings are read too, as --mine.pq-key"))
                        .arg(Arg::new("socket").long("socket").value_name("path").required(true).help("Unix socket to serve; its directory must belong to this user and be closed to group and others"))
                        .arg(Arg::new("state-dir").long("state-dir").value_name("dir").required(true).help("Directory of the fence file (created 0700)"))
                        .arg(Arg::new("chainid").long("chainid").value_name("n").required(true).help("Chain id of the devnet, as the operator types it; 1, 50 and 51 are refused. The signer does not check it against the node: the guard is the node, which reads no PQ keys from a remote signer on chain ids 50 and 51"))
                        .arg(Arg::new("init-fence").long("init-fence").action(clap::ArgAction::SetTrue).help("First start only: write a fence file at 0 when there is none")),
                )
                .subcommand(
                    Command::new("convert")
                        .about("Rewrite a PQ key file as xone-pq-2 under the same password: an xone-pq-1 file made by GP5 geth account pq-keygen, or an xone-pq-2 file. The MAC and the ML-DSA-65 key pair are checked first. The node reads both versions; this only moves a key to the current format.")
                        .arg(Arg::new("in").long("in").value_name("file").required(true).help("The PQ key file to read (xone-pq-1 or xone-pq-2)"))
                        .arg(Arg::new("out").long("out").value_name("file").required(true).help("The xone-pq-2 file to write, mode 0600; an existing file is refused"))
                        .arg(Arg::new("password").long("password").value_name("file").required(true).help("Password file of the key; the new file uses the same password"))
                        .arg(Arg::new("lightkdf").long("lightkdf").action(clap::ArgAction::SetTrue).help("scrypt N = 2^12 instead of 2^18 (test keys only)")),
                )
                .subcommand(
                    Command::new("policy-check")
                        .about("Check the xonePqPolicy row of a genesis file against this build's PQ scheme table with the same function the node runs at start: every scheme id known, no stateful account scheme, every scheme at or above minCategory, epoch-aligned activation heights in order, no pqOnly, never on chain id 50 or 51. Prints the policyHash and the row; exit 1 with the reason when the node would refuse it or the genesis has no row. Runs in every build.")
                        .arg(Arg::new("genesis").required(true).value_name("genesis.json").help("Genesis file that carries config.xonePqPolicy")),
                )
                .subcommand(
                    Command::new("status")
                        .about("Read-only, in every build: for each candidate of the 0x88 contract (or each --address), whether its vote-role PQ key is registered in the registry 0x...5051 for one registry epoch (default targetEpoch()), with the algorithm id and valid_from_epoch, then the registered count against the proposed readiness minimum max(4, ceil(2/3 x current set)). The node does not apply that gate. A second line shows the chain PQ policy (xdc_pqPolicy: policyHash, account schemes, heights) or none. With --address the count covers only the given validators and is not judged against the minimum. All reads are pinned to the head block. Exit 2 when the node cannot be read, answers with an error (also for the size of the current set), or has no registry or no 0x88 contract.")
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                        .arg(Arg::new("epoch").long("epoch").value_name("n").help("Registry epoch to read (default: targetEpoch() of the registry, the first epoch a change sent now reaches)"))
                        .arg(Arg::new("address").long("address").value_name("addr").action(ArgAction::Append).help("Read only this validator; repeat for more, a repeated address is read once (default: the active candidates of 0x88). The count is then not judged against the minimum")),
                )
                .subcommand(
                    Command::new("migration-check")
                        .about("Read-only per-address post-quantum ECDSA-closure rehearsal: queries xone_pqAccountStatus, verifies code/nonce consistency at the requested block, and prints expected vs actual closure for classical transactions, EIP-7702 authorizations, and ECRECOVER without sending any transaction.")
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                        .arg(Arg::new("address").long("address").value_name("addr").required(true).help("Address to check"))
                        .arg(Arg::new("block").long("block").value_name("n").default_value("latest").help("Block number (decimal or 0x hex) or tag (latest)"))
                        .arg(Arg::new("require-closed").long("require-closed").action(clap::ArgAction::SetTrue).help("Exit non-zero unless verdict is old-path-closed")),
                )
                .subcommand(
                    Command::new("derive-seed")
                        .about("Derive a deterministic curve-free ERC-8499 HKDF(\"HBKD/v1\") post-quantum seed and restore fingerprint along the ERC-8517/8519 non-BLS path (m/5326/3600/<index>/0/<alg>). Refuses stateful leanXMSS restoration unless a valid EIP-8559 version 6 --interchange file is supplied. Prints only public metadata (path, scheme, fingerprint); never prints secret bytes.")
                        .arg(Arg::new("seed-file").long("seed-file").value_name("file").required(true).help("Hex or raw master seed file (at least 16 bytes)"))
                        .arg(Arg::new("scheme").long("scheme").value_name("name").default_value("ml-dsa-65").help("PQ scheme: ml-dsa-65, slh-dsa-128s, or lean-xmss"))
                        .arg(Arg::new("index").long("index").value_name("n").default_value("0").help("Account/validator index"))
                        .arg(Arg::new("interchange").long("interchange").value_name("file").help("EIP-8559 version 6 interchange JSON file (required for stateful lean-xmss)")),
                )
                .subcommands(pq_v05_subcommands())
                ))
        .subcommand(
            Command::new("rpc")
                .about("Tools for an RPC endpoint.")
                .subcommand_required(true)
                .subcommand(
                    Command::new("check")
                        .about("Read-only check of an RPC endpoint before an application uses it: chain id (--network or --chain-id), client version, modules, and each required method probed without parameters. A wrong chain is exit 2; an unreachable endpoint or a missing required method is exit 1 and no ready report. Credentials in the URL are neither sent nor printed.")
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)"))
                        .arg(Arg::new("chain-id").long("chain-id").value_name("n").conflicts_with("network"))
                        .arg(Arg::new("network").long("network").value_parser(clap::builder::PossibleValuesParser::new(xone_chainspec::Network::NAMES)))
                        .arg(Arg::new("require").long("require").value_name("m1,m2").help("Methods the application needs (default: the usual read and send set)")),
                ),
        )
        .subcommand(
            Command::new("attach")
                .about("Connect a line REPL to a running node over IPC (default <datadir>/xone.ipc) or --rpc, mapping geth-console calls such as eth.blockNumber and XDPoS.getMasternodes() to JSON-RPC. No JavaScript engine: method calls and literals only. --exec runs one command and exits 1 on an RPC error.")
                .arg(Arg::new("endpoint").value_name("ipc-or-url").help("IPC path or http:// or https:// URL; a self-signed certificate is not accepted (default: <datadir>/xone.ipc)"))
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
                        .arg(Arg::new("pubkey").long("pubkey").value_name("file").help("minisign public key file (default: the pinned release keys keys/xone-release.minisign.pub and keys/xone-release-2026-v1.minisign.pub, built in; a signature by either verifies)"))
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
                .arg(Arg::new("datadir").long("datadir").value_name("dir").default_value("xone-data").help("Datadir containing xone.ipc (and xone.pid when --pidfile is not given)"))
                .arg(Arg::new("pidfile").long("pidfile").value_name("file").help("The node's --pidfile, read for the process id when the IPC reply has none (default: <datadir>/xone.pid)"))
                .arg(Arg::new("ipcpath").long("ipcpath").value_name("path").help("IPC socket path (default: <datadir>/xone.ipc)"))
                .arg(Arg::new("pid").long("pid").value_name("pid").help("Override target process ID"))
                .arg(Arg::new("dry-run").long("dry-run").action(ArgAction::SetTrue).help("Wait for the window and print it without sending SIGTERM"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print machine-readable JSON output")),
        )
        .subcommand(
            Command::new("wait-ready")
                .about("Wait for a running node to be ready (RPC up, right network, not syncing) with a deadline; exit 0 ready, 1 timeout, 2 wrong network.")
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)"))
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
                .about("Print the shell completion script for bash, zsh or fish.")
                .arg(
                    Arg::new("shell")
                        .required(true)
                        .value_parser(["bash", "zsh", "fish"]),
                ),
        )
        .subcommand(Command::new("manpage").about("Print the xone(1) manual page as roff."))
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
            .aliases(
                x.aliases
                    .iter()
                    .chain(x.deprecated)
                    .chain(extra_aliases(x.name))
                    .chain(extra_deprecated(x.name)),
            )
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
    for x in IGNORED_FLAGS {
        let mut a = Arg::new(x.name).long(x.name).aliases(x.aliases).hide(true);
        a = match x.kind {
            IgnoredKind::UintPositive | IgnoredKind::Int => {
                a.value_name("<n>").num_args(1).action(ArgAction::Set)
            }
            IgnoredKind::Hash | IgnoredKind::Policy | IgnoredKind::String => {
                a.value_name("<string>").num_args(1).action(ArgAction::Set)
            }
            IgnoredKind::Bool => a
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("true")
                .action(ArgAction::Set),
        };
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

/// `xone pq profile-keygen`, `xone pq profile-leaf-audit` and `xone pq profile-leaf-restore`, lab builds only (`pq-profiles-lab`); the
/// default build has no such subcommand.
#[cfg(feature = "pq-profiles-lab")]
fn pq_lab(c: Command) -> Command {
    c.subcommand(
        Command::new("profile-leaf-audit")
            .about("Lab only: read a node's pq-leaf.log with the public data of the genesis profile row and print one JSON object (key row address, key range, records, signed, burned, leaves, last round, restore floor). Reads no key, writes nothing, takes no lock. Exits 1 on a log a signer would refuse to open, a log whose key no row names, or a recorded leaf outside the row's range.")
            .arg(Arg::new("genesis").long("genesis").value_name("file").required(true).help("Genesis file with the xonePqProfileLab row"))
            .arg(Arg::new("log").long("log").value_name("file").required(true).help("The node's pq-leaf.log")),
    )
    .subcommand(
        Command::new("profile-leaf-restore")
            .about("Lab only: restore a backed-up pq-leaf.log of a stateful signing key. Reads the backup with the public data of the genesis profile row (no key, no password), appends the restore floor (the largest of --floor-round and the highest round the backup recorded) and writes the result to a new --out file (0600, never written over). A signer that starts on the restored log refuses every round at or below the floor plus one. Does not talk to a node: --floor-round is the highest certified round of the synced chain, read by the operator. Exits 1 on a backup a signer would refuse to open, a backup whose key no row names, a recorded leaf outside the row's range, or an --out that exists.")
            .arg(Arg::new("genesis").long("genesis").value_name("file").required(true).help("Genesis file with the xonePqProfileLab row"))
            .arg(Arg::new("backup").long("backup").value_name("file").required(true).help("The backed-up pq-leaf.log (read only)"))
            .arg(Arg::new("floor-round").long("floor-round").value_name("round").required_unless_present("rpc").conflicts_with("rpc").help("The highest round of a verified vote or timeout certificate on the synced chain"))
            .arg(Arg::new("rpc").long("rpc").value_name("url").help("Read the chain floor from this node instead of --floor-round: its chain id must be the genesis's, eth_syncing must be false, and the floor is the round of its head block (at or above the round of the head's quorum certificate)"))
            .arg(Arg::new("out").long("out").value_name("file").required(true).help("New file for the restored log; it must not exist")),
    )
    .subcommand(
        Command::new("profile-keygen")
            .about("Lab only: make fresh keys for the profile smoke run (labs/pq/profile-smoke): per validator a secp256k1 validator.key and a pq-profile-key.json, plus password and a public manifest.json. Refuses an existing non-empty --out. Prints public data only.")
            .arg(Arg::new("pair").long("pair").value_name("pair").required(true).value_parser(["leanxmss", "leanxmss160", "mldsa65", "falcon512", "falcon1024"]).help("Signature pair of the profile: leanxmss is the 144-bit leanXMSS, leanxmss160 the 160-bit one (leanEthereum/leanVM#1182, lab pin)"))
            .arg(Arg::new("validators").long("validators").value_name("n").required(true).help("Number of validators (1 to 1000)"))
            .arg(Arg::new("out").long("out").value_name("dir").required(true).help("New or empty output directory (0700); files are 0600"))
            .arg(Arg::new("chain-id").long("chain-id").value_name("id").required(true).help("Chain id the proofs of possession are bound to"))
            .arg(Arg::new("profile-id").long("profile-id").value_name("id").default_value("1").help("Profile id the proofs of possession are bound to (the genesis row's profileId)"))
            .arg(Arg::new("leaves").long("leaves").value_name("n").default_value("16384").help("leanxmss: leaves of the range every validator shares, [f, f+n-1], the last leaf at most 2^32-1: the fixed leaf rule gives every validator the same leaf of a round, 3 a round, so the whole chain stops signing when the range runs out (16384: about 5,460 rounds, 3 h at 2 s). With --first-leaf 1 and 4294967295 leaves each key covers every leaf index, the specification's key; building it hashes 2^32 one-time keys on one core. Each leanxmss key gets a tree cache beside it (pq-profile-key.cache) that the node loads at start instead of rebuilding the key"))
            .arg(Arg::new("first-leaf").long("first-leaf").value_name("f").default_value("1").help("leanxmss: first leaf of the range (at least 1; leaf 0 is the proof of possession)"))
            .arg(Arg::new("keysets").long("keysets").value_name("k").default_value("1").help("Key sets per validator, 1 to 16, for a rotation run: set 1 is pq-profile-key.json and manifest.json, set k is pq-profile-key-v<k>.json and manifest-v<k>.json; the validator key is the same in every set"))
            .arg(Arg::new("jobs").long("jobs").value_name("n").default_value("1").help("Keys built at once, 1 to 64, one thread each unless --key-threads (a leanxmss key builds on one core)"))
            .arg(Arg::new("key-threads").long("key-threads").value_name("n").default_value("1").help("leanxmss160: threads per key, 1 to 256 (--jobs keys at once use jobs x n threads). The key is the same byte for byte for any count. Progress is printed to stderr in whole percents"))
            .arg(Arg::new("resume").long("resume").action(ArgAction::SetTrue).help("leanxmss160: make the run resumable. resume.json, each key's seed (pq-profile-key.seed, 0600, secret like validator.key) and its build progress (pq-profile-key.cache.progress, public tree nodes, written every 5 minutes) stay in --out until the key files are written, and --out is kept if the run fails. The same command with --resume on that directory continues with the same keys; other settings are refused")),
    )
}

#[cfg(not(feature = "pq-profiles-lab"))]
fn pq_lab(c: Command) -> Command {
    c
}

/// The v0.5 `xone pq` subcommands: `v05`, `exit-path2` and `vault`. Built in their own
/// function so the stack frame of [`command`] does not grow in debug builds.
fn pq_v05_subcommands() -> Vec<Command> {
    let pq = Command::new("pq")
                .subcommand(
                    Command::new("v05")
                        .about("Read-only, in every build: the v0.5 standalone PQRegistry 0x...009b of a running chain at one block: slot-0 configuration (epochLen, gapLen, freezeBlock, deadline1Block), latestCommittedEpoch, and the v0.5 migration stage from eth_getPqMigrationStage (unknown on a node that does not serve it). With --address, that address's owner and voter PQ key hashes, candidate record (active, pending, retired, effective key for the epoch), nonce, PQOwnerVault and Exit Path 2 nonce. With --epoch or --keys-root, the PQKeysRoot of that epoch (default latestCommittedEpoch). With --key-hash, whether that key hash is retired. Exit 2 when the node cannot be read or has no PQRegistry at 0x...009b.")
                        .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                        .arg(Arg::new("block").long("block").value_name("number|latest").help("Block to read, decimal or 0x hex (default latest); every read is pinned to it"))
                        .arg(Arg::new("address").long("address").value_name("addr").help("Also read this owner, voter or candidate address"))
                        .arg(Arg::new("epoch").long("epoch").value_name("n").help("Epoch for the effective candidate key and PQKeysRoot (default latestCommittedEpoch)"))
                        .arg(Arg::new("keys-root").long("keys-root").action(ArgAction::SetTrue).help("Also read the PQKeysRoot of the epoch"))
                        .arg(Arg::new("key-hash").long("key-hash").value_name("hash").help("Also report whether this key hash is in retiredKeys"))
                        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                )
                .subcommand(
                    Command::new("exit-path2")
                        .about("Build the requestExitPath2 calldata for PQRegistry 0x...009b (Exit Path 2 of a legacy 0x88 owner after the ECDSA freeze) and print the digest the owner's PQ key signs (tag XDC-PQ-V05-EXIT-PATH2, with the current exit nonce of the owner). Reads only; holds no key and sends nothing. Anyone may relay the signed calldata. Reports when the owner key does not match ownerPqHash or the registry is not frozen yet.")
                        .arg(Arg::new("legacy-owner").long("legacy-owner").value_name("addr").required(true).help("The legacy 0x88 owner whose PQ owner key authorises the exit"))
                        .arg(Arg::new("candidate").long("candidate").value_name("addr").required(true).help("The candidate the exit applies to"))
                        .arg(Arg::new("action").long("action").value_name("resign|withdraw").required(true).value_parser(["resign", "withdraw"]).help("resign (0x88 resign of the candidate) or withdraw (0x88 withdraw of one stake record)"))
                        .arg(Arg::new("sweep-to").long("sweep-to").value_name("addr").required(true).help("Destination of the withdrawn balance; not the zero address"))
                        .arg(Arg::new("withdraw-block").long("withdraw-block").value_name("n").help("withdraw: block of the stake record (default 0)"))
                        .arg(Arg::new("withdraw-index").long("withdraw-index").value_name("n").help("withdraw: index of the stake record (default 0)"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                )
                .subcommand(
                    Command::new("vault")
                        .about("Build PQOwnerVault calldata for one vault operation of a post-freeze newcomer, and print the statement digest the owner PQ key signs (bound to the chain id, the vault, its current vault nonce and the operation). Reads only; holds no key and sends nothing. Anyone may relay the signed calldata.")
                        .subcommand_required(true)
                        .subcommand(
                    Command::new("sweep")
                        .about("vaultSweepPQ: sweep the vault balance to --sweep-to.")
                        .arg(Arg::new("vault").long("vault").value_name("addr").required(true).help("The PQOwnerVault address"))
                        .arg(Arg::new("sweep-to").long("sweep-to").value_name("addr").required(true).help("Destination of the balance"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                        )
                        .subcommand(
                    Command::new("resign")
                        .about("vaultResignPQ: resign the vault's candidate on 0x88.")
                        .arg(Arg::new("vault").long("vault").value_name("addr").required(true).help("The PQOwnerVault address"))
                        .arg(Arg::new("target").long("target").value_name("addr").required(true).help("The vault's candidate"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                        )
                        .subcommand(
                    Command::new("withdraw")
                        .about("vaultWithdrawAndSweepPQ: withdraw one 0x88 stake record into the vault and sweep it to --sweep-to.")
                        .arg(Arg::new("vault").long("vault").value_name("addr").required(true).help("The PQOwnerVault address"))
                        .arg(Arg::new("withdraw-block").long("withdraw-block").value_name("n").required(true).help("Block of the stake record"))
                        .arg(Arg::new("withdraw-index").long("withdraw-index").value_name("n").required(true).help("Index of the stake record"))
                        .arg(Arg::new("sweep-to").long("sweep-to").value_name("addr").required(true).help("Destination of the withdrawn balance"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                        )
                        .subcommand(
                    Command::new("vote")
                        .about("vaultVotePQ: vote for --target on 0x88 with the value sent along.")
                        .arg(Arg::new("vault").long("vault").value_name("addr").required(true).help("The PQOwnerVault address"))
                        .arg(Arg::new("target").long("target").value_name("addr").required(true).help("The candidate to vote for"))
                        .arg(Arg::new("value").long("value").value_name("wei").default_value("0").help("Value to send with the call, in wei"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                        )
                        .subcommand(
                    Command::new("unvote")
                        .about("vaultUnvotePQ: unvote up to --cap wei of the vault's vote for --target on 0x88.")
                        .arg(Arg::new("vault").long("vault").value_name("addr").required(true).help("The PQOwnerVault address"))
                        .arg(Arg::new("target").long("target").value_name("addr").required(true).help("The candidate to unvote"))
                        .arg(Arg::new("cap").long("cap").value_name("wei").required(true).help("Most of the vault's vote to take back, in wei (decimal, or hex with 0x); part of the signed statement"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                        )
                        .subcommand(
                    Command::new("upload-kyc")
                        .about("vaultUploadKYCPQ: upload the KYC string of the vault's candidate on 0x88.")
                        .arg(Arg::new("vault").long("vault").value_name("addr").required(true).help("The PQOwnerVault address"))
                        .arg(Arg::new("kyc").long("kyc").value_name("text").required_unless_present("kyc-file").conflicts_with("kyc-file").help("The KYC string"))
                        .arg(Arg::new("kyc-file").long("kyc-file").value_name("file").help("Read the KYC string from this file"))
                .arg(Arg::new("owner-pk").long("owner-pk").value_name("hex|@file").required(true).help("The owner PQ public key, hex or @file"))
                .arg(Arg::new("scheme").long("scheme").value_name("id").default_value("0x2").help("Scheme id of the owner PQ key (default 0x2, ML-DSA-65)"))
                .arg(Arg::new("signature").long("signature").value_name("hex|@file").help("The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature"))
                .arg(Arg::new("rpc").long("rpc").value_name("url").default_value("http://127.0.0.1:8545").help("RPC of a node of the chain: http:// or https://"))
                .arg(Arg::new("json").long("json").action(ArgAction::SetTrue).help("Print one JSON object")),
                        ),
                );
    pq.get_subcommands().cloned().collect()
}

/// Flags of a lab build only: `docs/cli/flags.md` is the page of the default build and does not list them.
#[cfg(test)]
const LAB_ONLY_FLAGS: &[&str] = &["mine.pq-profile-key", "mine.pq-leaf-log-strict"];

/// The body of `docs/cli/flags.md`.
#[cfg(test)]
pub fn render_doc() -> String {
    let mut s = String::from(
        "# xone flags\n\nGenerated from `bin/xone/src/flags.rs` by the `flags_doc_is_current` test; \
do not edit by hand (`UPDATE_DOCS=1 cargo test -p xone flags_doc` rewrites it).\n\n\
Every flag takes `--name` or `-name` (geth style), `--name value` or `--name=value`. A boolean is \
`--name` or `--name=false`. A flag always wins over the `--config` file. An unknown flag exits 2.\n\n\
Every flag is also an environment variable: `XONE_<NAME>`, the name upper-cased with dots and \
dashes as `_` (`--http.api` is `XONE_HTTP_API`, the config file `XONE_CONFIG`). A flag canonical XDPoSChain has also reads `XDC_<NAME>`, and a flag the XDCIndia geth-XDC fork has (every canonical flag and the fork-only ones) also reads `GETH_<NAME>` (deprecated). `GETH_` is read after `XDC_`; both only when `XONE_<NAME>` is unset and with a warning; a bad `XDC_` or `GETH_` \
value warns and is ignored. Precedence: command line, then environment, then the `--config` file, then the default. \
An empty variable is unset; a bad `XONE_` value exits 2 naming the variable.\n\n\
Source column: file:line in geth-XDC (`XDCIndia/go-ethereum` at `6fc8e8c2`; `flags.go` is \
`cmd/utils/flags.go`), then the `join.sh` launch lines that pass the flag (ItWorksinMyLocal \
`24b915e`, geth line 570, xone line 682).\n\n\
| Flag | Aliases | Default | Meaning | Source |\n|---|---|---|---|---|\n",
    );
    for x in FLAGS.iter().filter(|x| !LAB_ONLY_FLAGS.contains(&x.name)) {
        let (ga, gd) = match geth_spelling(x.name) {
            Some(s) => (s.aliases, s.deprecated),
            None => (&[][..], &[][..]),
        };
        let al: Vec<String> = x
            .aliases
            .iter()
            .chain(ga)
            .map(|a| format!("`-{a}`"))
            .chain(
                x.deprecated
                    .iter()
                    .chain(gd)
                    .map(|a| format!("`-{a}` (deprecated)")),
            )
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
