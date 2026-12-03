//! Typed node configuration. Loaded from TOML, then flags are applied on top
//! with [`Config::set`], so a flag always wins over the file. Defaults follow geth for
//! the flag semantics and ADR-007 for the limits.

use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use xone_chainspec::{EthereumNetwork, Network};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("unknown flag or config key `{0}`")]
    UnknownKey(String),
    #[error("invalid value `{value}` for `{key}`: {why}")]
    Invalid {
        key: String,
        value: String,
        why: &'static str,
    },
    #[error("cannot read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid config file: {0}")]
    Toml(String),
    #[error("{0}")]
    Other(String),
}

/// Built-in network selected by `--xdcmainnet`, `--apothem`, `--xdcdevnet`, `--net2040` or `--network`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Mainnet,
    Apothem,
    Devnet,
    Net2040,
}

impl Profile {
    pub fn of(n: Network) -> Option<Self> {
        match n {
            Network::Mainnet => Some(Self::Mainnet),
            Network::Apothem => Some(Self::Apothem),
            Network::Devnet => Some(Self::Devnet),
            Network::Net2040 => Some(Self::Net2040),
            _ => None,
        }
    }

    pub fn network(self) -> Network {
        match self {
            Self::Mainnet => Network::Mainnet,
            Self::Apothem => Network::Apothem,
            Self::Devnet => Network::Devnet,
            Self::Net2040 => Network::Net2040,
        }
    }
}

/// The `$id` of [`Config::json_schema`]; the trailing number changes with an incompatible change.
pub const CONFIG_SCHEMA_ID: &str = "https://github.com/xOneSH/xone-rs/schema/config/v1.json";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// None: the built-in mainnet unless `override_genesis`, `network_id` or `--chain` is set.
    pub profile: Option<Profile>,
    /// Built-in Ethereum network selected by `--chain mainnet|sepolia|hoodi`.
    /// Distinct from [`Self::profile`]: `--network mainnet` stays XDC chain 50.
    #[serde(default, rename = "chain")]
    #[schemars(with = "Option<String>")]
    pub ethereum_chain: Option<EthereumNetwork>,
    /// `--chain ephemery`: needs `--override.genesis` with the released genesis of the current
    /// iteration ([`xone_chainspec::ephemery`]). Set by the flag only, not a config-file key.
    #[serde(skip)]
    #[schemars(skip)]
    pub ephemery: bool,
    pub network_id: Option<u64>,
    pub datadir: PathBuf,
    /// The frozen history segment tree kept outside the datadir (`--datadir.ancient`).
    /// None: the tree recorded in the datadir, else `<datadir>/xone/static`.
    pub datadir_ancient: Option<PathBuf>,
    /// Bulk-download and snapshot-import staging volume (`--datadir.staging`).
    pub datadir_staging: Option<PathBuf>,
    pub identity: Option<String>,
    /// `--pidfile`: write this process id here at start and remove the file on a clean stop.
    #[serde(alias = "pidfile")]
    pub pid_file: Option<PathBuf>,
    pub override_genesis: Option<PathBuf>,
    /// Fork table of a private chain (`--chainspec`); the table format of `generated/forks.json` with one network.
    pub chainspec: Option<PathBuf>,
    /// Live shadow replay (`--shadow-replay`): a candidate fork table or genesis; each new
    /// block also runs under it and the differences are counted. Nothing is written.
    pub shadow_replay: Option<PathBuf>,
    /// Expectation rules for the live shadow replay (`--shadow-replay.expect`).
    pub shadow_replay_expect: Option<PathBuf>,
    /// Record a changed consensus schedule whose changes all lie ahead of the head
    /// (`--chainspec.update`); a change at an active rule is refused regardless.
    pub chainspec_update: bool,
    /// `name:secret@host:port`, as geth.
    pub ethstats: Option<String>,
    /// `--ethstats.allow-plaintext`: accept a `ws://` stats URL (private devnets only).
    pub ethstats_allow_plaintext: bool,
    pub sync: SyncCfg,
    pub p2p: P2p,
    pub http: Http,
    /// `--graphql`: serve EIP-1767 at `/graphql` on the HTTP listener.
    pub graphql: bool,
    /// `--exec.parallel`: opt-in parallel transaction execution with serial fallback.
    pub exec_parallel: bool,
    /// `--debug.rpc-consensus-url`: follow the head of this trusted RPC endpoint through the
    /// node's own Engine API (Ethereum rules only; tests and debugging).
    pub debug_rpc_consensus_url: Option<String>,
    /// `--vmtrace <name>`: a built-in live tracer (`supply`); None: off.
    pub vmtrace: Option<String>,
    /// `--vmtrace.jsonconfig`: the tracer's JSON config (`{"path","maxSize"}` for supply).
    pub vmtrace_jsonconfig: Option<String>,
    /// `--history.tx-state`: persist per-transaction historical state. Default off.
    pub history_tx_state: bool,
    /// `--store-reward`: keep the reward record of each paying block for `eth_getRewardByHash`. Default off.
    pub store_reward: bool,
    /// `--trace.store`: persist Parity `trace_*` results at canonical import. Default off.
    pub trace_store: bool,
    /// `--trace.store.blocks`: retained canonical blocks of traces (0 keeps all). Default 10000.
    pub trace_store_blocks: u64,
    /// `--trace.store.types`: comma-separated kinds (`trace`, `rewards`). Default `trace,rewards`.
    pub trace_store_types: String,
    /// `--ots.index`: address-appearance index for ots_searchTransactions*. Default off.
    pub ots_index: bool,
    /// `--ots.index.frames`: also index call-frame `from`/`to` (internal calls; trace_filter). Default off.
    pub ots_index_frames: bool,
    /// `--db.autocompact`: compact chain.mdbx at start when due after prune or finalization.
    pub db_autocompact: bool,
    /// `--db.autocompact.interval`: minimum seconds between automatic compactions (default 86400).
    pub db_autocompact_interval: u64,
    /// `--prune.trigger.free-space`: free bytes on the datadir volume below which one bounded prune
    /// runs (0 = off, the default). Never on an archive node.
    pub prune_trigger_free_space: u64,
    /// `--prune.trigger.cooldown`: minimum seconds between two triggered prunes (default 3600).
    pub prune_trigger_cooldown: u64,
    /// `--history.serve`: listen address of the read-only closed-XSEG seed. Empty disables it.
    pub history_serve: Option<String>,
    /// `--history.serve-pin`: `<number>=<0x hash>` bound into the seed manifest.
    pub history_serve_pin: Option<String>,
    /// `--snapshot.interval`: write a snapshot every this many blocks (0: off).
    pub snapshot_interval: u64,
    /// `--snapshot.dir`: where scheduled snapshots go; None: `<datadir>/xone/snapshots`.
    pub snapshot_dir: Option<PathBuf>,
    /// `--snapshot.keep`: scheduled snapshots kept (oldest deleted first).
    pub snapshot_keep: u32,
    /// `--snapshot.background-verify`: replay history to the snapshot anchor in the background.
    pub snapshot_background_verify: bool,
    /// `--snapshot.serve`: listen address of the authenticated snapshot server.
    pub snapshot_serve: Option<String>,
    /// `--snapshot.serve-file`: finalized `.xsnap` to serve.
    pub snapshot_serve_file: Option<PathBuf>,
    /// `--snapshot.serve-token-file`: bearer token and HMAC key for the signed manifest.
    pub snapshot_serve_token_file: Option<PathBuf>,
    /// `--snapshot.serve-max`: concurrent `/snapshot` downloads (default 2).
    pub snapshot_serve_max: u32,
    /// `--snapshot.serve-chain-id`, `--snapshot.serve-anchor`, `--snapshot.serve-state-root`, `--snapshot.serve-pins`.
    pub snapshot_serve_chain_id: Option<u64>,
    pub snapshot_serve_anchor_number: Option<u64>,
    pub snapshot_serve_anchor_hash: Option<String>,
    pub snapshot_serve_state_root: Option<String>,
    pub snapshot_serve_pins: Option<PathBuf>,
    /// `--snapshot.fallback-providers`: allowlisted HTTPS checkpoint providers.
    pub snapshot_fallback_providers: Vec<String>,
    /// `--snapshot.checkpoint`: pinned checkpoint hash.
    pub snapshot_checkpoint: Option<String>,
    /// `--snapshot.checkpoint-quorum`: 0 means a majority of the allowlist.
    pub snapshot_checkpoint_quorum: u32,
    /// `--snapshot.discover`: follow extra provider URLs (off by default).
    pub snapshot_discover: bool,
    /// `--rpc.state-service`: listen address or Unix socket for the read-only pinned state service.
    pub rpc_state_service: Option<String>,
    /// `--rpc.state-token`: shared token required by every remote state-service client.
    pub rpc_state_token: Option<String>,
    pub ws: Ws,
    pub authrpc: AuthRpc,
    pub ipc: Ipc,
    pub mining: Mining,
    pub txpool: TxPool,
    pub logging: Logging,
    pub metrics: Listen,
    pub metrics_push: MetricsPush,
    /// `--metrics.readyz.maxheadage`: /readyz stale_head threshold, seconds.
    pub readyz_max_head_age_secs: u64,
    /// `--metrics.compat geth,besu`: other clients' series names; 0 is off.
    pub metrics_compat: u8,
    /// `--metrics.categories`: bit i is `observe::metrics::CATEGORIES[i]`; all by default.
    pub metrics_categories: u8,
    /// `--permissions.accounts <file>`: Besu's account allowlist TOML. Off when None.
    pub permissions_accounts: Option<PathBuf>,
    /// `--builder.disallow <file>`: Reth's builder-submission disallow list (JSON address array).
    pub builder_disallow: Option<PathBuf>,
    /// Chain-data export to Kafka. Off unless `brokers` is set.
    pub kafka: KafkaCfg,
    /// `--rpc.record <dir>`: record dispatched RPC requests as JSONL. Off when None.
    pub rpc_record: Option<PathBuf>,
    /// Further RPC listeners beside `http` and `ws`, each with its own namespaces, host and
    /// origin lists and its own quotas (every listener is its own `Rpc`). Config file only.
    pub rpc_endpoints: Vec<Endpoint>,
    /// `--rpc.acl`: JSON map of JWT `sub` to allowed method patterns (`*`, `eth_*`, or exact).
    pub rpc_acl: Option<PathBuf>,
    /// `--rpc.historical`: an archive JSON-RPC URL (https, or http on a loopback host) that
    /// answers the reads below this node's history or state floor.
    pub rpc_historical: Option<String>,
    /// `--rpc.txforward`: a trusted JSON-RPC URL (same rule) that also gets each raw
    /// transaction the local pool accepts.
    pub rpc_txforward: Option<String>,
    /// `--rpc.txforward.local`: false is forward-only (validate, forward, keep nothing).
    pub rpc_txforward_local: bool,
    pub pprof: Listen,
    /// `--pprof.push.url` / `--pprof.push.interval`: continuous profiling push.
    pub pprof_push: PprofPush,
    /// `--mcp`: disabled-by-default read-only MCP diagnosis interface.
    pub mcp: Listen,
    /// `--ui`: disabled-by-default read-only node web page (head, peers, tx pool, gas).
    pub ui: Listen,
    /// `--ui.allow-remote`: permit a non-loopback `--ui.addr`.
    pub ui_allow_remote: bool,
    /// `--ui.vhosts`: host names the node page answers to besides loopback; needs
    /// `--ui.allow-remote`.
    pub ui_vhosts: Vec<String>,
    pub limits: Limits,
    pub dev: Dev,
}

/// `--dev`: a one-validator chain made at start (`crate::dev`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Dev {
    pub enabled: bool,
    /// Seconds between blocks.
    pub period: u64,
    /// Funded accounts of the dev chain: the first `accounts` of `mnemonic`.
    pub accounts: u32,
    /// BIP-39 mnemonic of the funded accounts; unset: the public Hardhat test mnemonic.
    pub mnemonic: Option<String>,
    /// Wei per funded account, decimal or 0x hex; unset: 1,000,000,000 XDC.
    pub balance: Option<String>,
    /// Seed of the dev validator key: the same seed (with the same accounts, mnemonic,
    /// balance and period) gives the same validator and genesis; unset: a random key.
    pub seed: Option<String>,
    /// JSON connection file written once the dev node serves: chain id, genesis hash,
    /// bound RPC endpoints and the funded test accounts; removed when the node stops.
    pub connection_file: Option<PathBuf>,
    /// Fixture allocation file: a genesis `alloc` object (balance, nonce, code, storage
    /// per address) merged into the dev genesis; protocol and funded accounts cannot be replaced.
    pub alloc: Option<PathBuf>,
    /// Order of transactions in --dev blocks: `fees` (tip, as every network) or `fifo`
    /// (arrival order; nonce order per sender kept).
    pub order: String,
    /// EVM rules of the dev chain from block 0: a name of `dev::HARDFORKS`.
    pub hardfork: String,
    /// `--dev.explorer`: serve a loopback block explorer UI.
    pub explorer: bool,
    /// `--dev.explorer.addr`.
    pub explorer_addr: String,
    /// `--dev.explorer.port`.
    pub explorer_port: u16,
    /// `--dev.fork`: JSON-RPC URL of a node whose state is pinned for this isolated --dev chain.
    pub fork: Option<String>,
    /// `--dev.fork-block`: `latest` (default) or a quantity; resolved once and stored in `dev/fork.json`.
    pub fork_block: Option<String>,
    /// `--dev.fork-cache`: `off`, or the directory of the proven-read cache; unset is
    /// `$XDG_CACHE_HOME/xone` (else `~/.cache/xone`).
    pub fork_cache: Option<String>,
    /// `--dev.fork-tx`: pin the parent of this transaction's block and replay the block up to it.
    pub fork_tx: Option<String>,
    /// `--dev.fork-tx-after`: also replay the `--dev.fork-tx` transaction itself.
    pub fork_tx_after: bool,
}

/// Chain-data export to a Kafka broker. Off unless `brokers` is set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct KafkaCfg {
    /// Comma-separated `host:port` list. Credentials and URL userinfo are refused.
    pub brokers: Option<String>,
    /// Topic the producer writes records to.
    pub topic: String,
    /// Checkpoint of the last acknowledged record key. Unset: `<datadir>/xone/kafka-checkpoint`.
    pub checkpoint: Option<PathBuf>,
}

/// Metrics push to a Prometheus Pushgateway. Off unless `url` is set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsPush {
    /// `http://host:port[/prefix]`; credentials in the URL are refused.
    pub url: Option<String>,
    pub job: String,
    pub interval_secs: u64,
    /// InfluxDB v1 HTTP endpoint (`http://host:port`). Off when unset.
    pub influx_endpoint: Option<String>,
    pub influx_database: String,
    pub influx_username: Option<String>,
    /// File holding the Influx password; the password itself is never a flag or a config value.
    pub influx_password_file: Option<PathBuf>,
    /// Extra Influx tags, `k=v,k2=v2`.
    pub influx_tags: String,
    /// `--metrics.influxdbv2`: write with the v2 API (token, organization, bucket).
    pub influx_v2: bool,
    /// File holding the InfluxDB v2 token; the token is never a flag or a config value.
    pub influx_token_file: Option<PathBuf>,
    pub influx_organization: String,
    pub influx_bucket: String,
}

/// The sync mode, parsed once from `--syncmode` or `[sync] mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncMode {
    Full,
    Snap,
    Light,
}

impl SyncMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Snap => "snap",
            Self::Light => "light",
        }
    }
}

impl std::fmt::Display for SyncMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SyncCfg {
    /// full, snap or light; fast is stored as snap and beam as full (`sync_mode`).
    #[schemars(with = "String", extend("enum" = ["full", "snap", "fast", "light", "beam"]))]
    pub mode: SyncMode,
    /// `--synctarget`: import up to this block hash and nothing above it (forces full sync).
    pub target: Option<String>,
    /// `--exitwhensynced`: stop the node once synced (with a target: once it is held).
    pub exit_when_synced: bool,
    /// `--halt.block`: import no block above this height, then stop (exit 0).
    pub halt_block: Option<u64>,
    /// `--halt.time`: import no block with a header time at or after this unix time, then
    /// stop (exit 0).
    pub halt_time: Option<u64>,
    /// `--snap.pins`: a pins file (`<number> <0x hash>` per line, the `snapshot import --pins`
    /// form) that pins the pivot's epoch-switch header. Required on XDC mainnet; on the
    /// other XDC networks the header is taken from the peers, with a warning (`spec/snap/pivot.md`).
    pub snap_pins: Option<PathBuf>,
    /// `--snap.gap-rpc`: URL of any archive RPC that serves `eth_getProof`. A snap sync from geth-XDC
    /// peers reads the 0x88 state of the gap blocks below the pivot from it; every proof is verified
    /// against the header, so the RPC is not trusted (`spec/snap/pivot.md`).
    pub snap_gap_rpc: Option<String>,
    /// `--snap.beacon`: the beacon API URL of the node's own consensus client. Under Ethereum rules
    /// `--syncmode snap` takes its pivot from the finalized block there (`eth/v2/beacon/blocks/finalized`).
    pub snap_beacon: Option<String>,
    /// `--era.path`: a directory of era1 / EraE files the Engine API backfill reads blocks from
    /// instead of peers. Ethereum networks only.
    pub era_path: Option<PathBuf>,
    /// `--era.url`: an era1 / EraE mirror the Engine API backfill downloads epoch files from,
    /// each checked against the mirror's checksum list. Ethereum networks only.
    pub era_url: Option<String>,
    /// `--beacon.light`: a beacon API URL served with the light-client endpoints. Under Ethereum
    /// rules the node follows the finalized block that the sync committee signs, with no consensus
    /// client. Needs `--beacon.checkpoint`.
    pub beacon_light: Option<String>,
    /// `--beacon.checkpoint`: the trusted finalized beacon block root the light client starts from.
    pub beacon_checkpoint: Option<String>,
    /// `--beacon.light.head`: also follow the signed optimistic head, not only finalized.
    pub beacon_light_head: bool,
    /// `--beacon.api.header`: `Name: value` headers sent on every `--beacon.light` request
    /// (comma-separated). Secret: redacted in dumps, never logged.
    pub beacon_api_headers: Vec<String>,
    /// `--snap.v2`: use snap/2 access lists (EIP-8189) instead of trie healing when the pivot moves
    /// over a finished download. `auto` (default): when Amsterdam is active at the pivot; `on`;
    /// `off`. Without a snap/2 peer or a window it heals as before.
    pub snap_v2: String,
    /// `--light.checkpoint`: the pinned header hash light-follow starts from.
    pub light_checkpoint: Option<String>,
    /// `--light.upstream`: optional HTTPS (or loopback HTTP) archive used only as a source of
    /// headers and proofs; every proof is still verified against a checked header.
    pub light_upstream: Option<String>,
    /// `--state.disk`: read the head state from the MDBX tables behind bounded caches instead of
    /// holding every row in memory (`docs/ops/disk-state.md`). Unset: on for the official
    /// Ethereum networks (`--chain mainnet|sepolia|hoodi`), whose state does not fit in memory
    /// (a Hoodi full sync reached 6.8 GB RSS by block 31,000); off otherwise, so XDC and custom
    /// genesis chains keep the memory state. Read it with [`Config::state_disk`].
    pub state_disk: Option<bool>,
    /// full, or archive: the state of every block from genesis (`gc_mode`, [`Config::check`]).
    #[schemars(extend("enum" = ["full", "archive"]))]
    pub gcmode: String,
    /// `--prune full|minimal|archive`: a named disk profile. Not a file key: when
    /// given (flag or `XONE_PRUNE`) it fills the history settings still at their defaults, and
    /// `dumpconfig` shows those concrete values. Only with `--chain` or `--override.genesis` ([`Config::check`]).
    #[serde(skip)]
    #[schemars(skip)]
    pub prune: Option<String>,
    /// Start from the anchor of an imported snapshot and keep only the retention window.
    pub minimal: bool,
    /// `--sync.overlap`: a block executes over the head plus the block whose commit is in flight.
    pub overlap: bool,
    pub cache_mb: u32,
    /// `--cache.nocap`: keep an explicit `--cache` above a third of the memory limit.
    pub cache_nocap: bool,
    /// `--cache.prewarm-pool`: between payloads, read the state that the best pool
    /// transactions touch so the disk caches are warm for the next block. Ethereum rules; default off.
    pub cache_prewarm_pool: bool,
    /// `--witness.precompute`: make the execution witness of each new head and keep the
    /// last this many for `debug_executionWitness`; 0 is off.
    pub witness_precompute: u64,
    /// `--witness.keep`: also keep the witness of each new head in the datadir, the last
    /// this many; 0 is off. It makes the witnesses even when `witness_precompute` is 0.
    pub witness_keep: u64,
    /// `--cpu-cores`: cap every compute pool at this many cores; `None`: all available.
    pub cpu_cores: Option<usize>,
    /// Blocks of transaction index kept; 0 is the whole chain.
    pub tx_history: u64,
    /// `--history.state`: recent blocks of state to retain. `None` is unset: a start uses the
    /// persisted datadir policy, or 4096 on a new datadir. `0` keeps every block (archive only).
    pub state_history: Option<u64>,
    /// `--history.preimages`: `all` or `required` (address preimages only).
    pub preimages: String,
    /// `--db.max-size`: bytes the MDBX database may grow to (`docs/ops/db-geometry.md`).
    pub db_max_size: u64,
    /// `--db.growth-step`: bytes the MDBX database grows by.
    pub db_growth_step: u64,
    /// `--db.page-size`: the MDBX page size of a new database; 0 is the MDBX default (4 KiB).
    pub db_page_size: u64,
    /// `--db.readahead`: `auto`, `on`, or `off`.
    pub readahead: String,
    /// `--db.segment-readers`: read handles of closed segment chunks kept open (0 opens a file for
    /// every read).
    pub db_segment_readers: usize,
    /// `--snapshot.chunk-bytes`: rotate a history segment file when it would exceed this size;
    /// 0 keeps rotation on the block grid only.
    pub chunk_bytes: u64,
    /// `--history.bodies`: recent blocks whose bodies are kept; 0 is the whole chain.
    pub body_history: u64,
    /// `--history.receipts`: recent blocks whose receipts are kept; 0 is the whole chain.
    pub receipt_history: u64,
    /// `--history.pre-merge=drop`: no bodies or receipts below the merge block (Ethereum networks).
    pub pre_merge_drop: bool,
    /// `--history.logs`: recent blocks whose logs are served; 0 is the whole chain.
    /// Disk follows `--history.receipts` (logs live in receipts); this is the RPC window.
    pub log_history: u64,
    /// `--history.bodies-from`: backfill bodies down to this block after snap.
    /// `None` keeps the snap floor; `Some(0)` backfills to genesis.
    pub bodies_from: Option<u64>,
    /// `--history.epoch-backfill`: index the epoch switches below the snap pivot from peer headers. Default off.
    pub epoch_backfill: bool,
    /// `--history.receipts-from`: backfill receipts down to this block after snap.
    pub receipts_from: Option<u64>,
    /// `--history.retain-logs`: comma-separated contract addresses whose receipts are kept
    /// after receipt pruning, each with an optional `:full`, `:distance:N` or `:before:B`
    /// window. Empty: no selection.
    pub retain_logs: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct P2p {
    pub port: u16,
    /// None: same as `port`.
    pub discovery_port: Option<u16>,
    pub max_peers: u32,
    /// `--p2p.inbound-per-prefix`: ordinary inbound sessions one public IPv4 /24 or IPv6 /48 may
    /// hold; 0 is no cap.
    pub inbound_per_prefix: usize,
    /// `--p2p.outbound-per-group`: ordinary dialled peers per ASN (with `--p2p.asmap`) or
    /// per /24 or /48; 0 is off. Static and trusted peers are exempt.
    pub outbound_per_group: usize,
    /// `--p2p.maxupload`: GiB per day of bodies, receipts and snap answers; 0: no budget.
    pub max_upload_gib: u64,
    /// the same budget in bytes, which the flag sets ([`parse_upload`]: GiB, or a size with
    /// a K, M, G or T suffix); when not 0 it wins over `max_upload_gib`.
    pub max_upload_bytes: u64,
    pub no_discover: bool,
    /// `--p2p.nodrop`: never drop a random peer at full slots. Without it, Ethereum rules
    /// networks drop one every 3 to 7 minutes (geth); XDC networks never do (masternode peers).
    pub no_drop: bool,
    /// Node allowlist file (a JSON array of enode URLs): when set, only these nodes
    /// connect, in or out.
    pub permissions_nodes: Option<PathBuf>,
    pub nat: Option<String>,
    /// `--p2p.addr`: the IP (v4 or v6) the TCP listener and the discovery socket bind to. None: all
    /// IPv4 interfaces, or 127.0.0.1 for a node that only peers with loopback nodes.
    pub addr: Option<String>,
    /// `--netrestrict`: CIDR masks this node discovers, dials and accepts (geth `Netlist`).
    pub netrestrict: Option<String>,
    /// `--p2p.asmap`: a Bitcoin Core asmap file; the inbound cap then counts per ASN.
    pub asmap: Option<PathBuf>,
    /// `--p2p.proxy`: a SOCKS5 proxy (`ip:port`) for outbound peer dials.
    pub proxy: Option<String>,
    /// `--p2p.onlynet`: `ipv4`, `ipv6` or `proxy`; empty: any.
    pub onlynet: String,
    /// Empty: mainnet, Apothem, devnet and net2040 seed from the built-in list, `seed.xdc.dev`
    /// first (`crate::bootnodes`) unless `--nodiscover` or `--maxpeers 0`; other
    /// chains get none.
    pub bootnodes: Vec<String>,
    /// `--discovery.dns`: EIP-1459 enrtree URLs; `none` turns DNS discovery off. Empty:
    /// the geth ethdisco tree of a built-in Ethereum network, off on XDC networks.
    pub discovery_dns: Vec<String>,
    /// `--eth.requiredblocks`: `<n>=<0x hash>` entries the operator adds to, or uses to replace,
    /// the built-in ones of the network ([`Config::required_blocks`]).
    pub required_blocks: Vec<String>,
    /// `--peers.file`: the persistent peer table; None is `<datadir>/peers.json`.
    pub peers_file: Option<PathBuf>,
    /// `--peers.nopersist`: neither read nor write the peer table.
    pub peers_nopersist: bool,
    /// `--discovery.v4.standard`: send public discv4 type-1 pings (Hive / Ethereum testers).
    /// Default is XDC type 5. Incoming type 1 is always accepted.
    pub standard_ping: bool,
    /// `--discovery.v5`: listen for discv5 on the same UDP port as discv4. Default is off for
    /// XDC networks (discv4 only) and on for Ethereum networks, seeded with their boot ENRs.
    /// Hive sets this when `HIVE_DISCV5=1`.
    pub discv5: bool,
    /// `--discovery.v4`: run discv4 (default). false keeps discv5 only, as geth
    /// `--discovery.v4=false`; discv5 then starts by itself.
    pub discv4: bool,
    /// `--snap.offer2`: advertise snap/2 (EIP-8189) in the hello. Default is snap/1 only,
    /// so two xOne nodes keep the trie-node healing path.
    pub offer_snap2: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Http {
    pub enabled: bool,
    pub addr: String,
    pub port: u16,
    pub api: Vec<String>,
    pub cors: Vec<String>,
    pub vhosts: Vec<String>,
    /// `--rpc.jwtsecret`: with a secret file every request needs an HS256 bearer token.
    pub jwt_secret: Option<PathBuf>,
    /// `--http.rpcprefix`: URL path prefix JSON-RPC is served under; unset serves every path.
    pub rpc_prefix: Option<String>,
    /// `--http.tls.cert`: PEM certificate (enables TLS on the HTTP listener).
    pub tls_cert: Option<PathBuf>,
    /// `--http.tls.key`: PEM private key; required with `tls_cert`.
    pub tls_key: Option<PathBuf>,
    /// `--http.tls.clientca`: PEM CA; when set, clients must present a certificate.
    pub tls_client_ca: Option<PathBuf>,
}

/// One extra RPC listener: `kind` is `http` or `ws`. `origins` is the CORS list of an `http`
/// endpoint and the origin check of a `ws` one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Endpoint {
    #[schemars(extend("enum" = ["http", "ws"]))]
    pub kind: String,
    pub addr: String,
    pub port: u16,
    pub api: Vec<String>,
    pub vhosts: Vec<String>,
    pub origins: Vec<String>,
    pub rpc_prefix: Option<String>,
}

impl Endpoint {
    /// The kind and listen address of entry `i`: the checks `checkconfig` and the RPC
    /// service share, so a bad entry fails before a start, not after a long sync.
    pub fn checked(&self, i: usize) -> Result<(&'static str, std::net::SocketAddr), String> {
        let kind = match self.kind.as_str() {
            "http" => "http",
            "ws" => "ws",
            other => {
                return Err(format!(
                    "rpc_endpoints[{i}]: kind {other:?} is not http or ws"
                ))
            }
        };
        if self.port == 0 {
            return Err(format!("rpc_endpoints[{i}]: port 0 is not a listener"));
        }
        let at = crate::services::rpc::listen_addr(&self.addr, self.port)
            .map_err(|e| format!("--rpc_endpoints[{i}].addr {e}"))?;
        // the namespace names, as the listener's registry takes them (installed extensions pass)
        xone_rpc::policy::registry(&crate::exex::split_namespaces(&self.api).0)
            .map_err(|e| format!("rpc_endpoints[{i}].api: {e}"))?;
        Ok((kind, at))
    }
}

impl Default for Endpoint {
    fn default() -> Self {
        Self {
            kind: "http".into(),
            addr: "127.0.0.1".into(),
            port: 0,
            api: vec!["eth".into(), "net".into(), "web3".into()],
            vhosts: vec!["localhost".into()],
            origins: vec![],
            rpc_prefix: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Ws {
    pub enabled: bool,
    pub addr: String,
    pub port: u16,
    pub api: Vec<String>,
    pub origins: Vec<String>,
    /// `--rpc.jwtsecret`, as for HTTP: the upgrade request carries the token.
    pub jwt_secret: Option<PathBuf>,
    /// `--ws.rpcprefix`: URL path prefix the WebSocket upgrade must use; unset accepts any path.
    pub rpc_prefix: Option<String>,
    /// `--ws.tls.cert`: PEM certificate (enables TLS on the WS listener).
    pub tls_cert: Option<PathBuf>,
    /// `--ws.tls.key`: PEM private key; required with `tls_cert`.
    pub tls_key: Option<PathBuf>,
    /// `--ws.tls.clientca`: PEM CA; when set, clients must present a certificate.
    pub tls_client_ca: Option<PathBuf>,
    /// `--ws.compression`: negotiate RFC 7692 permessage-deflate.
    pub compression: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuthRpc {
    pub addr: String,
    pub port: u16,
    pub jwt_secret: Option<PathBuf>,
    pub vhosts: Vec<String>,
    /// `--authrpc.ipc`: also serve the Engine API on a Unix socket, without a JWT (reth `--auth-ipc`).
    pub ipc: bool,
    /// None: `<datadir>/engine.ipc`.
    pub ipc_path: Option<PathBuf>,
}

impl AuthRpc {
    /// The Engine API socket path: `--authrpc.ipcpath`, else `<datadir>/engine.ipc`.
    pub fn engine_ipc_path(&self, datadir: &std::path::Path) -> PathBuf {
        self.ipc_path
            .clone()
            .unwrap_or_else(|| datadir.join("engine.ipc"))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Ipc {
    pub disabled: bool,
    /// None: `<datadir>/xone.ipc`.
    pub path: Option<PathBuf>,
    /// `--ipc.api`: the namespaces served over IPC. Empty: [`IPC_DEFAULT_API`].
    pub api: Vec<String>,
}

/// The namespaces IPC serves without `--ipc.api`: the local socket (mode 0600) serves every
/// built-in administrative namespace, as geth's.
pub const IPC_DEFAULT_API: &[&str] = &[
    "eth", "net", "web3", "txpool", "admin", "debug", "XDPoS", "perm", "miner",
];

/// `[txpool]`: geth-XDC `--txpool.*` (`cmd/utils/flags.go:487-528`); a zero value means the
/// default, as geth `legacypool.Config.sanitize`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TxPool {
    pub price_limit: u64,
    pub price_bump: u64,
    pub account_slots: u64,
    pub global_slots: u64,
    pub account_queue: u64,
    pub global_queue: u64,
    pub lifetime_secs: u64,
    /// Remote transaction ingress (`--txpool.ingress`): `all` (the default), `trusted`
    /// (only from trusted and static peers) or `none`. Blocks, consensus messages, local RPC
    /// submissions and the validators' sign transactions (to 0x89 or 0x90) are never limited.
    pub ingress: String,
    /// Outbound transaction gossip (`--txpool.gossip`): `all` (the default), `trusted`
    /// (only to trusted and static peers) or `none`.
    pub gossip: String,
    /// `--txpool.gossip.mode`: how many peers get a transaction whole, the rest its hash: `sqrt`
    /// (the default, `ceil(sqrt(n))`), `all` or `max:N`.
    pub gossip_mode: String,
    /// `--txpool.nolocalgossip`: transactions of local senders and local RPC submissions are not
    /// gossiped (still pooled, mined and forwarded), and `GetPooledTransactions` does not serve them.
    pub no_local_gossip: bool,
    /// (`--txpool.locals`): the operator's own senders, comma-separated addresses. Their
    /// transactions pass under the price floor and are never evicted for price.
    pub locals: Vec<String>,
    /// (`--txpool.priority-senders`): named senders, comma-separated addresses, never
    /// evicted for price and first in a block after the special transactions.
    pub priority_senders: Vec<String>,
    /// (`--txpool.filter`): addresses refused at pool admission (sender, recipient, 7702
    /// delegates and authorities, access list), comma-separated or a file path. Empty is off.
    pub filter: String,
    /// `--txpool.nolocals`: no local senders, no tracking, no journal (the behaviour before local-transaction tracking).
    pub nolocals: bool,
    /// `--txpool.censor.detect`: note when a pool transaction of a watched address stays out of blocks that had room. Off by default.
    pub censor_detect: bool,
    /// `--txpool.censor.addresses`: the watched addresses (sender or recipient), comma-separated.
    pub censor_addresses: Vec<String>,
    /// `--txpool.censor.blocks`: blocks with room a watched transaction may miss before it is reported.
    #[schemars(range(min = 1))]
    pub censor_blocks: u64,
    /// `--blobpool.datacap`: sidecar bytes of pooled blob transactions (Ethereum rules;
    /// they are in memory); 0 is no cap.
    pub blob_datacap: u64,
    /// `--blobpool.maxperaccount`: blob transactions one sender may hold; 0 is no limit.
    pub blob_per_account: u64,
    /// `--txpool.journal`: the journal of local RPC submissions, relative to the chain directory.
    /// Empty: no journal.
    pub journal: String,
    /// `--txpool.rejournal`: seconds between journal rewrites.
    #[schemars(range(min = 1))]
    pub rejournal_secs: u64,
}

/// The values of [`TxPool::ingress`].
pub const TX_INGRESS: [&str; 3] = ["all", "trusted", "none"];

/// Who remote transactions are taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TxIngress {
    #[default]
    All,
    Trusted,
    None,
}

impl TxIngress {
    /// Whether a peer's ordinary transactions are taken.
    pub fn takes(self, trusted_peer: bool) -> bool {
        match self {
            Self::All => true,
            Self::Trusted => trusted_peer,
            Self::None => false,
        }
    }
}

impl TxPool {
    /// The parsed [`TxPool::gossip`], as the same type as [`TxIngress`] (who, not from whom).
    pub fn tx_gossip(&self) -> Result<TxIngress, ConfigError> {
        match self.gossip.as_str() {
            "all" => Ok(TxIngress::All),
            "trusted" => Ok(TxIngress::Trusted),
            "none" => Ok(TxIngress::None),
            v => Err(invalid("txpool.gossip", v, "all, trusted or none")),
        }
    }

    /// The parsed [`TxPool::gossip_mode`].
    pub fn gossip_fanout(&self) -> Result<xone_builder::txpool::propagate::Fanout, ConfigError> {
        use xone_builder::txpool::propagate::Fanout;
        match self.gossip_mode.as_str() {
            "sqrt" => Ok(Fanout::Sqrt),
            "all" => Ok(Fanout::All),
            v => v
                .strip_prefix("max:")
                .and_then(|n| n.parse().ok())
                .map(Fanout::Max)
                .ok_or_else(|| invalid("txpool.gossip.mode", v, "sqrt, all or max:N")),
        }
    }

    /// The parsed [`TxPool::ingress`].
    pub fn tx_ingress(&self) -> Result<TxIngress, ConfigError> {
        match self.ingress.as_str() {
            "all" => Ok(TxIngress::All),
            "trusted" => Ok(TxIngress::Trusted),
            "none" => Ok(TxIngress::None),
            v => Err(invalid("txpool.ingress", v, "all, trusted or none")),
        }
    }

    /// The parsed [`TxPool::locals`]; none with `nolocals`.
    /// The parsed `--txpool.priority-senders`.
    pub fn priority_addrs(&self) -> Result<Vec<alloy_primitives::Address>, ConfigError> {
        self.priority_senders
            .iter()
            .map(|a| {
                a.parse().map_err(|_| {
                    invalid("txpool.priority-senders", a, "comma-separated 0x addresses")
                })
            })
            .collect()
    }

    /// The parsed `--txpool.censor.addresses`.
    pub fn censor_addrs(&self) -> Result<Vec<alloy_primitives::Address>, ConfigError> {
        self.censor_addresses
            .iter()
            .map(|a| {
                a.parse().map_err(|_| {
                    invalid("txpool.censor.addresses", a, "comma-separated 0x addresses")
                })
            })
            .collect()
    }

    pub fn local_senders(&self) -> Result<Vec<alloy_primitives::Address>, ConfigError> {
        if self.nolocals {
            return Ok(Vec::new());
        }
        self.locals
            .iter()
            .map(|a| {
                a.parse()
                    .map_err(|_| invalid("txpool.locals", a, "comma-separated 0x addresses"))
            })
            .collect()
    }

    pub fn pool_config(&self) -> xone_builder::txpool::Config {
        xone_builder::txpool::Config {
            price_limit: self.price_limit,
            price_bump: self.price_bump,
            account_slots: self.account_slots,
            global_slots: self.global_slots,
            account_queue: self.account_queue,
            global_queue: self.global_queue,
            lifetime_secs: self.lifetime_secs,
        }
        .sanitized()
    }
}

impl Default for TxPool {
    fn default() -> Self {
        let d = xone_builder::txpool::Config::default();
        Self {
            price_limit: d.price_limit,
            price_bump: d.price_bump,
            account_slots: d.account_slots,
            global_slots: d.global_slots,
            account_queue: d.account_queue,
            global_queue: d.global_queue,
            lifetime_secs: d.lifetime_secs,
            ingress: "all".into(),
            gossip: "all".into(),
            gossip_mode: "sqrt".into(),
            no_local_gossip: false,
            locals: Vec::new(),
            filter: String::new(),
            priority_senders: Vec::new(),
            nolocals: false,
            censor_detect: false,
            censor_addresses: Vec::new(),
            censor_blocks: 5,
            blob_datacap: 1 << 30,
            blob_per_account: 16,
            journal: "txpool-locals.bin".into(),
            rejournal_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Mining {
    pub mine: bool,
    /// `--mine.shadow`: build and sign every turn, never broadcast or import (any network).
    pub shadow: bool,
    pub etherbase: Option<String>,
    /// File with the account password. The password itself is never a flag or a key.
    pub password_file: Option<PathBuf>,
    /// Keystore file of the validator key (`--keystore`). Block production needs it and the password file.
    pub keystore: Option<PathBuf>,
    pub unlock: Vec<String>,
    /// The signer's quiet window in seconds (`--miner.quietwindow`, ADR-010 section 8). Only a value
    /// at or above the network's (`ChainSpec::quiet_window`) is accepted.
    pub quiet_window: Option<u64>,
    /// A shorter first wait for a planned key handover (`--miner.handover`, ADR-010 section 8).
    /// Below the quiet window it is allowed down to 0; a sighting of our key still restarts the full window.
    pub handover: Option<u64>,
    /// The producer's gas ceiling (`--miner.gaslimit`, geth `Config.GasCeil`). On a chain with the
    /// `DynamicGasLimitBlock` row: the limit itself below the row, a target stepped toward by at most
    /// `parent / 1024 - 1` per block from it. Not read on a chain without the row. Unset is geth's
    /// default (60M). The range 5,000 to 420,000,000 is an xone check (geth has none).
    #[schemars(range(min = 5000, max = 420000000))]
    pub gas_limit: Option<u64>,
    /// The producer's gas-floor target (`--miner.gasfloor`). From the `DynamicGasLimitBlock`
    /// row the producer steps toward this value (at most `parent / 1024 - 1` a block). Must be at
    /// most the ceiling. Not read on a chain without the row, or below the row (the limit is the
    /// ceiling). Unset means the ceiling is the target. Same 5,000 to 420,000,000 range.
    #[schemars(range(min = 5000, max = 420000000))]
    pub gas_floor: Option<u64>,
    /// `--builder.extradata`: the `extraData` of the Engine API payloads this node builds,
    /// at most 32 bytes (the Ethereum header limit). Unset is empty.
    pub builder_extradata: Option<String>,
    /// `--signer.remote`: URL of an external signer.
    pub signer_remote: Option<String>,
    /// `--signer.address`: validator address the remote signer must hold.
    pub signer_address: Option<String>,
    /// `--signer.timeout`: request deadline in milliseconds (default 2000).
    pub signer_timeout_ms: Option<u64>,
    /// `--signer.retries`: extra attempts for connect/429/503 failures (default 2).
    pub signer_retries: Option<u64>,
    /// `--signer.tls-ca`: CA PEM trusted for an https:// remote signer.
    /// When set, only this file is the trust root; when unset, the public roots are used.
    pub signer_tls_ca: Option<PathBuf>,
    /// `--signer.tls-cert`: client certificate PEM for mutual TLS.
    pub signer_tls_cert: Option<PathBuf>,
    /// `--signer.tls-key`: client key PEM for `--signer.tls-cert`.
    pub signer_tls_key: Option<PathBuf>,
    /// `--signer.tls-key-password`: file holding the key password (never the password itself).
    pub signer_tls_key_password: Option<PathBuf>,
    /// `--signer.allow-http`: development-only plaintext HTTP to a non-loopback host.
    /// Refused on public mainnets (XDC chain id 50 and Ethereum chain id 1).
    pub signer_allow_http: bool,
    /// `--signer.token-file`: file (mode 0600) holding the bearer token for the remote signer
    /// (never the token itself).
    pub signer_token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    /// 0 silent .. 5 detail.
    pub verbosity: u8,
    /// `text` or `json` (one object per line).
    pub format: String,
    /// Per-target verbosity, `xone_net=4,xone_sync::snap=5`.
    pub vmodule: String,
    /// `--debug.logslowblock` as a Go duration: log each imported block slower than this; 0 logs
    /// every block, a negative value is off (geth-XDC semantics and default).
    pub slow_block: String,
    /// `--tracing.otlp`: OTLP/HTTP collector (`http://` or `https://`). Off when unset.
    pub otlp: Option<String>,
    /// `--tracing.otlp.queue`: bounded export queue. A full queue drops the span.
    pub otlp_queue: u64,
    /// `--logs.otlp`: OTLP/HTTP collector for log records. Off when unset.
    pub logs_otlp: Option<String>,
    /// `--logs.otlp.filter`: the records exported, `info` or `warn,xone_rpc=debug`.
    pub logs_otlp_filter: String,
    /// `--log.journald`: also write records to the systemd journal. Off by default.
    pub journald: bool,
    /// `--log.journald.filter`: the records sent to the journal, `warn` or `info,xone_rpc=debug`.
    pub journald_filter: String,
    /// `--log.file`: write rotated logs here instead of stdout. Unset keeps stdout.
    pub file: Option<std::path::PathBuf>,
    /// `--log.file.max-size`: rotate when the current file exceeds this many bytes (default 64 MiB).
    pub file_max_size: u64,
    /// `--log.file.max-files`: current file plus this many-1 archives (default 8).
    pub file_max_files: u64,
    /// `--log.file.compress`: gzip retired log files as `<path>.N.gz`.
    pub file_compress: bool,
    /// `--log.stdout.verbosity`: with `--log.file`, also log to stdout at this level
    /// (0 off, the default); `--verbosity` and `--log.vmodule` then filter the file.
    pub stdout_verbosity: u8,
    /// `--log.stdout.vmodule`: per-module levels of that stdout sink.
    pub stdout_vmodule: String,
}

impl Logging {
    /// The logger's level table and format; `Config::set` and `from_toml` have checked both.
    pub fn levels(
        &self,
    ) -> Result<(crate::observe::logs::LevelCfg, crate::observe::logs::Format), ConfigError> {
        let modules = crate::observe::logs::parse_vmodule(&self.vmodule)
            .map_err(|w| invalid("log.vmodule", &self.vmodule, w))?;
        let format = self
            .format
            .parse()
            .map_err(|w| invalid("log.format", &self.format, w))?;
        Ok((
            crate::observe::logs::LevelCfg {
                verbosity: self.verbosity,
                modules,
            },
            format,
        ))
    }

    /// the stdout sink's levels beside `--log.file`; `None` when there is no second sink.
    pub fn stdout_tee(&self) -> Result<Option<crate::observe::logs::LevelCfg>, ConfigError> {
        let modules = crate::observe::logs::parse_vmodule(&self.stdout_vmodule)
            .map_err(|w| invalid("log.stdout.vmodule", &self.stdout_vmodule, w))?;
        let file = self
            .file
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty());
        Ok(
            (file && (self.stdout_verbosity > 0 || !modules.is_empty())).then_some(
                crate::observe::logs::LevelCfg {
                    verbosity: self.stdout_verbosity,
                    modules,
                },
            ),
        )
    }

    /// Stdout, or a size-rotated file when `--log.file` is set.
    pub fn sink(&self) -> Result<crate::observe::logs::SinkCfg, ConfigError> {
        let Some(path) = self.file.as_ref().filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(crate::observe::logs::SinkCfg::Stdout);
        };
        if self.file_max_size < 1024 {
            return Err(invalid(
                "log.file.max-size",
                &self.file_max_size.to_string(),
                "at least 1024 bytes",
            ));
        }
        if self.file_max_files == 0 {
            return Err(invalid("log.file.max-files", "0", "at least 1"));
        }
        Ok(crate::observe::logs::SinkCfg::File {
            path: path.clone(),
            max_bytes: self.file_max_size,
            files: self.file_max_files as usize,
            compress: self.file_compress,
        })
    }

    /// The slow-block threshold; `None` is off.
    pub fn slow_block_threshold(&self) -> Result<Option<std::time::Duration>, ConfigError> {
        crate::observe::slow::parse_duration(&self.slow_block).map_err(|_| {
            invalid(
                "debug.logslowblock",
                &self.slow_block,
                "a Go duration: 1s, 500ms, 0 (every block) or -1ns (off)",
            )
        })
    }
}

/// `--pprof.push.*`: push a CPU profile (and the heap profile when sampling is on) every
/// `interval_secs` to a Pyroscope-compatible server. Off unless `url` is set; the
/// `Authorization` value comes only from `XONE_PPROF_PUSH_AUTH`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PprofPush {
    pub url: Option<String>,
    pub interval_secs: u64,
}

impl Default for PprofPush {
    fn default() -> Self {
        Self {
            url: None,
            interval_secs: 60,
        }
    }
}

/// A side listener (metrics, pprof).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Listen {
    pub enabled: bool,
    pub addr: String,
    pub port: u16,
}

/// ADR-007 proposals. TOML only, except the RPC caps that geth also has as flags:
/// `rpc_gas_cap` (`--rpc.gascap`), `rpc_tx_fee_cap` (`--rpc.txfeecap`),
/// `rpc_allow_unprotected_txs` (`--rpc.allow-unprotected-txs`), `rpc_evm_timeout_ms`
/// (`--rpc.evmtimeout`), `rpc_batch_items` (`--rpc.batch-request-limit`) and
/// `rpc_response_bytes` (`--rpc.batch-response-max-size`). A flag wins over the file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Whole shutdown budget (5 s).
    #[schemars(range(min = 1))]
    pub stop_timeout_ms: u64,
    /// Budget of one service inside it.
    #[schemars(range(min = 1))]
    pub service_stop_timeout_ms: u64,
    #[schemars(range(min = 1))]
    pub rpc_http_connections: u32,
    pub rpc_http_waiting: u32,
    #[schemars(range(min = 1))]
    pub rpc_http_in_flight: u32,
    #[schemars(range(min = 1))]
    pub rpc_ws_connections: u32,
    #[schemars(range(min = 1))]
    pub rpc_ipc_connections: u32,
    #[schemars(range(min = 1))]
    pub rpc_body_bytes: u64,
    #[schemars(range(min = 1))]
    pub rpc_batch_items: u32,
    #[schemars(range(min = 1))]
    pub rpc_response_bytes: u64,
    /// Gas cap of `eth_call` and `eth_estimateGas`; 0 is no cap.
    pub rpc_gas_cap: u64,
    /// Fee cap in ether of a transaction sent over RPC; 0 is no cap.
    pub rpc_tx_fee_cap: f64,
    /// Admit legacy transactions without EIP-155 replay protection over RPC.
    pub rpc_allow_unprotected_txs: bool,
    /// Write addresses in RPC responses with the `xdc` prefix (XDC chains only).
    pub rpc_xdc_prefix: bool,
    /// Deadline of `eth_call`; 0 keeps the RPC class deadline.
    pub rpc_evm_timeout_ms: u64,
    /// `--rpc.slow`: log each RPC request that runs at least this long; 0 is off.
    pub rpc_slow_ms: u64,
    /// `--rpc.rangelimit`: max `eth_getLogs` / `trace_filter` / `debug_getModifiedAccountsByNumber` / `debug_getModifiedAccountsByHash` block range; 0 is no limit.
    pub rpc_range_limit: u64,
    /// `--rpc.logs.maxresults`: max logs a query may return; 0 is no limit.
    pub rpc_logs_max_results: u64,
    /// `--rpc.trace.maxitems`: most items in one `debug_traceCallMany` or `debug_traceSequence` request; 0 is no limit.
    pub rpc_trace_max_items: u64,
    /// `--rpc.bucket.burst`: per-client token-bucket burst in cost units.
    #[schemars(range(min = 1, max = 1_000_000_000))]
    pub rpc_bucket_burst: u64,
    /// `--rpc.bucket.rate`: per-client token-bucket refill in cost units per second.
    #[schemars(range(min = 1, max = 1_000_000_000))]
    pub rpc_bucket_rate: u64,
    /// `--rpc.bucket.scope`: `client` (the bucket above is per client) or `transport` (one bucket).
    #[schemars(extend("enum" = ["client", "transport"]))]
    pub rpc_bucket_scope: String,
    /// `--rpc.bucket.global.burst`: burst of the one bucket shared by all clients.
    #[schemars(range(min = 1, max = 1_000_000_000))]
    pub rpc_bucket_global_burst: u64,
    /// `--rpc.bucket.global.rate`: refill of the one bucket shared by all clients, units per second.
    #[schemars(range(min = 1, max = 1_000_000_000))]
    pub rpc_bucket_global_rate: u64,
    /// `--rpc.class.concurrency`: C1, C2, C3 in-flight caps; C0 stays the transport default.
    pub rpc_class_concurrency: [u32; 3],
    /// `--gpo.blocks`: recent blocks the fee oracle samples (1 to 1024).
    #[schemars(range(min = 1, max = 1024))]
    pub rpc_gpo_blocks: u32,
    /// `--gpo.percentile`: percentile of the sampled tips (0 to 100).
    #[schemars(range(max = 100))]
    pub rpc_gpo_percentile: u32,
    /// `--gpo.maxprice`: highest suggested tip, in wei.
    pub rpc_gpo_max_price: u64,
    /// `--gpo.ignoreprice`: tips below this, in wei, are not sampled.
    pub rpc_gpo_ignore_price: u64,
    /// Disk watermark (ADR-007 section 7): the larger of the percent of the datadir filesystem and the
    /// byte floor wins. Import stops below `stop`, resumes above `resume`, the node exits below `exit`.
    #[schemars(range(max = 100))]
    pub disk_stop_pct: u8,
    pub disk_stop_min_bytes: u64,
    #[schemars(range(max = 100))]
    pub disk_resume_pct: u8,
    pub disk_resume_min_bytes: u64,
    #[schemars(range(max = 100))]
    pub disk_exit_pct: u8,
    pub disk_exit_min_bytes: u64,
    /// Seconds between two samples of free space. At least 1.
    #[schemars(range(min = 1))]
    pub disk_sample_secs: u32,
}

macro_rules! defaults {
    ($t:ty { $($f:ident : $v:expr),* $(,)? }) => {
        impl Default for $t {
            fn default() -> Self { Self { $($f: $v),* } }
        }
    };
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

defaults!(Config {
    profile: None,
    ethereum_chain: None,
    ephemery: false,
    network_id: None,
    datadir: PathBuf::from("xone-data"),
    datadir_ancient: None,
    datadir_staging: None,
    identity: None,
    pid_file: None,
    override_genesis: None,
    chainspec: None,
    shadow_replay: None,
    shadow_replay_expect: None,
    chainspec_update: false,
    ethstats: None,
    ethstats_allow_plaintext: false,
    sync: SyncCfg::default(),
    p2p: P2p::default(),
    http: Http::default(),
    graphql: false,
    exec_parallel: false,
    debug_rpc_consensus_url: None,
    vmtrace: None,
    vmtrace_jsonconfig: None,
    history_tx_state: false,
    store_reward: false,
    trace_store: false,
    trace_store_blocks: 10_000,
    trace_store_types: "trace,rewards".into(),
    ots_index: false,
    ots_index_frames: false,
    db_autocompact: false,
    db_autocompact_interval: 24 * 60 * 60,
    prune_trigger_free_space: 0,
    prune_trigger_cooldown: 60 * 60,
    history_serve: None,
    history_serve_pin: None,
    snapshot_serve: None,
    snapshot_serve_file: None,
    snapshot_serve_token_file: None,
    snapshot_serve_max: 2,
    snapshot_background_verify: false,
    snapshot_interval: 0,
    snapshot_dir: None,
    snapshot_keep: 2,
    snapshot_serve_chain_id: None,
    snapshot_serve_anchor_number: None,
    snapshot_serve_anchor_hash: None,
    snapshot_serve_state_root: None,
    snapshot_serve_pins: None,
    snapshot_fallback_providers: Vec::new(),
    snapshot_checkpoint: None,
    snapshot_checkpoint_quorum: 0,
    snapshot_discover: false,
    rpc_state_service: None,
    rpc_state_token: None,
    ws: Ws::default(),
    authrpc: AuthRpc::default(),
    ipc: Ipc::default(),
    mining: Mining::default(),
    txpool: TxPool::default(),
    logging: Logging::default(),
    metrics: Listen::default(),
    metrics_push: MetricsPush::default(),
    readyz_max_head_age_secs: 180,
    metrics_compat: 0,
    metrics_categories: 0x7f,
    permissions_accounts: None,
    builder_disallow: None,
    kafka: KafkaCfg::default(),
    rpc_record: None,
    rpc_endpoints: vec![],
    rpc_acl: None,
    rpc_historical: None,
    rpc_txforward: None,
    rpc_txforward_local: true,
    pprof: Listen::default(),
    pprof_push: PprofPush::default(),
    mcp: Listen {
        enabled: false,
        addr: "127.0.0.1".into(),
        port: 8755
    },
    ui: Listen {
        enabled: false,
        addr: "127.0.0.1".into(),
        port: 8756
    },
    ui_allow_remote: false,
    ui_vhosts: Vec::new(),
    limits: Limits::default(),
    dev: Dev::default(),
});
/// The `--cache` default in MB for a memory limit in bytes (geth #34947): a quarter of the
/// limit, at least 256 and at most the fixed 4096; no known limit keeps 4096.
pub fn default_cache_mb(limit_bytes: Option<u64>) -> u32 {
    const FIXED: u64 = 4096;
    limit_bytes.map_or(FIXED, |l| ((l / 4) >> 20).clamp(256, FIXED)) as u32
}

/// The cap on an operator `--cache` (geth `Sanitizing cache`): a third of the memory
/// limit, at least 256. `Some(capped)` when `provided_mb` is above it.
pub fn capped_cache_mb(provided_mb: u32, limit_bytes: u64) -> Option<u32> {
    let cap = u32::try_from((limit_bytes / 3) >> 20)
        .unwrap_or(u32::MAX)
        .max(256);
    (provided_mb > cap).then_some(cap)
}

defaults!(Dev {
    enabled: false,
    period: 2,
    accounts: 1,
    mnemonic: None,
    balance: None,
    seed: None,
    connection_file: None,
    alloc: None,
    order: "fees".to_owned(),
    hardfork: "mainnet".to_owned(),
    explorer: false,
    explorer_addr: "127.0.0.1".into(),
    explorer_port: 3000,
    fork: None,
    fork_block: None,
    fork_cache: None,
    fork_tx: None,
    fork_tx_after: false
});
defaults!(KafkaCfg {
    brokers: None,
    topic: "xone.chain".into(),
    checkpoint: None,
});
defaults!(MetricsPush {
    url: None,
    job: "xone".into(),
    interval_secs: 15,
    influx_endpoint: None,
    influx_database: "xone".into(),
    influx_username: None,
    influx_password_file: None,
    influx_tags: String::new(),
    influx_v2: false,
    influx_token_file: None,
    influx_organization: String::new(),
    influx_bucket: String::new(),
});
defaults!(SyncCfg {
    mode: SyncMode::Full,
    target: None,
    exit_when_synced: false,
    halt_block: None,
    halt_time: None,
    snap_pins: None,
    snap_gap_rpc: None,
    snap_beacon: None,
    era_path: None,
    era_url: None,
    beacon_light: None,
    beacon_checkpoint: None,
    beacon_light_head: false,
    beacon_api_headers: Vec::new(),
    snap_v2: "auto".into(),
    light_checkpoint: None,
    light_upstream: None,
    state_disk: None,
    gcmode: "full".into(),
    prune: None,
    minimal: false,
    overlap: false,
    cache_mb: 4096,
    cache_nocap: false,
    cache_prewarm_pool: false,
    witness_precompute: 0,
    witness_keep: 0,
    cpu_cores: None,
    tx_history: 2_350_000,
    state_history: None,
    preimages: "all".into(),
    db_max_size: 1 << 40,
    db_growth_step: 64 << 20,
    db_page_size: 0,
    readahead: "auto".into(),
    db_segment_readers: 16,
    chunk_bytes: xone_db::segments::DEFAULT_CHUNK_BYTES,
    body_history: 0,
    receipt_history: 0,
    pre_merge_drop: false,
    log_history: 0,
    bodies_from: None,
    epoch_backfill: false,
    receipts_from: None,
    retain_logs: "".into(),
});
impl P2p {
    /// UDP discovery (and the built-in boot nodes and DNS tree) off: `--nodiscover`, or
    /// `--p2p.onlynet proxy`, where every peer is reached through the proxy.
    pub fn discovery_off(&self) -> bool {
        self.no_discover || self.onlynet == "proxy"
    }
}

defaults!(P2p {
    port: 30303,
    discovery_port: None,
    max_peers: 50,
    inbound_per_prefix: xone_net::peers::MAX_INBOUND_PER_PREFIX,
    outbound_per_group: 0,
    max_upload_gib: 0,
    max_upload_bytes: 0,
    no_discover: false,
    no_drop: false,
    permissions_nodes: None,
    nat: None,
    addr: None,
    netrestrict: None,
    asmap: None,
    proxy: None,
    onlynet: String::new(),
    bootnodes: vec![],
    discovery_dns: vec![],
    required_blocks: vec![],
    peers_file: None,
    peers_nopersist: false,
    standard_ping: false,
    discv5: false,
    discv4: true,
    offer_snap2: false
});
defaults!(Http {
    enabled: false,
    addr: "localhost".into(),
    port: 8545,
    api: strs(&["eth", "net", "web3"]),
    cors: vec![],
    vhosts: strs(&["localhost"]),
    jwt_secret: None,
    rpc_prefix: None,
    tls_cert: None,
    tls_key: None,
    tls_client_ca: None
});
defaults!(Ws {
    enabled: false,
    addr: "localhost".into(),
    port: 8546,
    api: strs(&["eth", "net", "web3"]),
    origins: vec![],
    jwt_secret: None,
    rpc_prefix: None,
    tls_cert: None,
    tls_key: None,
    tls_client_ca: None,
    compression: false
});
defaults!(AuthRpc {
    addr: "localhost".into(),
    port: 8551,
    jwt_secret: None,
    vhosts: strs(&["localhost"]),
    ipc: false,
    ipc_path: None
});
defaults!(Listen {
    enabled: false,
    addr: "127.0.0.1".into(),
    port: 6060
});
defaults!(Ipc {
    disabled: false,
    path: None,
    api: Vec::new()
});
defaults!(Mining {
    mine: false,
    shadow: false,
    etherbase: None,
    password_file: None,
    keystore: None,
    unlock: vec![],
    quiet_window: None,
    handover: None,
    gas_limit: None,
    gas_floor: None,
    builder_extradata: None,
    signer_remote: None,
    signer_address: None,
    signer_timeout_ms: None,
    signer_retries: None,
    signer_tls_ca: None,
    signer_tls_cert: None,
    signer_tls_key: None,
    signer_tls_key_password: None,
    signer_allow_http: false,
    signer_token_file: None
});
defaults!(Logging {
    verbosity: 3,
    format: "text".into(),
    vmodule: String::new(),
    slow_block: "-1ns".into(),
    otlp: None,
    otlp_queue: 1024,
    logs_otlp: None,
    logs_otlp_filter: "info".into(),
    journald: false,
    journald_filter: "warn".into(),
    file: None,
    file_max_size: 64 * 1024 * 1024,
    file_max_files: 8,
    file_compress: false,
    stdout_verbosity: 0,
    stdout_vmodule: String::new()
});
defaults!(Limits {
    stop_timeout_ms: 5_000,
    service_stop_timeout_ms: 2_000,
    rpc_http_connections: 256,
    rpc_http_waiting: 128,
    rpc_http_in_flight: 64,
    rpc_ws_connections: 128,
    rpc_ipc_connections: 16,
    rpc_body_bytes: 5 << 20,
    rpc_batch_items: 100,
    rpc_response_bytes: 20 << 20,
    rpc_gas_cap: 50_000_000,
    rpc_tx_fee_cap: 1.0,
    rpc_allow_unprotected_txs: false,
    rpc_xdc_prefix: false,
    rpc_evm_timeout_ms: 5_000,
    rpc_slow_ms: 0,
    rpc_range_limit: 10_000,
    rpc_logs_max_results: 10_000,
    rpc_trace_max_items: 1_000,
    rpc_bucket_burst: 400,
    rpc_bucket_rate: 200,
    rpc_bucket_scope: "client".into(),
    rpc_bucket_global_burst: 4000,
    rpc_bucket_global_rate: 2000,
    rpc_class_concurrency: [32, 8, 2],
    rpc_gpo_blocks: 20,
    rpc_gpo_percentile: 60,
    rpc_gpo_max_price: 500_000_000_000,
    rpc_gpo_ignore_price: 2,
    // Safer than the ADR-007 proposals (10% or 20 GiB, 15% or 30 GiB, 2% or 4 GiB), which would halt
    // import on a host that has 40 GB free of 420 GB: the owner raises these per fleet.
    disk_stop_pct: 2,
    disk_stop_min_bytes: 2 << 30,
    disk_resume_pct: 3,
    disk_resume_min_bytes: 3 << 30,
    disk_exit_pct: 1,
    disk_exit_min_bytes: 1 << 30,
    disk_sample_secs: 5,
});

/// geth `validatePrefix` (`node/rpcstack.go:250`): empty is none; otherwise a leading `/` and
/// no `?` or `#`.
fn prefix(key: &str, v: &str) -> Result<Option<String>, ConfigError> {
    if v.is_empty() {
        return Ok(None);
    }
    if !v.starts_with('/') {
        return Err(invalid(key, v, "an RPC path prefix starts with /"));
    }
    if v.contains(['?', '#']) {
        return Err(invalid(key, v, "an RPC path prefix holds no ? or #"));
    }
    Ok(Some(v.to_owned()))
}

/// `--miner.gaslimit` bounds: the values of geth `params.MinGasLimit` and `params.XDCBlockGasLimit`. geth does not
/// check the flag against them; the check is xone's.
const MIN_GAS_CEIL: u64 = 5_000;
const MAX_GAS_CEIL: u64 = xone_builder::producer::gaslimit::XDC_BLOCK_GAS_LIMIT;

impl Limits {
    /// The fee-oracle settings: blocks 1 to 1024, percentile 0 to 100, and the ignore
    /// price below the maximum price.
    pub fn check_gpo(&self) -> Result<(), ConfigError> {
        if !(1..=1024).contains(&self.rpc_gpo_blocks) {
            return Err(invalid(
                "gpo.blocks",
                &self.rpc_gpo_blocks.to_string(),
                "1 to 1024",
            ));
        }
        if self.rpc_gpo_percentile > 100 {
            return Err(invalid(
                "gpo.percentile",
                &self.rpc_gpo_percentile.to_string(),
                "0 to 100",
            ));
        }
        if self.rpc_gpo_ignore_price >= self.rpc_gpo_max_price {
            return Err(invalid(
                "gpo.ignoreprice",
                &self.rpc_gpo_ignore_price.to_string(),
                "below --gpo.maxprice",
            ));
        }
        Ok(())
    }
}

fn invalid(key: &str, value: &str, why: &'static str) -> ConfigError {
    ConfigError::Invalid {
        key: key.to_owned(),
        value: value.to_owned(),
        why,
    }
}

/// A byte count: plain bytes or a number with a binary suffix, `KB`/`KiB`, `MB`/`MiB`,
/// `GB`/`GiB`, `TB`/`TiB` (all powers of 1024, as MDBX sizes are).
pub fn parse_byte_size(v: &str) -> Option<u64> {
    let t = v.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (n, unit) = t.split_at(split);
    let n: u64 = n.parse().ok()?;
    let shift = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 0,
        "k" | "kb" | "kib" => 10,
        "m" | "mb" | "mib" => 20,
        "g" | "gb" | "gib" => 30,
        "t" | "tb" | "tib" => 40,
        _ => return None,
    };
    n.checked_mul(1u64.checked_shl(shift)?)
}

fn byte_size(key: &str, v: &str) -> Result<u64, ConfigError> {
    parse_byte_size(v).ok_or_else(|| invalid(key, v, "bytes, or a number with KB, MB, GB or TB"))
}

fn num<T: std::str::FromStr>(key: &str, v: &str) -> Result<T, ConfigError> {
    v.parse()
        .map_err(|_| invalid(key, v, "not a number in range"))
}

/// Largest bucket rate or burst: `rate * 1000` and the refill product stay far from overflow.
const MAX_RPC_BUCKET: u64 = 1_000_000_000;

/// A bucket rate or burst: 1 to `MAX_RPC_BUCKET`.
fn bucket_num(key: &str, v: &str) -> Result<u64, ConfigError> {
    match num::<u64>(key, v)? {
        0 => Err(invalid(key, v, "must be at least 1")),
        n if n > MAX_RPC_BUCKET => Err(invalid(key, v, "at most 1000000000")),
        n => Ok(n),
    }
}

/// A Go `time.ParseDuration` value (`5s`, `1m30s`, `250ms`, `0`) in whole milliseconds.
fn go_duration_ms(v: &str) -> Option<u64> {
    if v == "0" {
        return Some(0);
    }
    let mut rest = v;
    let mut ns: u128 = 0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (n, tail) = rest.split_at(digits);
        let unit_len = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_len);
        let scale: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            _ => return None,
        };
        let n: f64 = n.parse().ok()?;
        let part = n * scale;
        if !part.is_finite() || part > 1e30 {
            return None;
        }
        ns += format!("{part:.0}").parse::<u128>().ok()?;
        rest = next;
    }
    u64::try_from(ns / 1_000_000).ok()
}

/// A `--synctarget` value: `0x` and 64 hex digits.
pub fn target_hash(v: &str) -> Option<alloy_primitives::B256> {
    let h = v.strip_prefix("0x")?;
    (h.len() == 64).then_some(())?;
    h.parse().ok()
}

impl Config {
    /// The sync stop settings, checked: a target is a hash, needs full sync, and neither stop
    /// setting goes with `--mine`.
    pub fn sync_stop(&self) -> Result<(Option<alloy_primitives::B256>, bool), ConfigError> {
        let target = match &self.sync.target {
            None => None,
            Some(v) => {
                Some(target_hash(v).ok_or_else(|| invalid("synctarget", v, "a 0x block hash"))?)
            }
        };
        let any = target.is_some() || self.sync.exit_when_synced;
        if any && self.mining.mine {
            return Err(invalid(
                "mine",
                "true",
                "not with --synctarget or --exitwhensynced",
            ));
        }
        if target.is_some() && self.sync.mode != SyncMode::Full {
            return Err(invalid(
                "syncmode",
                self.sync.mode.as_str(),
                "--synctarget needs full sync",
            ));
        }
        Ok((target, self.sync.exit_when_synced))
    }

    /// `(halt.block, halt.time)`, checked: neither goes with `--mine`, so a validator does
    /// not stop at a height by accident.
    pub fn halt(&self) -> Result<(Option<u64>, Option<u64>), ConfigError> {
        let h = (self.sync.halt_block, self.sync.halt_time);
        if (h.0.is_some() || h.1.is_some()) && self.mining.mine {
            return Err(invalid(
                "mine",
                "true",
                "not with --halt.block or --halt.time",
            ));
        }
        Ok(h)
    }
}

/// A Go `time.ParseDuration` value (`3h0m0s`, `90m`, `30s`) in whole seconds; fractions round down.
fn duration_secs(v: &str) -> Option<u64> {
    go_duration_ms(v).map(|ms| ms / 1000)
}

/// geth bool flags: `-http`, `-http=true`, `-http=false`.
fn interval_secs(key: &str, v: &str) -> Result<u64, ConfigError> {
    let bad = || {
        invalid(
            key,
            v,
            "expected a duration such as 24h or a positive second count",
        )
    };
    if let Ok(n) = v.parse::<u64>() {
        return (n >= 1).then_some(n).ok_or_else(bad);
    }
    let d = crate::observe::slow::parse_duration(v)
        .ok()
        .flatten()
        .ok_or_else(bad)?;
    let s = d.as_secs();
    (s >= 1).then_some(s).ok_or_else(bad)
}

fn flag(key: &str, v: &str) -> Result<bool, ConfigError> {
    match v {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(invalid(key, v, "expected true or false")),
    }
}

fn canonical_required(r: &[(u64, alloy_primitives::B256)]) -> Vec<String> {
    r.iter().map(|(n, h)| format!("{n}={h:#x}")).collect()
}

fn list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `full`, or `snap` (state download at a pivot, `services::snapsync`). geth-XDC runs `fast` as
/// snap (`eth/downloader/modes.go`: `FastSync` is an alias of `SnapSync`), so does this node: the
/// value is stored as `snap` and the start logs it.
fn sync_mode(key: &str, v: &str) -> Result<SyncMode, ConfigError> {
    match v {
        "full" => Ok(SyncMode::Full),
        "snap" => Ok(SyncMode::Snap),
        "light" => Ok(SyncMode::Light),
        // ponytail: beam sync was never wired into the node; the value stays accepted and runs
        // full sync, as it always did, so existing configs keep starting.
        "beam" => {
            eprintln!("--{key} beam is not implemented: syncing in full mode");
            Ok(SyncMode::Full)
        }
        "fast" => {
            eprintln!("--{key} fast is an alias of snap, as in geth-XDC: syncing in snap mode");
            Ok(SyncMode::Snap)
        }
        _ => Err(invalid(key, v, "not an allowed value")),
    }
}

/// `full` keeps the state window; `archive` also writes the history of every block, so the RPC
/// serves the state of any block. The mode is the datadir's, fixed by its first block.
/// reth `MINIMUM_PRUNING_DISTANCE` (two epochs of reorg room plus 10,000 blocks): the window the
/// `full` and `minimal` presets keep. Above the 3213-block state floor.
pub const ETH_PRUNE_DISTANCE: u64 = 10_064;

impl Config {
    /// Expand a `--prune` preset into the history settings that are still at their
    /// defaults, so an explicit `--history.*`, `--gcmode` or file value is kept.
    /// - `archive`: `--gcmode archive`, the state of every block, the whole transaction index.
    /// - `full`: every body, receipt and the whole transaction index; 10,064 blocks of state.
    /// - `minimal`: 10,064 blocks of state, bodies, receipts, logs and transaction index.
    fn apply_prune(&mut self, key: &str, v: &str) -> Result<(), ConfigError> {
        let d = Self::default().sync;
        let s = &mut self.sync;
        let keep = |cur: u64, def: u64, to: u64| if cur == def { to } else { cur };
        match v {
            "archive" => {
                s.gcmode = "archive".into();
                s.state_history = Some(s.state_history.unwrap_or(0));
                s.tx_history = keep(s.tx_history, d.tx_history, 0);
            }
            "full" => {
                s.state_history = Some(s.state_history.unwrap_or(ETH_PRUNE_DISTANCE));
                s.tx_history = keep(s.tx_history, d.tx_history, 0);
            }
            "minimal" => {
                s.state_history = Some(s.state_history.unwrap_or(ETH_PRUNE_DISTANCE));
                s.tx_history = keep(s.tx_history, d.tx_history, ETH_PRUNE_DISTANCE);
                s.body_history = keep(s.body_history, d.body_history, ETH_PRUNE_DISTANCE);
                s.receipt_history = keep(s.receipt_history, d.receipt_history, ETH_PRUNE_DISTANCE);
                s.log_history = keep(s.log_history, d.log_history, ETH_PRUNE_DISTANCE);
            }
            _ => {
                return Err(invalid(
                    key,
                    v,
                    "not an allowed value (full, minimal or archive)",
                ));
            }
        }
        s.prune = Some(v.to_owned());
        Ok(())
    }
}

fn snap_v2(key: &str, v: &str) -> Result<String, ConfigError> {
    match v {
        "auto" | "on" | "off" => Ok(v.to_owned()),
        _ => Err(invalid(key, v, "not an allowed value (auto, on or off)")),
    }
}

fn gc_mode(key: &str, v: &str) -> Result<String, ConfigError> {
    match v {
        "full" | "archive" => Ok(v.to_owned()),
        _ => Err(invalid(key, v, "not an allowed value")),
    }
}

fn preimage_mode(key: &str, v: &str) -> Result<String, ConfigError> {
    match v {
        "all" | "required" => Ok(v.to_owned()),
        _ => Err(invalid(key, v, "not an allowed value (all or required)")),
    }
}

fn readahead_mode(key: &str, v: &str) -> Result<String, ConfigError> {
    xone_db::ReadAhead::parse(v)
        .map(|p| p.as_str().to_owned())
        .map_err(|_| invalid(key, v, "not an allowed value (auto, on or off)"))
}

impl SyncCfg {
    /// `--history.preimages` as the store policy.
    pub fn preimage_policy(&self) -> xone_sync::mdbx::Preimages {
        match self.preimages.as_str() {
            "required" => xone_sync::mdbx::Preimages::Required,
            _ => xone_sync::mdbx::Preimages::All,
        }
    }

    /// `--db.readahead` as the store policy.
    pub fn readahead_policy(&self) -> xone_db::ReadAhead {
        xone_db::ReadAhead::parse(&self.readahead).unwrap_or(xone_db::ReadAhead::Auto)
    }
}

impl Config {
    /// The checks of the effective config, after the file and the flags are merged and before a
    /// listener, database or service is opened: a zero capacity that would make a server
    /// wait for ever, byte sizes this platform cannot hold, and shutdown budgets that cannot nest.
    /// `rpc_http_waiting = 0` stays valid: no request waits for a slot, the 429 is immediate.
    /// The JSON Schema of the TOML config file, generated from these typed settings: every
    /// key with its type, default and the bounds [`Config::validate`] enforces; unknown keys are
    /// refused (`deny_unknown_fields`). Versioned by `$id`.
    pub fn json_schema() -> serde_json::Value {
        let mut v = serde_json::to_value(schemars::schema_for!(Config)).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            o.insert("$id".into(), CONFIG_SCHEMA_ID.into());
            o.insert(
                "description".into(),
                "xOneRS node configuration file (TOML; `--config`). Generated from the typed settings.".into(),
            );
        }
        v
    }

    /// Whether the head state is on disk: `--state.disk` when given, else on exactly for an
    /// official Ethereum network ([`SyncCfg::state_disk`]).
    pub fn state_disk(&self) -> bool {
        self.sync
            .state_disk
            .unwrap_or(self.ethereum_chain.is_some())
    }

    /// The public mainnet this config would run, if any.
    ///
    /// Identified the same way the node picks a built-in chain: `--chain mainnet` is
    /// Ethereum (chain id 1); `--network mainnet` or a default with no `--chain`,
    /// `--network`, `--networkid` or `--override.genesis` is XDC (chain id 50).
    /// `--dev` and testnets (Apothem, Sepolia, Hoodi, devnets) are not mainnets.
    pub fn public_mainnet(&self) -> Option<&'static str> {
        if self.dev.enabled {
            return None;
        }
        if let Some(eth) = self.ethereum_chain {
            return (eth == EthereumNetwork::Mainnet).then_some("Ethereum mainnet (chain id 1)");
        }
        if self.profile == Some(Profile::Mainnet) {
            return Some("XDC mainnet (chain id 50)");
        }
        if self.profile.is_none() && self.override_genesis.is_none() {
            return match self.network_id {
                None | Some(50) => Some("XDC mainnet (chain id 50)"),
                Some(1) => Some("Ethereum mainnet (chain id 1)"),
                _ => None,
            };
        }
        match self.network_id {
            Some(50) => Some("XDC mainnet (chain id 50)"),
            Some(1) => Some("Ethereum mainnet (chain id 1)"),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.limits.check_gpo()?;
        if let Some(path) = &self.builder_disallow {
            xone_rpc::flashbots::load_disallow(path).map_err(|e| ConfigError::Invalid {
                key: "builder.disallow".to_owned(),
                value: format!("{}: {e}", path.display()),
                why: "a JSON array of 0x addresses",
            })?;
        }
        if self.ephemery {
            let Some(path) = self.override_genesis.as_ref() else {
                return Err(invalid(
                    "chain",
                    "ephemery",
                    "--chain ephemery needs --override.genesis <file> (the released Ephemery genesis.json)",
                ));
            };
            let json = std::fs::read_to_string(path).map_err(|_| {
                invalid(
                    "override.genesis",
                    &path.display().to_string(),
                    "cannot read the Ephemery genesis",
                )
            })?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            xone_chainspec::ephemery::check_genesis(&json, now).map_err(|e| {
                ConfigError::Invalid {
                    key: "override.genesis".to_owned(),
                    value: e.to_string(),
                    why: "not the current Ephemery genesis: download the new release and wipe the datadir",
                }
            })?;
        }
        if let (Some(eth), Some(_)) = (self.ethereum_chain, self.profile) {
            return Err(invalid(
                "chain",
                eth.name(),
                "--chain is for Ethereum networks; do not combine it with --network or an XDC profile",
            ));
        }
        if let (Some(eth), Some(_)) = (self.ethereum_chain, self.override_genesis.as_ref()) {
            return Err(invalid(
                "chain",
                eth.name(),
                "--chain uses the official Ethereum genesis; do not also pass --override.genesis",
            ));
        }
        if let Some(eth) = self.ethereum_chain.filter(|_| self.mining.mine) {
            return Err(invalid(
                "chain",
                eth.name(),
                "a consensus client drives an Ethereum chain; --mine is refused",
            ));
        }
        if let (Some(eth), Some(id)) = (self.ethereum_chain, self.network_id) {
            if id != eth.chain_id() {
                return Err(invalid(
                    "networkid",
                    &id.to_string(),
                    "must match the --chain network id",
                ));
            }
        }
        let l = &self.limits;
        if !matches!(l.rpc_bucket_scope.as_str(), "client" | "transport") {
            return Err(invalid(
                "limits.rpc_bucket_scope",
                &l.rpc_bucket_scope,
                "client or transport",
            ));
        }
        let positive: [(&str, u64); 12] = [
            ("limits.rpc_http_connections", l.rpc_http_connections.into()),
            ("limits.rpc_http_in_flight", l.rpc_http_in_flight.into()),
            ("limits.rpc_ws_connections", l.rpc_ws_connections.into()),
            ("limits.rpc_ipc_connections", l.rpc_ipc_connections.into()),
            ("limits.rpc_batch_items", l.rpc_batch_items.into()),
            ("limits.rpc_body_bytes", l.rpc_body_bytes),
            ("limits.rpc_response_bytes", l.rpc_response_bytes),
            ("limits.disk_sample_secs", l.disk_sample_secs.into()),
            ("limits.rpc_bucket_rate", l.rpc_bucket_rate),
            ("limits.rpc_bucket_burst", l.rpc_bucket_burst),
            ("limits.rpc_bucket_global_rate", l.rpc_bucket_global_rate),
            ("limits.rpc_bucket_global_burst", l.rpc_bucket_global_burst),
        ];
        for (k, v) in [
            ("limits.rpc_bucket_rate", l.rpc_bucket_rate),
            ("limits.rpc_bucket_burst", l.rpc_bucket_burst),
            ("limits.rpc_bucket_global_rate", l.rpc_bucket_global_rate),
            ("limits.rpc_bucket_global_burst", l.rpc_bucket_global_burst),
        ] {
            if v > MAX_RPC_BUCKET {
                return Err(invalid(k, &v.to_string(), "at most 1000000000"));
            }
        }
        for (k, v) in positive {
            if v == 0 {
                return Err(invalid(
                    k,
                    "0",
                    "must be at least 1 (0 would leave the server waiting for ever)",
                ));
            }
        }
        if l.rpc_class_concurrency.contains(&0) {
            return Err(invalid(
                "limits.rpc_class_concurrency",
                &format!("{:?}", l.rpc_class_concurrency),
                "each class cap must be at least 1",
            ));
        }
        if !l.rpc_tx_fee_cap.is_finite() || l.rpc_tx_fee_cap < 0.0 {
            return Err(invalid(
                "limits.rpc_tx_fee_cap",
                &l.rpc_tx_fee_cap.to_string(),
                "a fee in ether, 0 or more",
            ));
        }
        for (k, v) in [
            ("limits.rpc_body_bytes", l.rpc_body_bytes),
            ("limits.rpc_response_bytes", l.rpc_response_bytes),
        ] {
            if usize::try_from(v).is_err() {
                return Err(invalid(
                    k,
                    &v.to_string(),
                    "larger than this platform can address",
                ));
            }
        }
        for (k, v) in [
            ("limits.disk_stop_pct", l.disk_stop_pct),
            ("limits.disk_resume_pct", l.disk_resume_pct),
            ("limits.disk_exit_pct", l.disk_exit_pct),
        ] {
            if v > 100 {
                return Err(invalid(k, &v.to_string(), "a percent: 0 to 100"));
            }
        }
        // funding options make sense on a --dev chain only, never on a real network
        let d = &self.dev;
        if !d.enabled && d.seed.is_some() {
            return Err(invalid(
                "dev.seed",
                "<set>",
                "a test validator seed is for a --dev chain only; set --dev or remove it",
            ));
        }
        if !d.enabled && d.alloc.is_some() {
            return Err(invalid(
                "dev.alloc",
                "<set>",
                "a fixture allocation is for a --dev chain only; set --dev or remove it",
            ));
        }
        if !d.enabled && d.connection_file.is_some() {
            return Err(invalid(
                "dev.connection-file",
                "<set>",
                "the connection file carries test keys and is for a --dev chain only; set --dev or remove it",
            ));
        }
        if !d.enabled && (d.accounts != 1 || d.mnemonic.is_some() || d.balance.is_some()) {
            return Err(invalid(
                "dev.accounts",
                &d.accounts.to_string(),
                "dev.accounts, dev.mnemonic and dev.balance fund a --dev chain only; set --dev or remove them",
            ));
        }
        if !d.enabled && d.order != "fees" {
            return Err(invalid(
                "dev.order",
                &d.order,
                "transaction ordering is a --dev test option; set --dev or remove it",
            ));
        }
        if !d.enabled && d.hardfork != "mainnet" {
            return Err(invalid(
                "dev.hardfork",
                &d.hardfork,
                "the EVM rules choice is a --dev option; set --dev or remove it",
            ));
        }
        if self.ui.enabled && !self.ui_allow_remote && !crate::endpoints::is_loopback(&self.ui.addr)
        {
            return Err(invalid(
                "ui.addr",
                &self.ui.addr,
                "the node page has no login; use a loopback address, or set --ui.allow-remote",
            ));
        }
        if self.ui.enabled && !self.ui_vhosts.is_empty() {
            let v = self.ui_vhosts.join(",");
            if !self.ui_allow_remote {
                return Err(invalid(
                    "ui.vhosts",
                    &v,
                    "host names other than loopback need --ui.allow-remote",
                ));
            }
            if self
                .ui_vhosts
                .iter()
                .any(|h| h.is_empty() || h.contains('*'))
            {
                return Err(invalid(
                    "ui.vhosts",
                    &v,
                    "list each host name; a wildcard would let any DNS name reach the page",
                ));
            }
        }
        if !d.enabled && d.explorer {
            return Err(invalid(
                "dev.explorer",
                "true",
                "the local explorer is a --dev option; set --dev or remove it",
            ));
        }
        if !d.enabled && d.fork.is_some() {
            return Err(invalid(
                "dev.fork",
                "<set>",
                "a development fork is for a --dev chain only; set --dev or remove it",
            ));
        }
        if !d.enabled && d.fork_block.is_some() {
            return Err(invalid(
                "dev.fork-block",
                "<set>",
                "a fork block is for a --dev chain only; set --dev or remove it",
            ));
        }
        if d.fork_cache.is_some() && d.fork.is_none() {
            return Err(invalid(
                "dev.fork-cache",
                "<set>",
                "set --dev.fork when using --dev.fork-cache",
            ));
        }
        if d.fork_tx.is_some() && d.fork.is_none() {
            return Err(invalid(
                "dev.fork-tx",
                "<set>",
                "set --dev.fork when using --dev.fork-tx",
            ));
        }
        if d.fork_tx.is_some() && d.fork_block.is_some() {
            return Err(invalid(
                "dev.fork-tx",
                "<set>",
                "--dev.fork-tx pins the parent of its block; remove --dev.fork-block",
            ));
        }
        if d.fork_tx_after && d.fork_tx.is_none() {
            return Err(invalid(
                "dev.fork-tx-after",
                "true",
                "set --dev.fork-tx when using --dev.fork-tx-after",
            ));
        }
        if let Some(h) = &d.fork_tx {
            if let Err(w) = crate::fork::parse_tx_hash(h) {
                return Err(ConfigError::Other(format!(
                    "invalid value `{h}` for `dev.fork-tx`: {w}"
                )));
            }
        }
        if d.fork_block.is_some() && d.fork.is_none() {
            return Err(invalid(
                "dev.fork-block",
                "<set>",
                "set --dev.fork when using --dev.fork-block",
            ));
        }
        if let Some(u) = &d.fork {
            if let Err(w) = crate::fork::parse_fork_url(u) {
                return Err(ConfigError::Other(format!(
                    "invalid value `{u}` for `dev.fork`: {w}"
                )));
            }
        }
        if let Some(b) = &d.fork_block {
            if let Err(w) = crate::fork::parse_block_spec(b) {
                return Err(ConfigError::Other(format!(
                    "invalid value `{b}` for `dev.fork-block`: {w}"
                )));
            }
        }
        if l.stop_timeout_ms == 0 {
            return Err(invalid("limits.stop_timeout_ms", "0", "must be at least 1"));
        }
        for (k, v) in [
            ("http.rpc_prefix", &self.http.rpc_prefix),
            ("ws.rpc_prefix", &self.ws.rpc_prefix),
        ] {
            if let Some(v) = v {
                prefix(k, v)?;
            }
        }
        if let Some(g) = self.mining.gas_limit {
            if !(MIN_GAS_CEIL..=MAX_GAS_CEIL).contains(&g) {
                return Err(invalid(
                    "mining.gas_limit",
                    &g.to_string(),
                    "outside the XDC gas limit bounds 5000 (geth MinGasLimit) to 420000000 (XDCBlockGasLimit)",
                ));
            }
        }
        if let Some(x) = &self.mining.builder_extradata {
            if x.len() > 32 {
                return Err(invalid(
                    "mining.builder_extradata",
                    x,
                    "longer than 32 bytes (the Ethereum header extraData limit)",
                ));
            }
        }
        if let Some(f) = self.mining.gas_floor {
            if !(MIN_GAS_CEIL..=MAX_GAS_CEIL).contains(&f) {
                return Err(invalid(
                    "mining.gas_floor",
                    &f.to_string(),
                    "outside the XDC gas limit bounds 5000 (geth MinGasLimit) to 420000000 (XDCBlockGasLimit)",
                ));
            }
            let ceil = self
                .mining
                .gas_limit
                .unwrap_or(xone_builder::producer::gaslimit::GETH_DEFAULT_GAS_CEIL);
            if f > ceil {
                return Err(invalid(
                    "mining.gas_floor",
                    &f.to_string(),
                    "the gas floor must not exceed the gas ceiling",
                ));
            }
        }
        if l.service_stop_timeout_ms == 0 || l.service_stop_timeout_ms > l.stop_timeout_ms {
            return Err(invalid(
                "limits.service_stop_timeout_ms",
                &l.service_stop_timeout_ms.to_string(),
                "must be at least 1 and at most limits.stop_timeout_ms",
            ));
        }
        // plaintext to a non-loopback remote signer is a development override.
        if self.mining.signer_allow_http {
            if let Some(net) = self.public_mainnet() {
                return Err(ConfigError::Other(format!(
                    "--signer.allow-http is refused on {net}: plaintext to a non-loopback remote signer is only for testnet and development. Use https://, or a loopback http:// URL without this flag"
                )));
            }
        }
        Ok(())
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let mut v: toml::Table =
            toml::from_str(text).map_err(|e| ConfigError::Toml(e.to_string()))?;
        // check the `[sync]` strings here, as `set` does for the flags, so a bad value is a
        // `ConfigError::Invalid` naming the key; the mode aliases (fast, beam) reach the typed
        // field as the mode they run. A non-string fails below as a TOML type error.
        if let Some(t) = v.get_mut("sync").and_then(toml::Value::as_table_mut) {
            if let Some(m) = t.get_mut("mode") {
                if let Some(raw) = m.as_str() {
                    let mode = sync_mode("sync.mode", raw)?;
                    *m = toml::Value::String(mode.as_str().to_owned());
                }
            }
            type Check = fn(&str, &str) -> Result<String, ConfigError>;
            let checks: [(&str, Check); 4] = [
                ("gcmode", gc_mode),
                ("snap_v2", snap_v2),
                ("preimages", preimage_mode),
                ("readahead", readahead_mode),
            ];
            for (key, check) in checks {
                if let Some(raw) = t.get(key).and_then(toml::Value::as_str) {
                    check(&format!("sync.{key}"), raw)?;
                }
            }
        }
        let c: Self = v
            .try_into()
            .map_err(|e: toml::de::Error| ConfigError::Toml(e.to_string()))?;
        c.logging.levels()?;
        c.logging.slow_block_threshold()?;
        c.required_blocks(None)?;
        Ok(c)
    }

    /// The values a start parses only when it opens a service: the boot nodes, `--ethstats` and
    /// the JWT secret files. `xone checkconfig` runs it so that "config ok" means a start gets
    /// past them. The start path uses the same parsers.
    pub fn check_values(&self) -> Result<(), String> {
        for b in &self.p2p.bootnodes {
            b.parse::<crate::enode::Enode>()
                .map_err(|e| format!("--bootnodes: {e}"))?;
        }
        if let Some(url) = &self.ethstats {
            crate::observe::ethstats::check_url(url, self.ethstats_allow_plaintext)
                .map_err(|e| format!("--ethstats: {e}"))?;
        }
        // an Ethereum chain creates a missing authrpc secret at start
        if let Some(p) = self
            .authrpc
            .jwt_secret
            .as_ref()
            .filter(|p| self.ethereum_chain.is_none() || p.exists())
        {
            crate::services::rpc::load_authrpc_jwt_secret(p)?;
        }
        // the other listeners a start binds; an rpc_endpoints entry on one of them fails the bind
        let (m, pp, mcp, ui) = (&self.metrics, &self.pprof, &self.mcp, &self.ui);
        let authrpc = crate::services::rpc::authrpc_jwt_path(self, self.ethereum_chain.is_some());
        let others: Vec<_> = [
            (
                self.http.enabled || self.graphql,
                "--http",
                &self.http.addr,
                self.http.port,
            ),
            (self.ws.enabled, "--ws", &self.ws.addr, self.ws.port),
            (
                authrpc.is_some(),
                "--authrpc",
                &self.authrpc.addr,
                self.authrpc.port,
            ),
            (m.enabled, "--metrics", &m.addr, m.port),
            (pp.enabled, "--pprof", &pp.addr, pp.port),
            (mcp.enabled, "--mcp", &mcp.addr, mcp.port),
            (ui.enabled, "--ui", &ui.addr, ui.port),
        ]
        .into_iter()
        .filter(|&(on, _, _, port)| on && port != 0)
        .filter_map(|(_, n, a, p)| Some((n, crate::services::rpc::listen_addr(a, p).ok()?)))
        .collect();
        let mut bound = std::collections::HashMap::new();
        for (i, e) in self.rpc_endpoints.iter().enumerate() {
            let (_, at) = e.checked(i)?;
            if let Some(j) = bound.insert(at, i) {
                return Err(format!(
                    "rpc_endpoints[{i}]: {at} is also rpc_endpoints[{j}]; one listener per address"
                ));
            }
            // a wildcard address takes the port on every interface
            if let Some((name, o)) = others.iter().find(|(_, o)| {
                o.port() == at.port()
                    && (o.ip() == at.ip() || o.ip().is_unspecified() || at.ip().is_unspecified())
            }) {
                return Err(format!(
                    "rpc_endpoints[{i}]: {at} is also the {name} listener ({o}); use another port"
                ));
            }
        }
        // decided on the chain spec the service runs (genesis plus any --chainspec table): a
        // custom Ethereum-rules chain has the socket
        let ethereum_genesis = || {
            self.override_genesis.is_some()
                && crate::datadir::resolve(self).is_ok_and(|(_, s, _)| s.ethereum_rules)
        };
        if self.authrpc.ipc && self.ethereum_chain.is_none() && !ethereum_genesis() {
            return Err(
                "--authrpc.ipc is for Ethereum networks (--chain); XDC chains use XDPoS".into(),
            );
        }
        if self.authrpc.ipc && !self.ipc.disabled {
            let engine = self.authrpc.engine_ipc_path(&self.datadir);
            let regular = self
                .ipc
                .path
                .clone()
                .unwrap_or_else(|| self.datadir.join("xone.ipc"));
            if engine == regular {
                return Err(format!(
                    "--authrpc.ipcpath {} is also the regular IPC socket (--ipcpath); use another path",
                    engine.display()
                ));
            }
        }
        for p in [&self.http.jwt_secret, &self.ws.jwt_secret]
            .into_iter()
            .flatten()
        {
            crate::services::rpc::load_jwt_secret(p)?;
        }
        Ok(())
    }

    /// The flags that cannot run together, checked once they are all set. An archive holds the state
    /// of every block from genesis: it syncs in full, never from a snap pivot or a snapshot anchor.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.mining.shadow && self.mining.mine {
            return Err(ConfigError::Other(
                "--mine.shadow cannot be used with --mine: one signer per key, never a shadow and a real run of the same key"
                    .into(),
            ));
        }
        if !self.rpc_txforward_local && self.rpc_txforward.is_none() {
            return Err(ConfigError::Other(
                "--rpc.txforward.local=false needs --rpc.txforward".into(),
            ));
        }
        if self.debug_rpc_consensus_url.is_some() && self.mining.mine {
            return Err(ConfigError::Other(
                "--debug.rpc-consensus-url follows another node's head and cannot be used with --mine"
                    .into(),
            ));
        }
        if let Some(n) = &self.vmtrace {
            crate::supply::check_name(n).map_err(ConfigError::Other)?;
            if n == "firehose" {
                crate::firehose::parse_config(self.vmtrace_jsonconfig.as_deref())
                    .map_err(|e| ConfigError::Other(format!("--vmtrace.jsonconfig: {e}")))?;
            } else {
                crate::supply::SupplyConfig::parse(
                    self.vmtrace_jsonconfig.as_deref(),
                    &self.datadir,
                )
                .map_err(|e| ConfigError::Other(format!("--vmtrace.jsonconfig: {e}")))?;
            }
        } else if self.vmtrace_jsonconfig.is_some() {
            return Err(ConfigError::Other(
                "--vmtrace.jsonconfig needs --vmtrace".into(),
            ));
        }
        self.txpool.tx_ingress()?;
        self.txpool.tx_gossip()?;
        self.txpool.gossip_fanout()?;
        self.txpool.local_senders()?;
        if self.txpool.rejournal_secs == 0 {
            return Err(invalid(
                "txpool.rejournal",
                "0",
                "a duration of at least 1s",
            ));
        }
        if self.sync.gcmode == "archive"
            && (self.sync.mode == SyncMode::Snap
                || self.sync.mode == SyncMode::Light
                || self.sync.minimal)
        {
            return Err(invalid(
                "gcmode",
                "archive",
                "an archive keeps the state of every block from genesis: it runs with --syncmode full, not with snap, fast, light or --minimal",
            ));
        }
        if self.sync.era_path.is_some() && self.sync.era_url.is_some() {
            return Err(invalid(
                "era.url",
                self.sync.era_url.as_deref().unwrap_or(""),
                "give --era.path or --era.url, not both",
            ));
        }
        if self.ethereum_chain.is_none() {
            if let Some(v) = self
                .sync
                .era_url
                .clone()
                .or_else(|| self.sync.era_path.as_ref().map(|p| p.display().to_string()))
            {
                let key = if self.sync.era_url.is_some() {
                    "era.url"
                } else {
                    "era.path"
                };
                return Err(invalid(
                    key,
                    &v,
                    "era archives exist for Ethereum networks only: use it with --chain mainnet, sepolia or hoodi",
                ));
            }
        }
        if self.ethereum_chain.is_some()
            && self.sync.mode == SyncMode::Snap
            && self.sync.snap_beacon.is_none()
        {
            return Err(invalid(
                "syncmode",
                "snap",
                "under --chain, snap sync takes its pivot from the consensus client: pass --snap.beacon <beacon API URL>, e.g. http://127.0.0.1:5052",
            ));
        }
        // the mainnet state does not fit in memory; a snap install into the memory state
        // would fill RAM before the download ends.
        if self.ethereum_chain == Some(EthereumNetwork::Mainnet)
            && self.sync.mode == SyncMode::Snap
            && !self.state_disk()
        {
            return Err(invalid(
                "state.disk",
                "false",
                "--chain mainnet --syncmode snap needs the disk state (its state does not fit in memory): drop --state.disk=false",
            ));
        }
        if self.sync.mode == SyncMode::Light {
            if self.mining.mine {
                return Err(invalid("mine", "true", "light mode cannot produce blocks"));
            }
            let ckpt = self.sync.light_checkpoint.as_deref().ok_or_else(|| {
                invalid(
                    "light.checkpoint",
                    "",
                    "--syncmode light needs --light.checkpoint (a 0x block hash)",
                )
            })?;
            if target_hash(ckpt).is_none() {
                return Err(invalid("light.checkpoint", ckpt, "a 0x block hash"));
            }
        } else if self.sync.light_upstream.is_some() {
            return Err(invalid(
                "light.upstream",
                self.sync.light_upstream.as_deref().unwrap_or(""),
                "requires --syncmode light",
            ));
        }
        if self.sync.mode == SyncMode::Light {
            if let Some(u) = &self.sync.light_upstream {
                let u = u.trim();
                let loopback = u.starts_with("http://127.0.0.1")
                    || u.starts_with("http://localhost")
                    || u.starts_with("http://[::1]");
                if !(u.starts_with("https://") || loopback) {
                    return Err(invalid(
                        "light.upstream",
                        u,
                        "https://, or http:// only on a loopback host",
                    ));
                }
            }
        }
        // the preset only sets retentions, so a custom genesis takes it too
        if let Some(p) = &self.sync.prune {
            if self.ethereum_chain.is_none() && self.override_genesis.is_none() {
                return Err(invalid(
                    "prune",
                    p,
                    "a disk profile for Ethereum or custom genesis networks: use it with --chain mainnet|sepolia|hoodi or --override.genesis (built-in XDC networks keep --history.* and --gcmode)",
                ));
            }
        }
        if let Some(n) = self.sync.state_history {
            if n == 0 {
                if self.sync.gcmode != "archive" {
                    return Err(invalid(
                        "history.state",
                        "0",
                        "0 (keep the state of every block) requires --gcmode archive",
                    ));
                }
            } else if n < crate::services::core::MIN_RETENTION {
                return Err(invalid(
                    "history.state",
                    "below the snap/gap floor",
                    "must be at least 3213 (3E+G-1 plus the 64-block snap pivot offset), or 0 with --gcmode archive",
                ));
            }
        }
        // Load TLS material now so an invalid key prevents readiness.
        self.http_tls().map_err(ConfigError::Other)?;
        self.ws_tls().map_err(ConfigError::Other)?;
        self.p2p_proxy().map_err(ConfigError::Other)?;
        if let Some(u) = &self.logging.otlp {
            crate::observe::otlp::parse_otlp(u).map_err(|_| {
                invalid(
                    "tracing.otlp",
                    u,
                    "http:// or https:// collector URL, no credentials in the URL",
                )
            })?;
        }
        if let Some(listen) = self.snapshot_serve.as_deref().filter(|s| !s.is_empty()) {
            if self.snapshot_serve_file.is_none() {
                return Err(invalid(
                    "snapshot.serve-file",
                    "",
                    "--snapshot.serve needs --snapshot.serve-file",
                ));
            }
            if self.snapshot_serve_token_file.is_none() {
                return Err(invalid(
                    "snapshot.serve-token-file",
                    "",
                    "--snapshot.serve needs --snapshot.serve-token-file",
                ));
            }
            if self.snapshot_serve_chain_id.is_none()
                || self.snapshot_serve_anchor_number.is_none()
                || self.snapshot_serve_anchor_hash.is_none()
                || self.snapshot_serve_state_root.is_none()
            {
                return Err(invalid(
                    "snapshot.serve",
                    listen,
                    "needs --snapshot.serve-chain-id, --snapshot.serve-anchor <n>=<hash> and --snapshot.serve-state-root",
                ));
            }
            if self.snapshot_serve_max == 0 {
                return Err(invalid("snapshot.serve-max", "0", "must be at least 1"));
            }
        }
        for u in &self.snapshot_fallback_providers {
            if crate::checkpoint::check_url(u).is_err() {
                return Err(invalid(
                    "snapshot.fallback-providers",
                    u,
                    "must be https://, or http:// on a loopback host",
                ));
            }
        }
        if let Some(h) = self.snapshot_checkpoint.as_deref() {
            if crate::checkpoint::parse_hash(h).is_err() {
                return Err(invalid("snapshot.checkpoint", h, "need a 32-byte hex hash"));
            }
        }
        if (self.snapshot_checkpoint_quorum > 0 || self.snapshot_discover)
            && self.snapshot_fallback_providers.is_empty()
        {
            return Err(invalid(
                if self.snapshot_checkpoint_quorum > 0 {
                    "snapshot.checkpoint-quorum"
                } else {
                    "snapshot.discover"
                },
                "set",
                "requires --snapshot.fallback-providers",
            ));
        }
        if self.shadow_replay_expect.is_some() && self.shadow_replay.is_none() {
            return Err(invalid(
                "shadow-replay.expect",
                "set",
                "requires --shadow-replay",
            ));
        }
        if !self.snapshot_fallback_providers.is_empty() {
            return Err(invalid(
                "snapshot.fallback-providers",
                &self.snapshot_fallback_providers.join(","),
                "provider checkpoint selection runs via `xone snapshot checkpoint`, not node daemon startup",
            ));
        }
        Ok(())
    }

    /// HTTP TLS acceptor, if `--http.tls.cert` is set.
    pub fn http_tls(&self) -> Result<Option<xone_rpc::tls::TlsAcceptor>, String> {
        xone_rpc::tls::optional_acceptor(
            self.http.tls_cert.as_deref(),
            self.http.tls_key.as_deref(),
            self.http.tls_client_ca.as_deref(),
        )
    }

    /// WebSocket TLS acceptor, if `--ws.tls.cert` is set.
    pub fn ws_tls(&self) -> Result<Option<xone_rpc::tls::TlsAcceptor>, String> {
        xone_rpc::tls::optional_acceptor(
            self.ws.tls_cert.as_deref(),
            self.ws.tls_key.as_deref(),
            self.ws.tls_client_ca.as_deref(),
        )
    }

    /// `--p2p.proxy` and `--p2p.onlynet` parsed. `onlynet proxy` needs a proxy.
    pub fn p2p_proxy(
        &self,
    ) -> Result<(Option<std::net::SocketAddr>, xone_net::socks5::OnlyNet), String> {
        let proxy = self
            .p2p
            .proxy
            .as_deref()
            .map(|p| {
                p.parse()
                    .map_err(|_| format!("--p2p.proxy {p}: use ip:port"))
            })
            .transpose()?;
        let only: xone_net::socks5::OnlyNet = self
            .p2p
            .onlynet
            .parse()
            .map_err(|e| format!("--p2p.onlynet {e}"))?;
        if only == xone_net::socks5::OnlyNet::Proxy && proxy.is_none() {
            return Err("--p2p.onlynet proxy needs --p2p.proxy".into());
        }
        Ok((proxy, only))
    }

    /// `--netrestrict` parsed; `None` without it.
    pub fn netrestrict(&self) -> Result<Option<xone_net::netrestrict::NetRestrict>, String> {
        self.p2p
            .netrestrict
            .as_deref()
            .map(|s| s.parse().map_err(|e| format!("--netrestrict: {e}")))
            .transpose()
    }

    /// The MDBX map geometry of `--db.max-size` and `--db.growth-step`, validated.
    pub fn db_geometry(&self) -> Result<xone_db::mdbx::Geometry, String> {
        let bytes = |n: u64| {
            usize::try_from(n).map_err(|_| format!("{n} bytes does not fit this platform"))
        };
        let g = xone_db::mdbx::Geometry {
            max_size: bytes(self.sync.db_max_size)?,
            growth_step: bytes(self.sync.db_growth_step)?,
            page_size: match self.sync.db_page_size {
                0 => None,
                n => Some(bytes(n)?),
            },
        };
        g.validate()?;
        Ok(g)
    }

    /// The heights whose hash every peer and every chain must carry: the built-in entries of
    /// `net` with the operator's laid over them (an operator entry replaces a built-in one at the
    /// same height).
    pub fn required_blocks(
        &self,
        net: Option<Network>,
    ) -> Result<Vec<(u64, alloy_primitives::B256)>, ConfigError> {
        let user = xone_chainspec::parse_required_blocks(&self.p2p.required_blocks.join(","))
            .map_err(|_| {
                invalid(
                    "p2p.required_blocks",
                    &self.p2p.required_blocks.join(","),
                    "<number>=<0x hash>",
                )
            })?;
        let builtin = net.map_or(&[][..], Network::required_blocks);
        Ok(xone_chainspec::merge_required_blocks(builtin, &user))
    }

    /// [`Self::required_blocks`] for the built-in network of `chain_id` (none: a private chain has
    /// no built-in entries).
    pub fn required_blocks_of_chain(
        &self,
        chain_id: u64,
    ) -> Result<Vec<(u64, alloy_primitives::B256)>, ConfigError> {
        let net = Network::ALL
            .into_iter()
            .find(|n| n.try_spec().is_ok_and(|s| s.chain_id == chain_id));
        self.required_blocks(net)
    }

    /// This config with `p2p.required_blocks` set to the effective list of its profile, as
    /// `dumpconfig` prints it. The result loads back to the same effective list.
    pub fn with_effective_required_blocks(mut self) -> Result<Self, ConfigError> {
        let r = self.required_blocks(self.profile.map(Profile::network))?;
        self.p2p.required_blocks = canonical_required(&r);
        Ok(self)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// The config with its secrets replaced by `<redacted>`, for `dumpconfig` and logs: the ethstats
    /// secret (`name:secret@host`) and the user info of a URL (`https://user:pass@host`). Paths of
    /// secret files stay: they are not secrets.
    pub fn redacted(&self) -> Self {
        const R: &str = "<redacted>";
        let mut c = self.clone();
        if c.dev.mnemonic.is_some() {
            c.dev.mnemonic = Some(R.into());
        }
        if let Some(u) = c.ethstats.as_mut() {
            if let Some((pre, host)) = u.rsplit_once('@') {
                if let Some((name, _)) = pre.rsplit_once(':') {
                    *u = format!("{name}:{R}@{host}");
                }
            }
        }
        // the state-service token and the dev seed are secrets; URL user info is scrubbed
        // the same way in every URL setting
        if c.rpc_state_token.is_some() {
            c.rpc_state_token = Some(R.into());
        }
        if c.dev.seed.is_some() {
            c.dev.seed = Some(R.into());
        }
        for h in &mut c.sync.beacon_api_headers {
            let name = h.split_once(':').map_or("", |(n, _)| n).to_owned();
            *h = format!("{name}: {R}");
        }
        // a provider key also rides in the query or the path (`/v3/<key>`): of a URL path only
        // a short first segment is kept
        for u in [
            c.sync.snap_gap_rpc.as_mut(),
            c.sync.snap_beacon.as_mut(),
            c.sync.era_url.as_mut(),
            c.sync.beacon_light.as_mut(),
            c.sync.light_upstream.as_mut(),
            c.dev.fork.as_mut(),
            c.rpc_historical.as_mut(),
            c.rpc_txforward.as_mut(),
            c.mining.signer_remote.as_mut(),
            c.metrics_push.url.as_mut(),
            c.pprof_push.url.as_mut(),
            c.logging.otlp.as_mut(),
            c.logging.logs_otlp.as_mut(),
            c.debug_rpc_consensus_url.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            let (scheme, rest) = u.split_once("://").unwrap_or(("", u.as_str()));
            let sep = if scheme.is_empty() { "" } else { "://" };
            let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (auth, tail) = rest.split_at(auth_end);
            let auth = match auth.rfind('@') {
                Some(at) => format!("{R}{}", &auth[at..]),
                None => auth.to_owned(),
            };
            let (path, query) = tail.split_once(['?', '#']).unwrap_or((tail, ""));
            let path = path
                .split('/')
                .enumerate()
                .map(|(i, seg)| {
                    let later = i > 1 && !scheme.is_empty() && !seg.is_empty();
                    if later || seg.len() >= 16 {
                        R
                    } else {
                        seg
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let query = if query.is_empty() { "" } else { "?<redacted>" };
            *u = format!("{scheme}{sep}{auth}{path}{query}");
        }
        c
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|e| ConfigError::Toml(e.to_string()))
    }

    /// Apply one flag by its geth name. Bool flags take "true" or "false".
    pub fn set(&mut self, key: &str, v: &str) -> Result<(), ConfigError> {
        match key {
            "datadir" => self.datadir = v.into(),
            "datadir.ancient" | "datadir.segments" => self.datadir_ancient = Some(v.into()),
            "datadir.staging" => self.datadir_staging = Some(v.into()),
            "networkid" => self.network_id = Some(num(key, v)?),
            "identity" => self.identity = Some(v.to_owned()),
            "override.genesis" => self.override_genesis = Some(v.into()),
            "chainspec" => self.chainspec = Some(v.into()),
            "shadow-replay" => self.shadow_replay = Some(v.into()),
            "shadow-replay.expect" => self.shadow_replay_expect = Some(v.into()),
            "chainspec.update" => self.chainspec_update = flag(key, v)?,
            "ethstats" => self.ethstats = Some(v.to_owned()),
            "ethstats.allow-plaintext" => self.ethstats_allow_plaintext = flag(key, v)?,
            "xdcmainnet" | "apothem" | "xdcdevnet" | "net2040" => {
                if flag(key, v)? {
                    self.profile = Some(match key {
                        "xdcmainnet" => Profile::Mainnet,
                        "apothem" => Profile::Apothem,
                        "net2040" => Profile::Net2040,
                        _ => Profile::Devnet,
                    });
                }
            }
            "chain" if v == "ephemery" => self.ephemery = true,
            "chain" if v == "ephemery" => self.ephemery = true,
            "chain" => {
                self.ethereum_chain = Some(v.parse().map_err(|_| ConfigError::Invalid {
                    key: key.to_owned(),
                    value: v.to_owned(),
                    why: "one of mainnet, sepolia, hoodi, ephemery",
                })?);
            }
            "network" => {
                self.profile = Some(match v {
                    "mainnet" => Profile::Mainnet,
                    "apothem" => Profile::Apothem,
                    "devnet" => Profile::Devnet,
                    "net2040" => Profile::Net2040,
                    _ => {
                        return Err(ConfigError::Invalid {
                            key: key.to_owned(),
                            value: v.to_owned(),
                            why: "one of mainnet, apothem, devnet, net2040",
                        });
                    }
                });
            }
            "syncmode" => self.sync.mode = sync_mode(key, v)?,
            "synctarget" => {
                crate::config::target_hash(v).ok_or_else(|| invalid(key, v, "a 0x block hash"))?;
                self.sync.target = Some(v.to_owned());
                // geth-XDC: a sync target forces full sync (`cmd/utils/flags.go:2035`)
                self.sync.mode = SyncMode::Full;
            }
            "exitwhensynced" => self.sync.exit_when_synced = flag(key, v)?,
            "halt.block" => self.sync.halt_block = Some(num(key, v)?),
            "halt.time" => self.sync.halt_time = Some(num(key, v)?),
            "gcmode" => self.sync.gcmode = gc_mode(key, v)?,
            "prune" => self.apply_prune(key, v)?,
            "snap.pins" => self.sync.snap_pins = Some(v.into()),
            "snap.gap-rpc" => self.sync.snap_gap_rpc = Some(v.to_owned()),
            "snap.beacon" => self.sync.snap_beacon = Some(v.to_owned()),
            "era.path" => self.sync.era_path = Some(v.into()),
            "era.url" => self.sync.era_url = Some(v.to_owned()),
            "beacon.light" => self.sync.beacon_light = Some(v.to_owned()),
            "beacon.checkpoint" => self.sync.beacon_checkpoint = Some(v.to_owned()),
            "beacon.api.header" => self.sync.beacon_api_headers = list(v),
            "beacon.light.head" => self.sync.beacon_light_head = flag(key, v)?,
            "snap.v2" => self.sync.snap_v2 = snap_v2(key, v)?,
            "light" => {
                if flag(key, v)? {
                    self.sync.mode = SyncMode::Light;
                }
            }
            "light.checkpoint" => self.sync.light_checkpoint = Some(v.to_owned()),
            "light.upstream" => self.sync.light_upstream = Some(v.to_owned()),
            "state.disk" => self.sync.state_disk = Some(flag(key, v)?),
            "minimal" => self.sync.minimal = flag(key, v)?,
            "sync.overlap" => self.sync.overlap = flag(key, v)?,
            "cache" => self.sync.cache_mb = num(key, v)?,
            "cache.nocap" => self.sync.cache_nocap = flag(key, v)?,
            "cache.prewarm-pool" => self.sync.cache_prewarm_pool = flag(key, v)?,
            "witness.precompute" => self.sync.witness_precompute = num(key, v)?,
            "witness.keep" => self.sync.witness_keep = num(key, v)?,
            "cpu-cores" => {
                let n: usize = num(key, v)?;
                if n == 0 {
                    return Err(invalid(key, v, "at least 1"));
                }
                self.sync.cpu_cores = Some(n);
            }
            "history.transactions" | "txlookuplimit" => self.sync.tx_history = num(key, v)?,
            "history.bodies" => self.sync.body_history = num(key, v)?,
            "history.pre-merge" => {
                self.sync.pre_merge_drop = match v {
                    "keep" => false,
                    "drop" => true,
                    _ => return Err(invalid(key, v, "keep or drop")),
                }
            }
            // geth `--history.chain`: `all` and `postmerge` are the two cut points this
            // store defines; geth's later ones and `<n>:<hash>` are not
            "history.chain" => {
                self.sync.pre_merge_drop = match v {
                    "all" => false,
                    "postmerge" => true,
                    _ => {
                        return Err(invalid(
                            key,
                            v,
                            "all or postmerge (postprague, postosaka and <number>:<hash> are not supported; see --history.bodies-from)",
                        ));
                    }
                }
            }
            // geth `--state.scheme`: this store is keyed by hash
            "state.scheme" => {
                if v != "hash" {
                    return Err(invalid(
                        key,
                        v,
                        "hash (the state is stored keyed by node hash; geth's path layout is not available)",
                    ));
                }
            }
            "history.receipts" => self.sync.receipt_history = num(key, v)?,
            "history.logs" => self.sync.log_history = num(key, v)?,
            "history.bodies-from" => self.sync.bodies_from = Some(num(key, v)?),
            "history.epoch-backfill" => self.sync.epoch_backfill = flag(key, v)?,
            "history.receipts-from" => self.sync.receipts_from = Some(num(key, v)?),
            "history.retain-logs" => self.sync.retain_logs = v.to_owned(),
            "history.state" => self.sync.state_history = Some(num(key, v)?),
            "history.preimages" => self.sync.preimages = preimage_mode(key, v)?,
            "db.max-size" => self.sync.db_max_size = byte_size(key, v)?,
            "db.growth-step" => self.sync.db_growth_step = byte_size(key, v)?,
            "db.page-size" => self.sync.db_page_size = byte_size(key, v)?,
            "db.readahead" => self.sync.readahead = readahead_mode(key, v)?,
            "db.segment-readers" => {
                let n: usize = num(key, v)?;
                if n > 4096 {
                    return Err(invalid(key, v, "at most 4096 (each is an open file)"));
                }
                self.sync.db_segment_readers = n
            }
            "snapshot.chunk-bytes" => self.sync.chunk_bytes = byte_size(key, v)?,
            "port" => self.p2p.port = num(key, v)?,
            "discovery.port" => self.p2p.discovery_port = Some(num(key, v)?),
            "maxpeers" => self.p2p.max_peers = num(key, v)?,
            "p2p.inbound-per-prefix" => self.p2p.inbound_per_prefix = num(key, v)?,
            "p2p.outbound-per-group" => self.p2p.outbound_per_group = num(key, v)?,
            "p2p.asmap" => self.p2p.asmap = (!v.is_empty()).then(|| v.into()),
            "p2p.proxy" => {
                if !v.is_empty() {
                    v.parse::<std::net::SocketAddr>()
                        .map_err(|_| invalid(key, v, "ip:port of a SOCKS5 proxy"))?;
                }
                self.p2p.proxy = (!v.is_empty()).then(|| v.to_owned());
            }
            "p2p.onlynet" => {
                v.parse::<xone_net::socks5::OnlyNet>()
                    .map_err(|_| invalid(key, v, "ipv4, ipv6 or proxy"))?;
                self.p2p.onlynet = v.to_owned();
            }
            "p2p.maxupload" => {
                self.p2p.max_upload_bytes = parse_upload(v).ok_or_else(|| {
                    invalid(
                        key,
                        v,
                        "GiB per day, or a size with K, M, G or T (1024-based)",
                    )
                })?;
                self.p2p.max_upload_gib = 0;
            }
            "nodiscover" => self.p2p.no_discover = flag(key, v)?,
            "p2p.nodrop" => self.p2p.no_drop = flag(key, v)?,
            "peers.file" => self.p2p.peers_file = Some(v.into()),
            "peers.nopersist" => self.p2p.peers_nopersist = flag(key, v)?,
            "discovery.v4.standard" => self.p2p.standard_ping = flag(key, v)?,
            "discovery.v5" => self.p2p.discv5 = flag(key, v)?,
            "discovery.v4" => self.p2p.discv4 = flag(key, v)?,
            "snap.offer2" => self.p2p.offer_snap2 = flag(key, v)?,
            "permissions.nodes" => self.p2p.permissions_nodes = Some(v.into()),
            "nat" => self.p2p.nat = Some(v.to_owned()),
            "p2p.addr" => {
                let ip: std::net::IpAddr = v
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse()
                    .map_err(|_| invalid(key, v, "an IPv4 or IPv6 address, e.g. 0.0.0.0 or ::"))?;
                self.p2p.addr = Some(ip.to_string());
            }
            "netrestrict" => {
                let r: xone_net::netrestrict::NetRestrict = v.parse().map_err(|_| {
                    invalid(
                        key,
                        v,
                        "comma-separated CIDR masks, e.g. 10.0.0.0/8,fd00::/8",
                    )
                })?;
                self.p2p.netrestrict = Some(r.to_string());
            }
            "bootnodes" => self.p2p.bootnodes = list(v),
            "discovery.dns" => self.p2p.discovery_dns = list(v),
            "eth.requiredblocks" => {
                let r = xone_chainspec::parse_required_blocks(v)
                    .map_err(|_| invalid(key, v, "<number>=<0x hash>[,<number>=<0x hash>...]"))?;
                self.p2p.required_blocks = canonical_required(&r);
            }
            "http" => self.http.enabled = flag(key, v)?,
            "graphql" => self.graphql = flag(key, v)?,
            "exec.parallel" => self.exec_parallel = flag(key, v)?,
            "vmtrace" => {
                self.vmtrace = (!v.is_empty()).then(|| v.to_string());
                if let Some(n) = &self.vmtrace {
                    crate::supply::check_name(n)
                        .map_err(|_| invalid(key, v, "supply or firehose"))?;
                }
            }
            "vmtrace.jsonconfig" => {
                self.vmtrace_jsonconfig = (!v.is_empty()).then(|| v.to_string());
            }
            "db.autocompact" => self.db_autocompact = flag(key, v)?,
            "db.autocompact.interval" => self.db_autocompact_interval = interval_secs(key, v)?,
            "prune.trigger.free-space" => {
                self.prune_trigger_free_space = parse_size(v, 30).ok_or_else(|| {
                    invalid(
                        key,
                        v,
                        "expected a size such as 50G (a plain number is GiB)",
                    )
                })?;
            }
            "prune.trigger.cooldown" => self.prune_trigger_cooldown = interval_secs(key, v)?,
            "history.tx-state" => self.history_tx_state = flag(key, v)?,
            "store-reward" => self.store_reward = flag(key, v)?,
            "ots.index" => self.ots_index = flag(key, v)?,
            "ots.index.frames" => self.ots_index_frames = flag(key, v)?,
            "trace.store" => self.trace_store = flag(key, v)?,
            "trace.store.blocks" => self.trace_store_blocks = num(key, v)?,
            "trace.store.types" => {
                crate::trace_store::parse_types(v).map_err(ConfigError::Other)?;
                self.trace_store_types = v.to_owned();
            }
            "history.serve" => self.history_serve = (!v.is_empty()).then(|| v.to_owned()),
            "history.serve-pin" => self.history_serve_pin = (!v.is_empty()).then(|| v.to_owned()),
            "snapshot.serve" => self.snapshot_serve = (!v.is_empty()).then(|| v.to_owned()),
            "snapshot.serve-file" => {
                self.snapshot_serve_file = (!v.is_empty()).then(|| PathBuf::from(v))
            }
            "snapshot.serve-token-file" => {
                self.snapshot_serve_token_file = (!v.is_empty()).then(|| PathBuf::from(v))
            }
            "snapshot.serve-max" => self.snapshot_serve_max = num(key, v)?,
            "snapshot.background-verify" => self.snapshot_background_verify = flag(key, v)?,
            "snapshot.interval" => self.snapshot_interval = num(key, v)?,
            "snapshot.dir" => self.snapshot_dir = (!v.is_empty()).then(|| v.into()),
            "snapshot.keep" => {
                self.snapshot_keep = num(key, v)?;
                if self.snapshot_keep == 0 {
                    return Err(invalid(key, v, "at least 1"));
                }
            }
            "snapshot.serve-chain-id" => self.snapshot_serve_chain_id = Some(num(key, v)?),
            "snapshot.serve-anchor" => {
                // "<number>=<0x hash>" or just the hash with --snapshot.serve-anchor-number
                if let Some((n, h)) = v.split_once('=') {
                    self.snapshot_serve_anchor_number = Some(
                        n.trim()
                            .parse()
                            .map_err(|_| invalid(key, v, "<number>=<0x hash>"))?,
                    );
                    self.snapshot_serve_anchor_hash = Some(h.trim().to_owned());
                } else {
                    self.snapshot_serve_anchor_hash = Some(v.to_owned());
                }
            }
            "snapshot.serve-anchor-number" => {
                self.snapshot_serve_anchor_number = Some(num(key, v)?)
            }
            "snapshot.serve-state-root" => self.snapshot_serve_state_root = Some(v.to_owned()),
            "snapshot.serve-pins" => {
                self.snapshot_serve_pins = (!v.is_empty()).then(|| PathBuf::from(v))
            }
            "snapshot.fallback-providers" => {
                self.snapshot_fallback_providers = if v.is_empty() {
                    Vec::new()
                } else {
                    v.split(',')
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect()
                };
            }
            "snapshot.checkpoint" => {
                self.snapshot_checkpoint = (!v.is_empty()).then(|| v.to_owned())
            }
            "snapshot.checkpoint-quorum" => self.snapshot_checkpoint_quorum = num(key, v)?,
            "snapshot.discover" => self.snapshot_discover = flag(key, v)?,
            "rpc.state-service" => {
                self.rpc_state_service = (!v.is_empty()).then(|| v.to_owned());
            }
            "rpc.state-token" => {
                self.rpc_state_token = (!v.is_empty()).then(|| v.to_owned());
            }
            "http.addr" => self.http.addr = v.to_owned(),
            "http.port" => self.http.port = num(key, v)?,
            "http.api" => self.http.api = list(v),
            "http.corsdomain" => self.http.cors = list(v),
            "http.rpcprefix" => self.http.rpc_prefix = prefix(key, v)?,
            "ws.rpcprefix" => self.ws.rpc_prefix = prefix(key, v)?,
            "ws.compression" => self.ws.compression = flag(key, v)?,
            "http.vhosts" => self.http.vhosts = list(v),
            "http.tls.cert" => self.http.tls_cert = Some(v.into()),
            "http.tls.key" => self.http.tls_key = Some(v.into()),
            "http.tls.clientca" => self.http.tls_client_ca = Some(v.into()),
            "ws" => self.ws.enabled = flag(key, v)?,
            "ws.addr" => self.ws.addr = v.to_owned(),
            "ws.port" => self.ws.port = num(key, v)?,
            "ws.api" => self.ws.api = list(v),
            "ws.origins" => self.ws.origins = list(v),
            "ws.tls.cert" => self.ws.tls_cert = Some(v.into()),
            "ws.tls.key" => self.ws.tls_key = Some(v.into()),
            "ws.tls.clientca" => self.ws.tls_client_ca = Some(v.into()),
            "rpc.jwtsecret" => {
                self.http.jwt_secret = Some(v.into());
                self.ws.jwt_secret = Some(v.into());
            }
            "rpc.acl" => self.rpc_acl = (!v.is_empty()).then(|| v.into()),
            "rpc.historical" => {
                crate::services::historical::check_url(v)
                    .map_err(|_| invalid(key, v, "an https URL, or http on a loopback host"))?;
                self.rpc_historical = (!v.is_empty()).then(|| v.to_owned());
            }
            "rpc.txforward" => {
                crate::services::historical::check_url(v)
                    .map_err(|_| invalid(key, v, "an https URL, or http on a loopback host"))?;
                self.rpc_txforward = (!v.is_empty()).then(|| v.to_owned());
            }
            "rpc.txforward.local" => self.rpc_txforward_local = flag(key, v)?,
            "rpc.record" => self.rpc_record = (!v.is_empty()).then(|| v.into()),
            "authrpc.addr" => self.authrpc.addr = v.to_owned(),
            "authrpc.port" => self.authrpc.port = num(key, v)?,
            "authrpc.jwtsecret" => self.authrpc.jwt_secret = Some(v.into()),
            "authrpc.vhosts" => self.authrpc.vhosts = list(v),
            "authrpc.ipc" => self.authrpc.ipc = flag(key, v)?,
            "authrpc.ipcpath" => self.authrpc.ipc_path = Some(v.into()),
            "ipcdisable" => self.ipc.disabled = flag(key, v)?,
            "ipcpath" => self.ipc.path = Some(v.into()),
            "ipc.api" => self.ipc.api = list(v),
            "pidfile" => self.pid_file = Some(v.into()),
            "mine" => self.mining.mine = flag(key, v)?,
            "mine.shadow" => self.mining.shadow = flag(key, v)?,
            "miner.etherbase" => self.mining.etherbase = Some(v.to_owned()),
            "miner.quietwindow" => self.mining.quiet_window = Some(num(key, v)?),
            "miner.handover" => self.mining.handover = Some(num(key, v)?),
            "miner.gaslimit" => self.mining.gas_limit = Some(num(key, v)?),
            "miner.gasfloor" => self.mining.gas_floor = Some(num(key, v)?),
            "builder.extradata" => self.mining.builder_extradata = Some(v.to_owned()),
            "password" => self.mining.password_file = Some(v.into()),
            "keystore" => self.mining.keystore = Some(v.into()),
            "signer.remote" => self.mining.signer_remote = Some(v.into()),
            "signer.address" => self.mining.signer_address = Some(v.into()),
            "signer.timeout" => self.mining.signer_timeout_ms = Some(num(key, v)?),
            "signer.retries" => self.mining.signer_retries = Some(num(key, v)?),
            "signer.tls-ca" => self.mining.signer_tls_ca = Some(v.into()),
            "signer.tls-cert" => self.mining.signer_tls_cert = Some(v.into()),
            "signer.tls-key" => self.mining.signer_tls_key = Some(v.into()),
            "signer.tls-key-password" => self.mining.signer_tls_key_password = Some(v.into()),
            "signer.allow-http" => self.mining.signer_allow_http = flag(key, v)?,
            "signer.token-file" => self.mining.signer_token_file = Some(v.into()),
            "unlock" => self.mining.unlock = list(v),
            "verbosity" => {
                let n: u8 = num(key, v)?;
                if n > 5 {
                    return Err(invalid(key, v, "0 to 5"));
                }
                self.logging.verbosity = n;
            }
            "log.format" => {
                self.logging.format = v.to_owned();
                self.logging.levels()?;
            }
            "log.vmodule" | "vmodule" => {
                self.logging.vmodule = v.to_owned();
                self.logging.levels()?;
            }
            "log.file" => {
                self.logging.file = (!v.is_empty()).then(|| v.into());
            }
            "log.file.max-size" => {
                self.logging.file_max_size = byte_size(key, v)?;
                self.logging.sink()?;
            }
            "log.file.max-files" => {
                self.logging.file_max_files = num(key, v)?;
                self.logging.sink()?;
            }
            "log.file.compress" => self.logging.file_compress = flag(key, v)?,
            "log.stdout.verbosity" => {
                let n: u8 = num(key, v)?;
                if n > 5 {
                    return Err(invalid(key, v, "0 to 5"));
                }
                self.logging.stdout_verbosity = n;
            }
            "log.stdout.vmodule" => {
                self.logging.stdout_vmodule = v.to_owned();
                self.logging.stdout_tee()?;
            }
            "debug.rpc-consensus-url" => {
                self.debug_rpc_consensus_url = (!v.is_empty()).then(|| v.to_owned());
                if !v.is_empty() {
                    crate::observe::wire::parse_target(v, ["https", "http"], "/").map_err(
                        |_| invalid(key, v, "http:// or https:// URL, no credentials in the URL"),
                    )?;
                }
            }
            "debug.logslowblock" => {
                self.logging.slow_block = v.to_owned();
                self.logging.slow_block_threshold()?;
            }
            "tracing.otlp" => {
                self.logging.otlp = (!v.is_empty()).then(|| v.to_owned());
                if let Some(u) = &self.logging.otlp {
                    crate::observe::otlp::parse_otlp(u).map_err(|_| {
                        invalid(
                            key,
                            v,
                            "http:// or https:// collector URL, no credentials in the URL",
                        )
                    })?;
                }
            }
            "logs.otlp" => {
                if !v.is_empty() {
                    crate::observe::otlp_logs::parse_url(v).map_err(|_| {
                        invalid(
                            key,
                            v,
                            "http:// or https:// collector URL, no credentials in the URL",
                        )
                    })?;
                }
                self.logging.logs_otlp = (!v.is_empty()).then(|| v.to_owned());
            }
            "logs.otlp.filter" => {
                crate::observe::otlp_logs::parse_filter(v)
                    .map_err(|_| invalid(key, v, "a level, then target=level entries"))?;
                self.logging.logs_otlp_filter = v.to_owned();
            }
            "log.journald" => self.logging.journald = flag(key, v)?,
            "log.journald.filter" => {
                crate::observe::logs::journald_filter(v)
                    .map_err(|_| invalid(key, v, "a level, then target=level entries"))?;
                self.logging.journald_filter = v.to_owned();
            }
            "tracing.otlp.queue" => {
                let n: u64 = num(key, v)?;
                if n == 0 {
                    return Err(invalid(key, v, "at least 1"));
                }
                self.logging.otlp_queue = n;
            }
            "metrics" => self.metrics.enabled = flag(key, v)?,
            "metrics.addr" => self.metrics.addr = v.to_owned(),
            "metrics.port" => self.metrics.port = num(key, v)?,
            "metrics.readyz.maxheadage" => self.readyz_max_head_age_secs = num(key, v)?,
            "metrics.compat" => {
                self.metrics_compat = crate::observe::metrics::parse_compat(v)
                    .map_err(|_| invalid(key, v, "a list of geth, besu or none"))?
            }
            "metrics.categories" => {
                self.metrics_categories =
                    crate::observe::metrics::parse_categories(v).map_err(|_| {
                        invalid(
                            key,
                            v,
                            "a list of chain, sync, p2p, txpool, rpc, db, system",
                        )
                    })?
            }
            "permissions.accounts" => self.permissions_accounts = Some(v.into()),
            "builder.disallow" => self.builder_disallow = Some(v.into()),
            "dev" => self.dev.enabled = flag(key, v)?,
            "dev.period" => {
                let n: u64 = num(key, v)?;
                if n == 0 || n > 60 {
                    return Err(invalid(key, v, "1 to 60 seconds"));
                }
                self.dev.period = n;
            }
            "dev.accounts" => {
                let n: u32 = num(key, v)?;
                if !(1..=crate::dev::MAX_DEV_ACCOUNTS).contains(&n) {
                    return Err(invalid(key, v, "1 to 1000 accounts"));
                }
                self.dev.accounts = n;
            }
            "dev.mnemonic" => {
                self.dev.mnemonic = Some(v.to_owned()).filter(|m| !m.trim().is_empty())
            }
            "dev.seed" => self.dev.seed = Some(v.to_owned()).filter(|s| !s.is_empty()),
            "dev.alloc" => self.dev.alloc = Some(PathBuf::from(v)).filter(|_| !v.is_empty()),
            "dev.connection-file" => {
                self.dev.connection_file = Some(PathBuf::from(v)).filter(|_| !v.is_empty())
            }
            "dev.order" => match v {
                "fees" | "fifo" => self.dev.order = v.to_owned(),
                _ => return Err(invalid(key, v, "fees or fifo")),
            },
            "dev.hardfork" if crate::dev::HARDFORKS.contains(&v) => {
                self.dev.hardfork = v.to_owned()
            }
            "dev.hardfork" => {
                return Err(invalid(
                    key,
                    v,
                    "mainnet, apothem, istanbul, shanghai, cancun, prague or osaka",
                ))
            }
            "dev.explorer" => self.dev.explorer = flag(key, v)?,
            "dev.explorer.addr" => self.dev.explorer_addr = v.to_owned(),
            "dev.explorer.port" => self.dev.explorer_port = num(key, v)?,
            "dev.fork" => {
                self.dev.fork = (!v.is_empty()).then(|| v.to_owned());
                if let Some(u) = &self.dev.fork {
                    if let Err(w) = crate::fork::parse_fork_url(u) {
                        return Err(ConfigError::Other(format!(
                            "invalid value `{v}` for `{key}`: {w}"
                        )));
                    }
                }
            }
            "dev.fork-tx" => {
                self.dev.fork_tx = (!v.is_empty()).then(|| v.to_owned());
                if let Some(h) = &self.dev.fork_tx {
                    if let Err(w) = crate::fork::parse_tx_hash(h) {
                        return Err(ConfigError::Other(format!(
                            "invalid value `{v}` for `{key}`: {w}"
                        )));
                    }
                }
            }
            "dev.fork-tx-after" => self.dev.fork_tx_after = flag(key, v)?,
            "dev.fork-cache" => {
                self.dev.fork_cache = (!v.is_empty()).then(|| v.to_owned());
            }
            "dev.fork-block" => {
                self.dev.fork_block = (!v.is_empty()).then(|| v.to_owned());
                if let Some(b) = &self.dev.fork_block {
                    if let Err(w) = crate::fork::parse_block_spec(b) {
                        return Err(ConfigError::Other(format!(
                            "invalid value `{v}` for `{key}`: {w}"
                        )));
                    }
                }
            }
            "dev.balance" => {
                crate::dev::parse_wei(v)
                    .map_err(|_| invalid(key, v, "a wei amount, decimal or 0x hex"))?;
                self.dev.balance = Some(v.to_owned());
            }
            "metrics.push.url" => self.metrics_push.url = (!v.is_empty()).then(|| v.to_owned()),
            "metrics.push.job" => self.metrics_push.job = v.to_owned(),
            "metrics.push.interval" => self.metrics_push.interval_secs = num(key, v)?,
            "metrics.influxdb.endpoint" => {
                self.metrics_push.influx_endpoint = (!v.is_empty()).then(|| v.to_owned())
            }
            "metrics.influxdb.database" => self.metrics_push.influx_database = v.to_owned(),
            "metrics.influxdb.username" => {
                self.metrics_push.influx_username = (!v.is_empty()).then(|| v.to_owned())
            }
            "metrics.influxdb.password" => {
                self.metrics_push.influx_password_file = (!v.is_empty()).then(|| v.into())
            }
            "metrics.influxdb.tags" => self.metrics_push.influx_tags = v.to_owned(),
            "metrics.influxdbv2" => self.metrics_push.influx_v2 = flag(key, v)?,
            "metrics.influxdb.token" => {
                self.metrics_push.influx_token_file = (!v.is_empty()).then(|| v.into())
            }
            "metrics.influxdb.organization" => self.metrics_push.influx_organization = v.to_owned(),
            "metrics.influxdb.bucket" => self.metrics_push.influx_bucket = v.to_owned(),
            "kafka.brokers" => {
                self.kafka.brokers = (!v.is_empty()).then(|| v.to_owned());
                if let Some(b) = &self.kafka.brokers {
                    crate::kafka::parse_brokers(b).map_err(|_| {
                        invalid(key, v, "host:port list, no credentials or URL userinfo")
                    })?;
                }
            }
            "kafka.topic" => {
                if v.is_empty() {
                    return Err(invalid(key, v, "a non-empty topic name"));
                }
                self.kafka.topic = v.to_owned();
            }
            "kafka.checkpoint" => self.kafka.checkpoint = (!v.is_empty()).then(|| PathBuf::from(v)),
            "pprof" => self.pprof.enabled = flag(key, v)?,
            "pprof.addr" => self.pprof.addr = v.to_owned(),
            "pprof.port" => self.pprof.port = num(key, v)?,
            "pprof.push.url" => {
                if !v.is_empty() {
                    crate::observe::wire::parse_target(v, ["https", "http"], "/").map_err(|w| {
                        ConfigError::Other(format!("invalid value for `{key}`: {w}"))
                    })?;
                }
                self.pprof_push.url = (!v.is_empty()).then(|| v.to_owned());
            }
            "pprof.push.interval" => {
                let n: u64 = num(key, v)?;
                if !(10..=3600).contains(&n) {
                    return Err(ConfigError::Other(format!(
                        "invalid value `{v}` for `{key}`: 10 to 3600 seconds"
                    )));
                }
                self.pprof_push.interval_secs = n;
            }
            "mcp" => self.mcp.enabled = flag(key, v)?,
            "mcp.addr" => self.mcp.addr = v.to_owned(),
            "mcp.port" => self.mcp.port = num(key, v)?,
            "ui" => self.ui.enabled = flag(key, v)?,
            "ui.addr" => self.ui.addr = v.to_owned(),
            "ui.port" => self.ui.port = num(key, v)?,
            "ui.allow-remote" => self.ui_allow_remote = flag(key, v)?,
            "ui.vhosts" => self.ui_vhosts = list(v),
            "rpc.gascap" => self.limits.rpc_gas_cap = num(key, v)?,
            "gpo.blocks" => self.limits.rpc_gpo_blocks = num(key, v)?,
            "gpo.percentile" => self.limits.rpc_gpo_percentile = num(key, v)?,
            "gpo.maxprice" => self.limits.rpc_gpo_max_price = num(key, v)?,
            "gpo.ignoreprice" => self.limits.rpc_gpo_ignore_price = num(key, v)?,
            "rpc.txfeecap" => {
                let cap: f64 = num(key, v)?;
                if !cap.is_finite() || cap < 0.0 {
                    return Err(invalid(key, v, "a fee in ether, 0 or more"));
                }
                self.limits.rpc_tx_fee_cap = cap;
            }
            "rpc.xdc-prefix" | "enable-xdc-prefix" => self.limits.rpc_xdc_prefix = flag(key, v)?,
            "rpc.allow-unprotected-txs" => self.limits.rpc_allow_unprotected_txs = flag(key, v)?,
            "rpc.evmtimeout" => {
                self.limits.rpc_evm_timeout_ms =
                    go_duration_ms(v).ok_or_else(|| invalid(key, v, "a duration such as 5s"))?;
            }
            "rpc.slow" => {
                self.limits.rpc_slow_ms =
                    go_duration_ms(v).ok_or_else(|| invalid(key, v, "a duration such as 2s"))?;
            }
            "rpc.batch-request-limit" => self.limits.rpc_batch_items = num(key, v)?,
            "rpc.batch-response-max-size" => self.limits.rpc_response_bytes = num(key, v)?,
            "rpc.rangelimit" => self.limits.rpc_range_limit = num(key, v)?,
            "rpc.logs.maxresults" => self.limits.rpc_logs_max_results = num(key, v)?,
            "rpc.trace.maxitems" => self.limits.rpc_trace_max_items = num(key, v)?,
            "rpc.bucket.burst" => {
                self.limits.rpc_bucket_burst = bucket_num(key, v)?;
            }
            "rpc.bucket.rate" => {
                self.limits.rpc_bucket_rate = bucket_num(key, v)?;
            }
            "rpc.bucket.scope" => {
                if !matches!(v, "client" | "transport") {
                    return Err(invalid(key, v, "client or transport"));
                }
                self.limits.rpc_bucket_scope = v.into();
            }
            "rpc.bucket.global.burst" => {
                self.limits.rpc_bucket_global_burst = bucket_num(key, v)?;
            }
            "rpc.bucket.global.rate" => {
                self.limits.rpc_bucket_global_rate = bucket_num(key, v)?;
            }
            "rpc.class.concurrency" => {
                let parts: Vec<&str> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.len() != 3 {
                    return Err(ConfigError::Invalid {
                        key: key.into(),
                        value: v.into(),
                        why: "three integers for C1,C2,C3",
                    });
                }
                let mut out = [0u32; 3];
                for (i, p) in parts.iter().enumerate() {
                    let n: u32 = p.parse().map_err(|_| ConfigError::Invalid {
                        key: key.into(),
                        value: v.into(),
                        why: "three integers for C1,C2,C3",
                    })?;
                    if n == 0 {
                        return Err(ConfigError::Invalid {
                            key: key.into(),
                            value: v.into(),
                            why: "each class cap must be at least 1",
                        });
                    }
                    out[i] = n;
                }
                self.limits.rpc_class_concurrency = out;
            }
            "txpool.pricelimit" => self.txpool.price_limit = num(key, v)?,
            "txpool.pricebump" => self.txpool.price_bump = num(key, v)?,
            "txpool.accountslots" => self.txpool.account_slots = num(key, v)?,
            "txpool.globalslots" => self.txpool.global_slots = num(key, v)?,
            "txpool.accountqueue" => self.txpool.account_queue = num(key, v)?,
            "txpool.globalqueue" => self.txpool.global_queue = num(key, v)?,
            "txpool.ingress" => {
                self.txpool.ingress = v.to_owned();
                self.txpool.tx_ingress()?;
            }
            "txpool.gossip" => {
                self.txpool.gossip = v.to_owned();
                self.txpool.tx_gossip()?;
            }
            "txpool.gossip.mode" => {
                self.txpool.gossip_mode = v.to_owned();
                self.txpool.gossip_fanout()?;
            }
            "txpool.nolocalgossip" => self.txpool.no_local_gossip = flag(key, v)?,
            "txpool.filter" => {
                if !v.is_empty() {
                    crate::txfilter::AddressFilter::new(v).map_err(|_| {
                        invalid(
                            key,
                            v,
                            "comma-separated 0x addresses or a readable file of them",
                        )
                    })?;
                }
                self.txpool.filter = v.to_owned();
            }
            "txpool.locals" => {
                self.txpool.locals = v
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
                    .collect();
                self.txpool.local_senders()?;
            }
            "txpool.priority-senders" => {
                self.txpool.priority_senders = v
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
                    .collect();
                self.txpool.priority_addrs()?;
            }
            "txpool.nolocals" => self.txpool.nolocals = flag(key, v)?,
            "txpool.censor.detect" => self.txpool.censor_detect = flag(key, v)?,
            "txpool.censor.addresses" => {
                self.txpool.censor_addresses = v
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
                    .collect();
                self.txpool.censor_addrs()?;
            }
            "txpool.censor.blocks" => {
                self.txpool.censor_blocks = num(key, v)?;
                if self.txpool.censor_blocks == 0 {
                    return Err(invalid(key, v, "at least 1"));
                }
            }
            "txpool.journal" => self.txpool.journal = v.to_owned(),
            "blobpool.datacap" => {
                self.txpool.blob_datacap = parse_size(v, 0).ok_or_else(|| {
                    invalid(key, v, "bytes, or a size with K, M, G or T (1024-based)")
                })?
            }
            "blobpool.maxperaccount" => self.txpool.blob_per_account = num(key, v)?,
            "txpool.rejournal" => {
                self.txpool.rejournal_secs = duration_secs(v)
                    .filter(|s| *s > 0)
                    .ok_or_else(|| invalid(key, v, "a duration such as 1h0m0s"))?;
            }
            "txpool.lifetime" => {
                self.txpool.lifetime_secs =
                    duration_secs(v).ok_or_else(|| invalid(key, v, "a duration such as 3h0m0s"))?;
            }
            _ => return Err(ConfigError::UnknownKey(key.to_owned())),
        }
        Ok(())
    }
}

impl P2p {
    /// The daily upload budget in bytes (0: none): `max_upload_bytes`, else `max_upload_gib` GiB.
    pub fn upload_budget(&self) -> u64 {
        match self.max_upload_bytes {
            0 => self.max_upload_gib.saturating_mul(1 << 30),
            b => b,
        }
    }
}

/// `--p2p.maxupload`: a plain number is GiB per day (as before); a number with a
/// 1024-based `K`, `M`, `G` or `T` suffix (an optional `iB` or `B` after it) is that size. `None`
/// for anything else or a size beyond `u64`.
pub fn parse_upload(v: &str) -> Option<u64> {
    parse_size(v, 30)
}

/// A size: a number with a 1024-based `K`, `M`, `G` or `T` suffix (an optional `iB` or `B` after
/// it), or a plain number of `2^plain_shift` bytes. `None` for anything else or beyond `u64`.
pub fn parse_size(v: &str, plain_shift: u32) -> Option<u64> {
    let v = v.trim();
    let digits = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let (n, unit) = v.split_at(digits);
    let n: u64 = n.parse().ok()?;
    let unit = unit.to_ascii_uppercase();
    let unit = unit
        .strip_suffix("IB")
        .or_else(|| unit.strip_suffix('B'))
        .unwrap_or(&unit);
    let shift = match unit {
        "" => plain_shift,
        "G" => 30,
        "K" => 10,
        "M" => 20,
        "T" => 40,
        _ => return None,
    };
    n.checked_mul(1u64 << shift)
}

#[cfg(test)]
mod tests {
    /// `--builder.disallow` is read at config validation: a malformed file is refused.
    #[test]
    fn builder_disallow_file_is_checked() {
        let dir = std::env::temp_dir().join(format!("xone-disallow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Config::default();
        for (text, ok) in [
            (r#"["0x0101010101010101010101010101010101010101"]"#, true),
            ("0x01", false),
        ] {
            let f = dir.join("d.json");
            std::fs::write(&f, text).unwrap();
            c.set("builder.disallow", f.to_str().unwrap()).unwrap();
            assert_eq!(c.validate().is_ok(), ok, "{text}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `--cpu-cores` takes a positive count.
    #[test]
    fn cpu_cores_flag() {
        let mut c = Config::default();
        assert_eq!(c.sync.cpu_cores, None);
        c.set("cpu-cores", "2").unwrap();
        assert_eq!(c.sync.cpu_cores, Some(2));
        assert!(c.set("cpu-cores", "0").is_err());
        assert!(c.set("cpu-cores", "x").is_err());
    }

    /// the snapshot schedule flags.
    #[test]
    fn metric_categories_default_to_all_and_unknown_names_are_refused() {
        let mut c = Config::default();
        assert_eq!(c.metrics_categories, 0x7f);
        c.set("metrics.categories", "p2p,rpc").unwrap();
        assert_eq!(c.metrics_categories, 0b1_0100);
        assert!(c.set("metrics.categories", "p2p,nope").is_err());
    }

    #[test]
    fn snapshot_schedule_flags_are_checked() {
        let mut c = Config::default();
        assert_eq!((c.snapshot_interval, c.snapshot_keep), (0, 2));
        c.set("snapshot.interval", "900").unwrap();
        c.set("snapshot.keep", "3").unwrap();
        c.set("snapshot.dir", "/s").unwrap();
        assert_eq!((c.snapshot_interval, c.snapshot_keep), (900, 3));
        assert_eq!(c.snapshot_dir.as_deref(), Some(std::path::Path::new("/s")));
        assert!(c.set("snapshot.keep", "0").is_err());
        assert!(c.set("snapshot.interval", "x").is_err());
    }

    /// the follower URL is checked and cannot be combined with --mine.
    #[test]
    fn rpc_consensus_url_is_checked() {
        let mut c = Config::default();
        assert!(c.set("debug.rpc-consensus-url", "ftp://x").is_err());
        assert!(c
            .set("debug.rpc-consensus-url", "http://u:p@127.0.0.1:8545")
            .is_err());
        c.set("debug.rpc-consensus-url", "http://127.0.0.1:8545")
            .unwrap();
        assert!(c.check().is_ok());
        c.set("mine", "true").unwrap();
        assert!(c.check().is_err());
    }

    /// `--vmtrace` takes only built-in names and its JSON config is checked at start.
    #[test]
    fn vmtrace_flags_are_checked() {
        let mut c = Config::default();
        assert!(c.set("vmtrace", "callTracer").is_err());
        c.set("vmtrace", "supply").unwrap();
        c.set("vmtrace.jsonconfig", r#"{"maxSize":8192}"#).unwrap();
        assert!(c.check().is_ok());
        c.set("vmtrace.jsonconfig", r#"{"size":1}"#).unwrap();
        assert!(c.check().is_err());
        let mut d = Config::default();
        d.set("vmtrace.jsonconfig", r#"{"maxSize":8192}"#).unwrap();
        assert!(d.check().is_err(), "jsonconfig without vmtrace");
    }

    /// the fee-oracle flags land in [limits] and out-of-range values are refused.
    #[test]
    fn gpo_flags_are_checked() {
        let mut c = Config::default();
        c.set("gpo.blocks", "40").unwrap();
        c.set("gpo.percentile", "50").unwrap();
        c.set("gpo.maxprice", "100").unwrap();
        c.set("gpo.ignoreprice", "5").unwrap();
        assert_eq!(
            (c.limits.rpc_gpo_blocks, c.limits.rpc_gpo_percentile),
            (40, 50)
        );
        assert!(c.limits.check_gpo().is_ok());
        for (k, v) in [
            ("gpo.blocks", "0"),
            ("gpo.blocks", "1025"),
            ("gpo.percentile", "101"),
            ("gpo.ignoreprice", "100"),
        ] {
            let mut c2 = c.clone();
            c2.set(k, v).unwrap();
            assert!(c2.limits.check_gpo().is_err(), "{k}={v}");
        }
        assert!(Config::default().limits.check_gpo().is_ok());
    }
    #[test]
    fn segment_readers_default_set_and_bounded() {
        let mut c = Config::default();
        assert_eq!(
            c.sync.db_segment_readers,
            xone_db::segments::DEFAULT_READERS
        );
        c.set("db.segment-readers", "0").unwrap();
        assert_eq!(c.sync.db_segment_readers, 0);
        c.set("db.segment-readers", "4096").unwrap();
        assert!(c.set("db.segment-readers", "4097").is_err());
        assert!(c.set("db.segment-readers", "-1").is_err());
    }

    #[test]
    fn db_geometry_flags_take_byte_sizes() {
        assert_eq!(parse_byte_size("4096"), Some(4096));
        assert_eq!(parse_byte_size("64MB"), Some(64 << 20));
        assert_eq!(parse_byte_size("2 TiB"), Some(2 << 40));
        assert_eq!(parse_byte_size("1.5TB"), None);
        assert_eq!(parse_byte_size("9PB"), None);
        let mut c = Config::default();
        assert_eq!(c.db_geometry(), Ok(xone_db::mdbx::Geometry::default()));
        c.set("db.max-size", "2TB").unwrap();
        c.set("db.growth-step", "256MB").unwrap();
        assert_eq!(
            c.db_geometry().map(|g| (g.max_size, g.growth_step)),
            Ok((2 << 40, 256 << 20))
        );
        assert!(c.set("db.max-size", "lots").is_err());
        c.set("db.growth-step", "4TB").unwrap();
        assert!(c.db_geometry().is_err());
        let mut c = Config::default();
        c.set("db.page-size", "16KB").unwrap();
        assert_eq!(c.db_geometry().map(|g| g.page_size), Ok(Some(16 << 10)));
        c.set("db.page-size", "3KB").unwrap();
        assert!(c.db_geometry().is_err());
    }

    use super::*;

    /// the local-transaction flags.
    #[test]
    fn txpool_priority_senders_are_checked() {
        let mut c = Config::default();
        assert!(c.txpool.priority_addrs().unwrap().is_empty());
        c.set(
            "txpool.priority-senders",
            "0x71562b71999873DB5b286dF957af199Ec94617F7, 0x0000000000000000000000000000000000000001",
        )
        .unwrap();
        assert_eq!(c.txpool.priority_addrs().unwrap().len(), 2);
        assert!(c.set("txpool.priority-senders", "0x12").is_err());
    }

    #[test]
    fn txpool_locals_flags_are_checked() {
        let mut c = Config::default();
        assert!(c.txpool.local_senders().unwrap().is_empty());
        assert_eq!(c.txpool.rejournal_secs, 3600);
        c.set(
            "txpool.locals",
            "0x00000000000000000000000000000000000000aa, 0x00000000000000000000000000000000000000bb",
        )
        .unwrap();
        assert_eq!(c.txpool.local_senders().unwrap().len(), 2);
        assert!(c.set("txpool.locals", "0xnope").is_err());
        c.set("txpool.rejournal", "10m").unwrap();
        assert_eq!(c.txpool.rejournal_secs, 600);
        assert!(c.set("txpool.rejournal", "0s").is_err());
        c.set("txpool.nolocals", "true").unwrap();
        assert!(c.txpool.local_senders().unwrap().is_empty());
        c.txpool.locals = vec!["bad".into()];
        c.txpool.nolocals = false;
        assert!(c.check().is_err());
    }

    /// the halt flags parse and do not go with --mine.
    #[test]
    fn halt_flags_are_checked() {
        let mut c = Config::default();
        assert_eq!(c.halt().unwrap(), (None, None));
        c.set("halt.block", "90000000").unwrap();
        c.set("halt.time", "1767225600").unwrap();
        assert_eq!(c.halt().unwrap(), (Some(90_000_000), Some(1_767_225_600)));
        assert!(c.set("halt.block", "soon").is_err());
        c.mining.mine = true;
        assert!(c.halt().is_err());
    }

    /// `--rpc.historical` takes https, or http on loopback only.
    #[test]
    fn rpc_historical_urls_are_checked() {
        let mut c = Config::default();
        c.set("rpc.historical", "https://archive.example.org/rpc")
            .unwrap();
        assert_eq!(
            c.rpc_historical.as_deref(),
            Some("https://archive.example.org/rpc")
        );
        c.set("rpc.historical", "http://127.0.0.1:8545").unwrap();
        assert!(c
            .set("rpc.historical", "http://archive.example.org")
            .is_err());
    }

    /// `--rpc.txforward` takes https, or http on loopback only; off by default.
    #[test]
    fn rpc_txforward_urls_are_checked() {
        let mut c = Config::default();
        assert!(c.rpc_txforward.is_none());
        c.set("rpc.txforward", "https://relay.example.org/rpc")
            .unwrap();
        assert_eq!(
            c.rpc_txforward.as_deref(),
            Some("https://relay.example.org/rpc")
        );
        c.set("rpc.txforward", "http://127.0.0.1:8545").unwrap();
        assert!(c.set("rpc.txforward", "http://relay.example.org").is_err());
        // forward-only needs an upstream
        let mut f = Config::default();
        assert!(f.rpc_txforward_local);
        f.set("rpc.txforward.local", "false").unwrap();
        assert!(f
            .check()
            .unwrap_err()
            .to_string()
            .contains("needs --rpc.txforward"));
        f.set("rpc.txforward", "http://127.0.0.1:8545").unwrap();
        f.check().unwrap();
    }

    /// `--logs.otlp` refuses credentials; the filter must parse; off by default.
    #[test]
    fn logs_otlp_keys_are_checked() {
        let mut c = Config::default();
        assert!(c.logging.logs_otlp.is_none());
        assert_eq!(c.logging.logs_otlp_filter, "info");
        c.set("logs.otlp", "http://127.0.0.1:4318").unwrap();
        assert!(c
            .set("logs.otlp", "https://u:p@collector.example.org")
            .is_err());
        c.set("logs.otlp.filter", "warn,xone_rpc=debug").unwrap();
        assert!(c.set("logs.otlp.filter", "xone_rpc=loud").is_err());
    }

    /// `--log.journald` is off by default; its filter must parse.
    #[test]
    fn log_journald_keys_are_checked() {
        let mut c = Config::default();
        assert!(!c.logging.journald);
        assert_eq!(c.logging.journald_filter, "warn");
        c.set("log.journald", "true").unwrap();
        c.set("log.journald.filter", "info,xone_rpc=debug").unwrap();
        assert!(c.set("log.journald.filter", "xone_rpc=loud").is_err());
    }

    /// `--blobpool.datacap` takes bytes or a size; `--blobpool.maxperaccount` a count.
    #[test]
    fn blobpool_limits() {
        let mut c = Config::default();
        assert_eq!(
            (c.txpool.blob_datacap, c.txpool.blob_per_account),
            (1 << 30, 16)
        );
        c.set("blobpool.datacap", "256M").unwrap();
        assert_eq!(c.txpool.blob_datacap, 256 << 20);
        c.set("blobpool.datacap", "1000000").unwrap();
        assert_eq!(c.txpool.blob_datacap, 1_000_000);
        c.set("blobpool.maxperaccount", "4").unwrap();
        assert_eq!(c.txpool.blob_per_account, 4);
        assert!(c.set("blobpool.datacap", "big").is_err());
    }

    /// `--p2p.maxupload` takes GiB per day; off by default. Or a size with a
    /// 1024-based K, M, G or T suffix (Bitcoin Core `-maxuploadtarget` takes the same suffixes).
    #[test]
    fn p2p_maxupload_takes_gib() {
        let mut c = Config::default();
        assert_eq!(c.p2p.upload_budget(), 0);
        c.set("p2p.maxupload", "50").unwrap();
        assert_eq!(c.p2p.upload_budget(), 50 << 30);
        // a config file with the GiB key still works
        let mut f = Config::default();
        f.p2p.max_upload_gib = 3;
        assert_eq!(f.p2p.upload_budget(), 3 << 30);
        for (v, want) in [
            ("500M", 500u64 << 20),
            ("500MiB", 500 << 20),
            ("2g", 2 << 30),
            ("1T", 1 << 40),
            ("64K", 64 << 10),
            ("0", 0),
        ] {
            c.set("p2p.maxupload", v).unwrap();
            assert_eq!(c.p2p.upload_budget(), want, "{v}");
        }
        for bad in ["lots", "5X", "M", "-1", "99999999999T"] {
            assert!(c.set("p2p.maxupload", bad).is_err(), "{bad}");
        }
    }

    /// `--p2p.proxy` takes ip:port; `--p2p.onlynet proxy` needs it and turns UDP
    /// discovery off.
    #[test]
    fn p2p_proxy_and_onlynet_are_checked() {
        let mut c = Config::default();
        assert_eq!(
            c.p2p_proxy().unwrap(),
            (None, xone_net::socks5::OnlyNet::Any)
        );
        assert!(!c.p2p.discovery_off());
        assert!(c.set("p2p.proxy", "localhost:9050").is_err());
        assert!(c.set("p2p.onlynet", "tor").is_err());
        c.set("p2p.onlynet", "proxy").unwrap();
        assert!(c.p2p_proxy().is_err(), "proxy needs --p2p.proxy");
        assert!(c.p2p.discovery_off());
        c.set("p2p.proxy", "127.0.0.1:9050").unwrap();
        let (p, o) = c.p2p_proxy().unwrap();
        assert_eq!(p, Some("127.0.0.1:9050".parse().unwrap()));
        assert_eq!(o, xone_net::socks5::OnlyNet::Proxy);
    }

    /// `--rpc.slow` takes a duration; off by default.
    #[test]
    fn rpc_slow_takes_a_duration() {
        let mut c = Config::default();
        assert_eq!(c.limits.rpc_slow_ms, 0);
        c.set("rpc.slow", "1.5s").unwrap();
        assert_eq!(c.limits.rpc_slow_ms, 1_500);
        assert!(c.set("rpc.slow", "soon").is_err());
    }

    #[test]
    fn txpool_ingress_values_are_checked() {
        let mut c = Config::default();
        assert_eq!(c.txpool.tx_ingress().ok(), Some(TxIngress::All));
        c.set("txpool.ingress", "trusted")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.txpool.tx_ingress().ok(), Some(TxIngress::Trusted));
        assert!(c.set("txpool.ingress", "some").is_err());
        // a config file value is checked at start
        c.txpool.ingress = "everyone".into();
        assert!(c.check().is_err());
        assert!(TX_INGRESS.iter().all(|v| {
            c.txpool.ingress = (*v).into();
            c.check().is_ok()
        }));
    }

    #[test]
    fn unusable_limits_are_refused_before_start() {
        assert!(Config::default().validate().is_ok());
        let bad = |f: fn(&mut Config)| {
            let mut c = Config::default();
            f(&mut c);
            matches!(c.validate(), Err(ConfigError::Invalid { .. }))
        };
        assert!(bad(|c| c.limits.rpc_http_in_flight = 0));
        assert!(bad(|c| c.limits.rpc_http_connections = 0));
        assert!(bad(|c| c.limits.rpc_body_bytes = 0));
        assert!(bad(|c| c.limits.disk_sample_secs = 0));
        assert!(bad(|c| c.limits.disk_stop_pct = 101));
        assert!(bad(|c| c.limits.stop_timeout_ms = 0));
        assert!(bad(|c| c.limits.service_stop_timeout_ms = 0));
        assert!(bad(|c| {
            c.limits.stop_timeout_ms = 1_000;
            c.limits.service_stop_timeout_ms = 2_000;
        }));
        let mut ok = Config::default();
        ok.limits.rpc_http_waiting = 0;
        ok.limits.service_stop_timeout_ms = ok.limits.stop_timeout_ms;
        assert!(ok.validate().is_ok());
    }

    /// dev funding options need --dev; the mnemonic is redacted.
    #[test]
    fn dev_funding_needs_dev_and_is_redacted() {
        let mut c = Config::default();
        c.set("dev.accounts", "5").unwrap_or_else(|e| panic!("{e}"));
        assert!(c.validate().is_err(), "funding on a production profile");
        c.set("dev", "true").unwrap_or_else(|e| panic!("{e}"));
        c.set(
            "dev.mnemonic",
            "test test test test test test test test test test test junk",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        c.set("dev.balance", "0x10")
            .unwrap_or_else(|e| panic!("{e}"));
        c.validate().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.redacted().dev.mnemonic.as_deref(), Some("<redacted>"));
        for (k, v) in [
            ("dev.accounts", "0"),
            ("dev.accounts", "1001"),
            ("dev.balance", "x"),
        ] {
            assert!(c.set(k, v).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn ethstats_allow_plaintext_is_a_config_key() {
        let mut c = Config::default();
        assert!(!c.ethstats_allow_plaintext);
        c.set("ethstats.allow-plaintext", "true").unwrap();
        assert!(c.ethstats_allow_plaintext);
        assert!(c.set("ethstats.allow-plaintext", "maybe").is_err());
    }

    /// Hacken F-2026-19458: nothing reports to a stats server by default, and no secret is compiled in: the
    /// default config has no `ethstats` value, and its TOML names none.
    #[test]
    fn audit_f19458_the_default_config_has_no_ethstats_server_or_secret() {
        let c = Config::default();
        assert!(c.ethstats.is_none());
        let t = c.to_toml().unwrap();
        for line in t.lines().filter(|l| l.contains("ethstats")) {
            assert!(
                !line.contains('@') && !line.contains("secret"),
                "default line: {line}"
            );
        }
    }

    #[test]
    fn redacted_hides_the_ethstats_secret_and_url_credentials() {
        let mut c = Config::default();
        c.set("ethstats", "node-1:s3cr3t@wss://stats.example:443")
            .unwrap();
        c.set("snap.gap-rpc", "https://user:pw0rd@rpc.example/path")
            .unwrap();
        c.set("rpc.jwtsecret", "/d/jwt.hex").unwrap();
        let t = c.redacted().to_toml().unwrap();
        assert!(!t.contains("s3cr3t") && !t.contains("pw0rd"), "{t}");
        assert!(t.contains("node-1:<redacted>@wss://stats.example:443"));
        assert!(t.contains("https://<redacted>@rpc.example/path"));
        assert!(t.contains("/d/jwt.hex"), "a path is not a secret");
        let mut plain = Config::default();
        plain
            .set("snap.gap-rpc", "http://rpc.example:8545")
            .unwrap();
        assert_eq!(plain.redacted(), plain);
    }

    /// dumpconfig hides the state-service token, the dev seed, and user info in every URL.
    #[test]
    fn redacted_hides_the_state_token_the_dev_seed_and_url_user_info() {
        let mut c = Config::default();
        c.set("rpc.state-token", "tok3n").unwrap();
        c.set("dev.seed", "s33d").unwrap();
        c.set("snap.beacon", "https://u:b3acon@beacon.example")
            .unwrap();
        c.set("light.upstream", "https://u:upstr3am@rpc.example/x")
            .unwrap();
        c.sync.light_upstream = Some("https://u:upstr3am@rpc.example/x".into());
        c.dev.fork = Some("http://u:f0rk@127.0.0.1:8545".into());
        c.set("beacon.api.header", "X-Api-Key: h3ader").unwrap();
        let t = c.redacted().to_toml().unwrap();
        assert!(t.contains("X-Api-Key: <redacted>"), "{t}");
        for secret in ["tok3n", "s33d", "b3acon", "upstr3am", "f0rk", "h3ader"] {
            assert!(!t.contains(secret), "{secret} in {t}");
        }
        assert!(t.contains("https://<redacted>@beacon.example"), "{t}");
    }

    /// provider keys in a URL path or query are redacted in every URL setting.
    #[test]
    fn redacted_hides_url_keys_in_path_and_query() {
        let mut c = Config {
            rpc_historical: Some("https://eth.example/v2/K3yInThePath0123456789".into()),
            rpc_txforward: Some("https://u:pw0rd@fwd.example/rpc?apikey=qu3ry".into()),
            ..Config::default()
        };
        c.metrics_push.url = Some("http://push.example:9091/m".into());
        c.logging.otlp = Some("https://otlp.example/v1/traces?token=0tlp".into());
        c.sync.snap_gap_rpc = Some("https://rpc.example/v3/1nfuraKeyAbcdef0123456789".into());
        c.sync.light_upstream = Some("https://h.example/v3/shortKEY123".into());
        let r = c.redacted();
        let t = r.to_toml().unwrap();
        for secret in [
            "K3yInThePath",
            "pw0rd",
            "qu3ry",
            "0tlp",
            "1nfuraKey",
            "shortKEY123",
        ] {
            assert!(!t.contains(secret), "{secret} in {t}");
        }
        assert_eq!(
            r.rpc_historical.as_deref(),
            Some("https://eth.example/v2/<redacted>")
        );
        assert_eq!(
            r.rpc_txforward.as_deref(),
            Some("https://<redacted>@fwd.example/rpc?<redacted>")
        );
        assert_eq!(
            r.metrics_push.url.as_deref(),
            Some("http://push.example:9091/m")
        );
        assert_eq!(
            r.sync.light_upstream.as_deref(),
            Some("https://h.example/v3/<redacted>")
        );
    }

    /// a file value is parsed once into the typed mode; aliases dump as the mode they run,
    /// a bad string names the key, a non-string stays a TOML type error.
    #[test]
    fn sync_mode_file_values_parse_once() {
        for (v, want) in [
            ("full", SyncMode::Full),
            ("snap", SyncMode::Snap),
            ("fast", SyncMode::Snap),
            ("light", SyncMode::Light),
            ("beam", SyncMode::Full),
        ] {
            let c = Config::from_toml(&format!("[sync]\nmode = \"{v}\"\n"))
                .unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!(c.sync.mode, want, "{v}");
            let dumped = c.to_toml().unwrap_or_else(|e| panic!("{e}"));
            assert!(
                dumped.contains(&format!("\nmode = \"{want}\"")),
                "{v}: {dumped}"
            );
        }
        match Config::from_toml("[sync]\nmode = \"les\"\n") {
            Err(ConfigError::Invalid { key, .. }) => assert_eq!(key, "sync.mode"),
            r => panic!("{:?}", r.map(|c| c.sync.mode)),
        }
        assert!(matches!(
            Config::from_toml("[sync]\nmode = 5\n"),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn dump_load_round_trip() {
        let mut c = Config::default();
        c.set("apothem", "true").unwrap_or_else(|e| panic!("{e}"));
        for (k, v) in [
            ("datadir", "/d"),
            ("networkid", "51"),
            ("http", "true"),
            ("http.api", "eth,net,XDPoS"),
            ("ethstats", "n:s@h:443"),
            ("discovery.port", "30304"),
            ("unlock", "0xaa,0xbb"),
        ] {
            c.set(k, v).unwrap_or_else(|e| panic!("{e}"));
        }
        let text = c.to_toml().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(Config::from_toml(&text).ok(), Some(c));
        // the default round-trips too (None fields are absent from the file)
        let d = Config::default();
        let text = d.to_toml().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(Config::from_toml(&text).ok(), Some(d));
    }

    #[test]
    fn partial_file_keeps_defaults_and_flag_wins() {
        let mut c = Config::from_toml("[http]\nport = 9000\nenabled = true\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.http.port, 9000);
        assert_eq!(c.p2p.port, 30303);
        c.set("http.port", "9100").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.http.port, 9100);
    }

    #[test]
    fn typed_errors() {
        let mut c = Config::default();
        assert!(matches!(
            c.set("nope", "1"),
            Err(ConfigError::UnknownKey(_))
        ));
        assert!(matches!(
            c.set("port", "70000"),
            Err(ConfigError::Invalid { .. })
        ));
        assert!(matches!(
            c.set("syncmode", "les"),
            Err(ConfigError::Invalid { .. })
        ));
        assert!(matches!(
            c.set("verbosity", "6"),
            Err(ConfigError::Invalid { .. })
        ));
        for (k, v) in [("log.format", "xml"), ("log.vmodule", "xone_net=9")] {
            assert!(
                matches!(c.set(k, v), Err(ConfigError::Invalid { .. })),
                "{k}"
            );
        }
        assert!(Config::from_toml("[logging]\nformat = \"xml\"\n").is_err());
        assert!(Config::from_toml("bogus = 1").is_err());
    }

    #[test]
    fn light_mode_needs_a_checkpoint_and_cannot_mine() {
        let mut c = Config::default();
        c.set("syncmode", "light").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.sync.mode, SyncMode::Light);
        let e = c.check().unwrap_err().to_string();
        assert!(e.contains("light.checkpoint"), "{e}");
        c.set(
            "light.checkpoint",
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.check().is_ok());
        c.set("mine", "true").unwrap_or_else(|e| panic!("{e}"));
        let e = c.check().unwrap_err().to_string();
        assert!(e.contains("cannot produce blocks"), "{e}");
        c.mining.mine = false;
        c.set("light.upstream", "http://example.com")
            .unwrap_or_else(|e| panic!("{e}"));
        let e = c.check().unwrap_err().to_string();
        assert!(e.contains("https://"), "{e}");
        c.set("light.upstream", "http://127.0.0.1:8545")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.check().is_ok());
        c.set("light", "true").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.sync.mode, SyncMode::Light);
    }

    /// Modes the node does not run are refused by the flag and the config file alike, never accepted
    /// `--snap.v2` takes auto, on or off.
    #[test]
    fn snap_v2_values() {
        let mut c = Config::default();
        assert_eq!(c.sync.snap_v2, "auto");
        for v in ["on", "off", "auto"] {
            c.set("snap.v2", v).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(c.sync.snap_v2, v);
        }
        assert!(c.set("snap.v2", "yes").is_err());
    }

    /// and then synced in full from genesis; fast is snap.
    #[test]
    fn sync_modes() {
        let mut c = Config::default();
        c.set("gcmode", "archive").unwrap_or_else(|e| panic!("{e}"));
        assert!(c.check().is_ok());
        // an archive syncs from genesis: never with snap, fast or --minimal
        for (k, v) in [
            ("syncmode", "snap"),
            ("syncmode", "fast"),
            ("minimal", "true"),
        ] {
            let mut a = c.clone();
            a.set(k, v).unwrap_or_else(|e| panic!("{e}"));
            let e = a.check().unwrap_err().to_string();
            assert!(e.contains("--syncmode full"), "{k} {v}: {e}");
        }
        {
            let mut a = c.clone();
            a.set("syncmode", "light").unwrap_or_else(|e| panic!("{e}"));
            a.set(
                "light.checkpoint",
                "0x1111111111111111111111111111111111111111111111111111111111111111",
            )
            .unwrap_or_else(|e| panic!("{e}"));
            let e = a.check().unwrap_err().to_string();
            assert!(e.contains("--syncmode full"), "archive+light: {e}");
        }
        for (v, want) in [
            ("snap", SyncMode::Snap),
            ("fast", SyncMode::Snap),
            ("beam", SyncMode::Full),
        ] {
            c.set("syncmode", v).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(c.sync.mode, want);
        }
        assert_eq!(
            Config::from_toml("[sync]\nmode = \"fast\"\n")
                .unwrap_or_else(|e| panic!("{e}"))
                .sync
                .mode,
            SyncMode::Snap
        );
        c.set("syncmode", "full").unwrap_or_else(|e| panic!("{e}"));
        c.set("gcmode", "full").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (c.sync.mode.as_str(), c.sync.gcmode.as_str()),
            ("full", "full")
        );
        assert_eq!(Config::default().sync.mode, SyncMode::Full);
        for t in ["[sync]\nmode = \"les\"\n", "[sync]\ngcmode = \"pruned\"\n"] {
            assert!(
                matches!(Config::from_toml(t), Err(ConfigError::Invalid { .. })),
                "{t}"
            );
        }
    }

    /// every `[sync]` string of a config file is checked when it loads; `snap_v2` and
    /// `readahead` used to run as `auto` on any value.
    #[test]
    fn sync_file_strings_are_checked_on_load() {
        for (key, bad, good) in [
            ("gcmode", "pruned", "archive"),
            ("snap_v2", "of", "off"),
            ("preimages", "some", "required"),
            ("readahead", "Off", "off"),
        ] {
            match Config::from_toml(&format!("[sync]\n{key} = \"{bad}\"\n")) {
                Err(ConfigError::Invalid { key: k, .. }) => assert_eq!(k, format!("sync.{key}")),
                other => panic!("{key} = {bad}: {other:?}"),
            }
            let c = Config::from_toml(&format!("[sync]\n{key} = \"{good}\"\n"))
                .unwrap_or_else(|e| panic!("{key} = {good}: {e}"));
            let got = match key {
                "gcmode" => &c.sync.gcmode,
                "snap_v2" => &c.sync.snap_v2,
                "preimages" => &c.sync.preimages,
                _ => &c.sync.readahead,
            };
            assert_eq!(got, good);
        }
    }

    #[test]
    fn era_sources_need_an_ethereum_chain_and_only_one_of_them() {
        let check = |kv: &[(&str, &str)]| {
            let mut c = Config::default();
            for (k, v) in kv {
                c.set(k, v).unwrap_or_else(|e| panic!("{e}"));
            }
            c.check()
        };
        assert!(check(&[("chain", "hoodi"), ("era.path", "/data/era")]).is_ok());
        assert!(check(&[("chain", "sepolia"), ("era.url", "https://m.example/")]).is_ok());
        for kv in [
            &[("era.path", "/data/era")][..],
            &[("era.url", "https://m.example/")][..],
            &[
                ("chain", "hoodi"),
                ("era.path", "/data/era"),
                ("era.url", "https://m.example/"),
            ][..],
        ] {
            assert!(
                matches!(check(kv), Err(ConfigError::Invalid { .. })),
                "{kv:?}"
            );
        }
    }

    #[test]
    fn prune_presets_fill_defaults_keep_explicit_values_and_need_chain() {
        let preset = |p: &str, before: &[(&str, &str)]| {
            let mut c = Config::default();
            c.set("chain", "hoodi").unwrap_or_else(|e| panic!("{e}"));
            for (k, v) in before {
                c.set(k, v).unwrap_or_else(|e| panic!("{e}"));
            }
            c.set("prune", p).unwrap_or_else(|e| panic!("{e}"));
            c.check().unwrap_or_else(|e| panic!("{p}: {e}"));
            c.sync
        };
        let a = preset("archive", &[]);
        assert_eq!(
            (a.gcmode.as_str(), a.state_history, a.tx_history),
            ("archive", Some(0), 0)
        );
        let f = preset("full", &[]);
        assert_eq!(
            (
                f.state_history,
                f.tx_history,
                f.body_history,
                f.receipt_history
            ),
            (Some(10_064), 0, 0, 0)
        );
        let m = preset("minimal", &[]);
        assert_eq!(
            (
                m.state_history,
                m.tx_history,
                m.body_history,
                m.receipt_history,
                m.log_history
            ),
            (Some(10_064), 10_064, 10_064, 10_064, 10_064)
        );
        // an explicit value given before the preset (file or environment) is kept
        let k = preset(
            "minimal",
            &[("history.bodies", "200000"), ("history.state", "4096")],
        );
        assert_eq!(
            (k.body_history, k.state_history, k.receipt_history),
            (200_000, Some(4096), 10_064)
        );
        let mut c = Config::default();
        c.set("chain", "hoodi").unwrap_or_else(|e| panic!("{e}"));
        assert!(c.set("prune", "everything").is_err());
        // --history.pre-merge is keep (default) or drop
        assert!(!c.sync.pre_merge_drop);
        c.set("history.pre-merge", "drop")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.sync.pre_merge_drop);
        c.set("history.pre-merge", "keep")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!c.sync.pre_merge_drop);
        assert!(c.set("history.pre-merge", "some").is_err());
        // geth spellings
        c.set("history.chain", "postmerge")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.sync.pre_merge_drop);
        c.set("history.chain", "all")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!c.sync.pre_merge_drop);
        for bad in ["postprague", "postosaka", "123:0xabc"] {
            assert!(c.set("history.chain", bad).is_err(), "{bad}");
        }
        c.set("state.scheme", "hash")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.set("state.scheme", "path").is_err());
        // XDC unchanged: no preset without --chain, and the defaults do not move
        let mut x = Config::default();
        x.set("prune", "minimal").unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(x.check(), Err(ConfigError::Invalid { .. })));
        let d = Config::default();
        assert_eq!(
            (
                d.sync.prune.clone(),
                d.sync.state_history,
                d.sync.tx_history
            ),
            (None, None, 2_350_000)
        );
        d.check().unwrap_or_else(|e| panic!("{e}"));
    }

    /// a custom genesis (`--override.genesis`) takes the presets too.
    #[test]
    fn prune_presets_work_with_a_custom_genesis() {
        let mut c = Config::default();
        c.set("override.genesis", "/tmp/genesis.json")
            .unwrap_or_else(|e| panic!("{e}"));
        c.set("prune", "minimal").unwrap_or_else(|e| panic!("{e}"));
        c.check().unwrap_or_else(|e| panic!("{e}"));
        let s = &c.sync;
        assert_eq!(
            (
                s.state_history,
                s.tx_history,
                s.body_history,
                s.receipt_history,
                s.log_history
            ),
            (Some(10_064), 10_064, 10_064, 10_064, 10_064)
        );
        let mut a = Config::default();
        a.set("override.genesis", "/tmp/genesis.json")
            .unwrap_or_else(|e| panic!("{e}"));
        a.set("prune", "archive").unwrap_or_else(|e| panic!("{e}"));
        a.check().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.sync.gcmode, "archive");
        // a built-in XDC network still refuses it
        let mut x = Config::default();
        x.set("network", "apothem")
            .unwrap_or_else(|e| panic!("{e}"));
        x.set("prune", "minimal").unwrap_or_else(|e| panic!("{e}"));
        let err = x.check().unwrap_err().to_string();
        assert!(err.contains("--override.genesis"), "{err}");
    }

    #[test]
    fn history_state_rejects_a_window_below_the_snap_floor() {
        let mut c = Config::default();
        c.set("history.state", "100")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            matches!(c.check(), Err(ConfigError::Invalid { .. })),
            "100 is below MIN_RETENTION"
        );
        c.set("history.state", "0")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            matches!(c.check(), Err(ConfigError::Invalid { .. })),
            "0 without archive"
        );
        c.set("gcmode", "archive").unwrap_or_else(|e| panic!("{e}"));
        c.check().unwrap_or_else(|e| panic!("{e}"));
        c.set("gcmode", "full").unwrap_or_else(|e| panic!("{e}"));
        c.set("history.state", "4096")
            .unwrap_or_else(|e| panic!("{e}"));
        c.check().unwrap_or_else(|e| panic!("{e}"));
    }

    /// Every built-in network with a profile maps back to itself: `snapshot import --network net2040`
    /// once initialised the datadir for mainnet (no Net2040 arm).
    #[test]
    fn every_profile_round_trips_its_network() {
        for n in Network::ALL {
            if let Some(p) = Profile::of(n) {
                assert_eq!(p.network(), n);
            }
        }
        assert_eq!(Profile::of(Network::Net2040), Some(Profile::Net2040));
    }

    /// An official Ethereum network defaults to the disk state (its state does not fit in memory);
    /// an explicit `--state.disk=false` keeps the memory state. XDC unchanged: memory state unless
    /// asked.
    #[test]
    fn ethereum_networks_default_to_disk_state_and_xdc_stays_in_memory() {
        let mut c = Config::default();
        assert!(!c.state_disk(), "XDC default");
        c.set("state.disk", "true")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.state_disk());
        let mut e = Config::default();
        e.set("chain", "hoodi").unwrap_or_else(|e| panic!("{e}"));
        assert!(e.state_disk(), "hoodi default");
        e.set("state.disk", "false")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!e.state_disk(), "explicit false wins");
    }

    /// mainnet snap with the memory state is refused; the disk default and Hoodi pass.
    #[test]
    fn mainnet_snap_refuses_the_memory_state() {
        let snap = |chain: &str, disk: Option<&str>| {
            let mut c = Config::default();
            c.set("chain", chain).unwrap_or_else(|e| panic!("{e}"));
            c.set("syncmode", "snap").unwrap_or_else(|e| panic!("{e}"));
            c.set("snap.beacon", "http://127.0.0.1:5052")
                .unwrap_or_else(|e| panic!("{e}"));
            if let Some(d) = disk {
                c.set("state.disk", d).unwrap_or_else(|e| panic!("{e}"));
            }
            c.check()
        };
        let err = snap("mainnet", Some("false")).unwrap_err().to_string();
        assert!(err.contains("needs the disk state"), "{err}");
        snap("mainnet", None).unwrap_or_else(|e| panic!("{e}"));
        snap("hoodi", Some("false")).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn ephemery_needs_a_current_override_genesis() {
        let mut c = Config::default();
        c.set("chain", "ephemery").unwrap_or_else(|e| panic!("{e}"));
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("--override.genesis"), "{err}");
        let f = std::env::temp_dir().join(format!("eph-expired-{}.json", std::process::id()));
        // chain id of iteration 0 and timestamp 0: long expired
        std::fs::write(&f, r#"{"config":{"chainId":39438000},"timestamp":"0x0"}"#).unwrap();
        c.set("override.genesis", f.to_str().unwrap())
            .unwrap_or_else(|e| panic!("{e}"));
        let err = c.validate().unwrap_err().to_string();
        let _ = std::fs::remove_file(&f);
        assert!(err.contains("current Ephemery genesis"), "{err}");
    }

    #[test]
    fn chain_selects_ethereum_and_stays_off_xdc_network() {
        let mut c = Config::default();
        c.set("chain", "hoodi").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.ethereum_chain, Some(EthereumNetwork::Hoodi));
        assert!(c.profile.is_none());
        c.validate().unwrap_or_else(|e| panic!("{e}"));
        c.set("network", "mainnet")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.validate().is_err(), "--chain with --network mainnet");
        let mut xdc = Config::default();
        xdc.set("network", "mainnet")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(xdc.profile, Some(Profile::Mainnet));
        assert!(xdc.ethereum_chain.is_none());
        xdc.validate().unwrap_or_else(|e| panic!("{e}"));
        let mut mine = Config::default();
        mine.set("chain", "sepolia")
            .unwrap_or_else(|e| panic!("{e}"));
        mine.set("mine", "true").unwrap_or_else(|e| panic!("{e}"));
        assert!(mine.validate().is_err(), "--chain with --mine");
        assert!(Config::default().set("chain", "apothem").is_err());
    }

    #[test]
    fn disk_watermark_defaults_are_ordered_and_misorder_is_refused() {
        let l = Limits::default();
        assert_eq!(
            (l.disk_stop_pct, l.disk_resume_pct, l.disk_exit_pct),
            (2, 3, 1)
        );
        assert_eq!(l.disk_exit_min_bytes, 1 << 30);
        assert!(crate::DiskWatermark::from_limits(400 << 30, &l).is_some());
        let bad = "[limits]\ndisk_stop_pct = 1\n";
        let c = Config::from_toml(bad).unwrap();
        assert!(crate::DiskWatermark::from_limits(1 << 40, &c.limits).is_none());
        assert!(Config::from_toml("[limits]\ndisk_nope = 1\n").is_err());
    }

    #[test]
    fn dev_order_is_fees_or_fifo_and_needs_dev() {
        let mut c = Config::default();
        assert_eq!(c.dev.order, "fees");
        assert!(c.set("dev.order", "random").is_err());
        c.set("dev.order", "fifo").unwrap();
        assert!(c.validate().is_err());
        c.dev.enabled = true;
        c.validate().unwrap();
    }

    #[test]
    fn dev_fork_needs_dev_and_a_plain_url() {
        let mut c = Config::default();
        assert!(c
            .set("dev.fork", "http://user:pass@127.0.0.1:8545")
            .is_err());
        c.set("dev.fork", "http://127.0.0.1:8545").unwrap();
        assert!(c.validate().is_err());
        c.dev.enabled = true;
        c.validate().unwrap();
        c.set("dev.fork-block", "nope").unwrap_err();
        c.set("dev.fork-block", "100").unwrap();
        c.validate().unwrap();
        c.dev.fork = None;
        assert!(c.validate().is_err());
    }

    /// `--signer.allow-http` is refused on XDC and Ethereum mainnet, and stays
    /// available on testnet and `--dev`.
    #[test]
    fn audit_gap1336_allow_http_is_refused_on_public_mainnets() {
        let mut c = Config::default();
        c.mining.signer_allow_http = true;
        let err = c.validate().expect_err("default profile is XDC mainnet");
        let msg = err.to_string();
        assert!(msg.contains("--signer.allow-http"), "{msg}");
        assert!(msg.contains("XDC mainnet") && msg.contains("50"), "{msg}");
        assert!(msg.contains("https://"), "{msg}");

        c.set("network", "mainnet")
            .unwrap_or_else(|e| panic!("{e}"));
        let msg = c.validate().expect_err("explicit XDC mainnet").to_string();
        assert!(msg.contains("XDC mainnet") && msg.contains("50"), "{msg}");

        let mut eth = Config::default();
        eth.mining.signer_allow_http = true;
        eth.set("chain", "mainnet")
            .unwrap_or_else(|e| panic!("{e}"));
        let msg = eth.validate().expect_err("Ethereum mainnet").to_string();
        assert!(
            msg.contains("Ethereum mainnet") && msg.contains("1"),
            "{msg}"
        );
        assert!(msg.contains("--signer.allow-http"), "{msg}");

        let mut apothem = Config::default();
        apothem.mining.signer_allow_http = true;
        apothem
            .set("apothem", "true")
            .unwrap_or_else(|e| panic!("{e}"));
        apothem
            .validate()
            .unwrap_or_else(|e| panic!("apothem: {e}"));

        let mut sepolia = Config::default();
        sepolia.mining.signer_allow_http = true;
        sepolia
            .set("chain", "sepolia")
            .unwrap_or_else(|e| panic!("{e}"));
        sepolia
            .validate()
            .unwrap_or_else(|e| panic!("sepolia: {e}"));

        let mut hoodi = Config::default();
        hoodi.mining.signer_allow_http = true;
        hoodi
            .set("chain", "hoodi")
            .unwrap_or_else(|e| panic!("{e}"));
        hoodi.validate().unwrap_or_else(|e| panic!("hoodi: {e}"));

        let mut dev = Config::default();
        dev.mining.signer_allow_http = true;
        dev.dev.enabled = true;
        dev.validate().unwrap_or_else(|e| panic!("dev: {e}"));

        Config::default()
            .validate()
            .unwrap_or_else(|e| panic!("flag unset: {e}"));
    }

    #[test]
    fn rpc_cap_flags_set_limits() {
        let mut c = Config::from_toml(
            "[limits]\nrpc_gas_cap = 7\nrpc_tx_fee_cap = 0.5\nrpc_evm_timeout_ms = 9\n",
        )
        .unwrap();
        assert_eq!(
            (
                c.limits.rpc_gas_cap,
                c.limits.rpc_tx_fee_cap,
                c.limits.rpc_evm_timeout_ms
            ),
            (7, 0.5, 9)
        );
        // a flag wins over the file
        for (k, v) in [
            ("rpc.gascap", "0"),
            ("rpc.txfeecap", "2.5"),
            ("rpc.evmtimeout", "1m30s"),
            ("rpc.batch-request-limit", "10"),
            ("rpc.batch-response-max-size", "1024"),
        ] {
            c.set(k, v).unwrap_or_else(|e| panic!("{k}: {e}"));
        }
        let l = &c.limits;
        assert_eq!((l.rpc_gas_cap, l.rpc_tx_fee_cap), (0, 2.5));
        assert_eq!(l.rpc_evm_timeout_ms, 90_000);
        assert_eq!((l.rpc_batch_items, l.rpc_response_bytes), (10, 1024));
        for bad in ["-1", "nan", "inf", "x"] {
            assert!(c.set("rpc.txfeecap", bad).is_err(), "{bad}");
        }
        for (d, ms) in [
            ("0", 0),
            ("5s", 5000),
            ("250ms", 250),
            ("1.5s", 1500),
            ("1h", 3_600_000),
        ] {
            assert_eq!(go_duration_ms(d), Some(ms), "{d}");
        }
        for bad in ["", "5", "5x", "s"] {
            assert_eq!(go_duration_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn sync_stop_flags_are_checked() {
        let h = format!("0x{}", "ab".repeat(32));
        let mut c = Config::default();
        c.set("syncmode", "snap").unwrap();
        c.set("synctarget", &h).unwrap();
        c.set("exitwhensynced", "true").unwrap();
        assert_eq!(c.sync.mode, SyncMode::Full);
        let (t, e) = c.sync_stop().unwrap();
        assert_eq!(t, target_hash(&h));
        assert!(e);
        assert!(c.set("synctarget", "0x12").is_err());
        assert!(c.set("synctarget", &h[2..]).is_err());
        c.mining.mine = true;
        assert!(c.sync_stop().is_err());
        c.mining.mine = false;
        c.sync.mode = SyncMode::Snap;
        assert!(c.sync_stop().is_err());
        c.sync.target = None;
        assert!(c.sync_stop().is_ok());
    }

    #[test]
    fn txpool_flags_and_file() {
        let mut c =
            Config::from_toml("[txpool]\nglobal_slots = 9000\naccount_slots = 0\n").unwrap();
        assert_eq!(c.txpool.global_slots, 9000);
        // zero is the default, as geth `sanitize`
        assert_eq!(c.txpool.pool_config().account_slots, 16);
        for (k, v) in [
            ("txpool.pricelimit", "250000000"),
            ("txpool.pricebump", "15"),
            ("txpool.accountslots", "32"),
            ("txpool.globalslots", "8192"),
            ("txpool.accountqueue", "128"),
            ("txpool.globalqueue", "2048"),
            ("txpool.lifetime", "1h30m"),
        ] {
            c.set(k, v).unwrap_or_else(|e| panic!("{k}: {e}"));
        }
        let p = c.txpool.pool_config();
        assert_eq!(
            (p.price_limit, p.price_bump, p.account_slots, p.global_slots),
            (250_000_000, 15, 32, 8192)
        );
        assert_eq!(
            (p.account_queue, p.global_queue, p.lifetime_secs),
            (128, 2048, 5400)
        );
        assert!(c.set("txpool.lifetime", "3").is_err());
        assert!(c.set("txpool.globalslots", "-1").is_err());
        assert_eq!(duration_secs("3h0m0s"), Some(10_800));
    }

    #[test]
    fn limits_follow_adr_007() {
        let l = Limits::default();
        assert_eq!(
            (l.stop_timeout_ms, l.rpc_http_connections, l.rpc_batch_items),
            (5000, 256, 100)
        );
        assert_eq!(l.rpc_body_bytes, 5 * 1024 * 1024);
    }

    #[test]
    fn rpc_prefixes_are_validated_like_geth() {
        let mut c = Config::default();
        c.set("http.rpcprefix", "/rpc")
            .unwrap_or_else(|e| panic!("{e}"));
        c.set("ws.rpcprefix", "").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (c.http.rpc_prefix.as_deref(), c.ws.rpc_prefix.as_deref()),
            (Some("/rpc"), None)
        );
        for bad in ["rpc", "/rpc?x", "/a#b"] {
            assert!(c.set("http.rpcprefix", bad).is_err(), "{bad}");
        }
        // a TOML file is held to the same rule
        c.ws.rpc_prefix = Some("ws".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn ws_compression_flag_toggles() {
        let mut c = Config::default();
        assert!(!c.ws.compression);
        c.set("ws.compression", "true")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.ws.compression);
        c.set("ws.compression", "false")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!c.ws.compression);
    }

    #[test]
    fn miner_gaslimit_is_bounded_by_the_xdc_rules() {
        let mut c = Config::default();
        assert_eq!(c.mining.gas_limit, None);
        c.set("miner.gaslimit", "84000000")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.mining.gas_limit, Some(84_000_000));
        assert!(c.validate().is_ok());
        for bad in ["4999", "420000001"] {
            c.set("miner.gaslimit", bad)
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(
                matches!(c.validate(), Err(ConfigError::Invalid { ref key, .. }) if key == "mining.gas_limit"),
                "{bad}"
            );
        }
        for edge in ["5000", "420000000"] {
            c.set("miner.gaslimit", edge)
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(c.validate().is_ok(), "{edge}");
        }
        // the TOML key round-trips
        let t = c.to_toml().unwrap_or_else(|e| panic!("{e}"));
        assert!(t.contains("gas_limit = 420000000"), "{t}");
        assert_eq!(
            Config::from_toml(&t)
                .unwrap_or_else(|e| panic!("{e}"))
                .mining
                .gas_limit,
            Some(420_000_000)
        );
    }

    #[test]
    fn miner_gasfloor_is_at_most_the_ceiling() {
        let mut c = Config::default();
        c.set("miner.gasfloor", "50000000")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.mining.gas_floor, Some(50_000_000));
        assert!(c.validate().is_ok()); // default ceiling 60M
        c.set("miner.gaslimit", "40000000")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            matches!(c.validate(), Err(ConfigError::Invalid { ref key, .. }) if key == "mining.gas_floor"),
            "floor above ceiling"
        );
        c.set("miner.gasfloor", "40000000")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.validate().is_ok());
        for bad in ["4999", "420000001"] {
            c.set("miner.gasfloor", bad)
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(
                matches!(c.validate(), Err(ConfigError::Invalid { ref key, .. }) if key == "mining.gas_floor"),
                "{bad}"
            );
        }
    }

    #[test]
    fn rpc_bucket_and_class_flags_keep_defaults_and_accept_overrides() {
        let mut c = Config::default();
        assert_eq!(c.limits.rpc_bucket_burst, 400);
        assert_eq!(c.limits.rpc_bucket_rate, 200);
        assert_eq!(c.limits.rpc_bucket_scope, "client");
        c.set("rpc.bucket.scope", "transport").unwrap();
        assert!(c.set("rpc.bucket.scope", "ip").is_err());
        c.set("rpc.bucket.scope", "client").unwrap();
        assert_eq!(c.limits.rpc_bucket_global_burst, 4000);
        assert_eq!(c.limits.rpc_bucket_global_rate, 2000);
        assert_eq!(c.limits.rpc_class_concurrency, [32, 8, 2]);
        let mut c = Config::default();
        c.set("rpc.bucket.rate", "1000").unwrap();
        c.set("rpc.bucket.burst", "800").unwrap();
        c.set("rpc.class.concurrency", "64,16,4").unwrap();
        assert_eq!(c.limits.rpc_bucket_rate, 1000);
        assert_eq!(c.limits.rpc_bucket_burst, 800);
        assert_eq!(c.limits.rpc_class_concurrency, [64, 16, 4]);
        assert!(c.set("rpc.bucket.rate", "0").is_err());
        for k in ["burst", "rate", "global.burst", "global.rate"] {
            let k = format!("rpc.bucket.{k}");
            c.set(&k, "1000000000").unwrap();
            assert!(c.set(&k, "1000000001").is_err(), "{k}");
            assert!(c.set(&k, "2305843009213693952").is_err(), "{k}");
        }
        assert!(c.set("rpc.class.concurrency", "1,2").is_err());
    }
}

#[cfg(test)]
mod schema_tests {
    use super::*;
    use serde_json::{json, Value};

    /// Enough of JSON Schema for the generated one: `$ref`, `anyOf`, `type`, `enum`, `minimum`,
    /// `maximum`, `properties`, `additionalProperties: false`, `items`.
    fn check(root: &Value, s: &Value, v: &Value, at: &str) -> Result<(), String> {
        if let Some(r) = s.get("$ref").and_then(Value::as_str) {
            let name = r.trim_start_matches("#/$defs/");
            return check(root, &root["$defs"][name], v, at);
        }
        if let Some(any) = s.get("anyOf").and_then(Value::as_array) {
            return any
                .iter()
                .any(|x| check(root, x, v, at).is_ok())
                .then_some(())
                .ok_or(format!("{at}: no alternative matches {v}"));
        }
        if let Some(t) = s.get("type") {
            let ts: Vec<&str> = match t {
                Value::String(x) => vec![x.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => vec![],
            };
            let ok = ts.iter().any(|t| match *t {
                "null" => v.is_null(),
                "boolean" => v.is_boolean(),
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                "array" => v.is_array(),
                "object" => v.is_object(),
                _ => false,
            });
            if !ok {
                return Err(format!("{at}: {v} is not {ts:?}"));
            }
        }
        if let Some(e) = s.get("enum").and_then(Value::as_array) {
            if !e.contains(v) {
                return Err(format!("{at}: {v} not in {e:?}"));
            }
        }
        if let Some(n) = v.as_f64() {
            if s.get("minimum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n < m)
                || s.get("maximum")
                    .and_then(Value::as_f64)
                    .is_some_and(|m| n > m)
            {
                return Err(format!("{at}: {v} out of range"));
            }
        }
        if let (Some(o), Some(p)) = (v.as_object(), s.get("properties")) {
            for (k, x) in o {
                match p.get(k) {
                    Some(ps) => check(root, ps, x, &format!("{at}.{k}"))?,
                    None if s.get("additionalProperties") == Some(&json!(false)) => {
                        return Err(format!("{at}: unknown key {k}"));
                    }
                    None => {}
                }
            }
        }
        if let (Some(a), Some(i)) = (v.as_array(), s.get("items")) {
            for x in a {
                check(root, i, x, at)?;
            }
        }
        Ok(())
    }

    fn of_toml(t: &str) -> Value {
        serde_json::to_value(toml::from_str::<toml::Value>(t).unwrap()).unwrap()
    }

    #[test]
    fn the_schema_accepts_valid_configs_and_refuses_unknown_keys_and_bad_limits() {
        let schema = Config::json_schema();
        assert_eq!(schema["$id"], CONFIG_SCHEMA_ID);
        let ok = |t: &str| check(&schema, &schema, &of_toml(t), "");
        // the default config as dumpconfig prints it
        ok(&Config::default().to_toml().unwrap()).unwrap();
        let example = r#"
profile = "apothem"
datadir = "/var/lib/xone"
[sync]
mode = "snap"
[http]
enabled = true
[mining]
gas_limit = 50000000
[limits]
rpc_batch_items = 50
disk_stop_pct = 5
"#;
        Config::from_toml(example).unwrap();
        ok(example).unwrap();
        for (bad, what) in [
            ("nosuchkey = 1", "unknown key"),
            ("[http]\nnosuch = true", "unknown key"),
            ("[limits]\ndisk_stop_pct = 101", "out of range"),
            ("[limits]\nrpc_batch_items = 0", "out of range"),
            ("[mining]\ngas_limit = 1", "out of range"),
            ("[sync]\nmode = \"warp\"", "not in"),
            ("profile = \"ropsten\"", "no alternative"),
            ("datadir = 5", "is not"),
        ] {
            let e = ok(bad).unwrap_err();
            assert!(e.contains(what), "{bad}: {e}");
        }
    }

    /// A config file gets the same checks as the flags for the RPC bucket values.
    #[test]
    fn rpc_bucket_values_from_a_file_are_checked() {
        for bad in [
            "rpc_bucket_scope = \"Client\"",
            "rpc_bucket_scope = \"ip\"",
            "rpc_bucket_rate = 0",
            "rpc_bucket_burst = 0",
            "rpc_bucket_global_rate = 0",
            "rpc_bucket_global_burst = 0",
            "rpc_bucket_rate = 2305843009213693952",
            "rpc_bucket_burst = 1000000001",
            "rpc_bucket_global_rate = 1000000001",
            "rpc_bucket_global_burst = 1000000001",
            // the class caps and the fee cap get the flag checks too
            "rpc_class_concurrency = [32, 0, 2]",
            "rpc_tx_fee_cap = nan",
            "rpc_tx_fee_cap = inf",
            "rpc_tx_fee_cap = -1.0",
        ] {
            let c = Config::from_toml(&format!("[limits]\n{bad}")).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
        let ok = Config::from_toml("[limits]\nrpc_bucket_scope = \"transport\"").unwrap();
        assert!(ok.validate().is_ok());
    }

    /// `checkconfig` refuses the `rpc_endpoints` a start refuses, and decides
    /// `--authrpc.ipc` on the genesis, as the service does.
    #[test]
    fn checkconfig_refuses_bad_rpc_endpoints() {
        for bad in [
            "kind = \"tcp\"\nport = 8600",
            "kind = \"http\"\nport = 0",
            "kind = \"ws\"\nport = 8600\naddr = \"example.org\"",
            "kind = \"http\"\nport = 8600\napi = [\"nosuch\"]",
            "port = 8600\n[[rpc_endpoints]]\nkind = \"ws\"\nport = 8600",
        ] {
            let c = Config::from_toml(&format!("[[rpc_endpoints]]\n{bad}")).unwrap();
            assert!(c.check_values().is_err(), "{bad}");
        }
        let ok = Config::from_toml("[[rpc_endpoints]]\nport = 8600").unwrap();
        ok.check_values().unwrap();
        // an entry on the address of another listener fails its bind at start
        for clash in [
            "[http]\nenabled = true\nport = 8600",
            "[http]\nenabled = true\naddr = \"0.0.0.0\"\nport = 8600",
            "[metrics]\nenabled = true\nport = 8600",
        ] {
            let c = Config::from_toml(&format!("{clash}\n[[rpc_endpoints]]\nport = 8600")).unwrap();
            let e = c.check_values().unwrap_err();
            assert!(e.contains("is also the --"), "{clash}: {e}");
        }
        // the same port on another loopback address, or a listener that is off, is fine
        for fine in [
            "[http]\nenabled = true\naddr = \"127.0.0.2\"\nport = 8600",
            "[metrics]\nenabled = false\nport = 8600",
        ] {
            let c = Config::from_toml(&format!("{fine}\n[[rpc_endpoints]]\nport = 8600")).unwrap();
            c.check_values().unwrap();
        }

        let dir = std::env::temp_dir().join(format!("xone-authrpc-ipc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let genesis = dir.join("genesis.json");
        std::fs::write(
            &genesis,
            r#"{"config": {"chainId": 1337, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
            "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
            "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
            "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0},
            "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
            "baseFeePerGas": "0x3b9aca00",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "extraData": "0x", "alloc": {}}"#,
        )
        .unwrap();
        let mut c = Config {
            datadir: dir.clone(),
            ..Config::default()
        };
        c.authrpc.ipc = true;
        c.ipc.disabled = true;
        assert!(
            c.check_values().is_err(),
            "an XDC chain has no Engine API socket"
        );
        c.override_genesis = Some(genesis);
        c.check_values().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The schema's defaults are the values dumpconfig prints for an empty config.
    #[test]
    fn the_schema_defaults_agree_with_dumpconfig() {
        let schema = Config::json_schema();
        let dumped = of_toml(&Config::default().to_toml().unwrap());
        // TOML has no null: an unset option is left out of dumpconfig
        fn strip(v: &Value) -> Value {
            match v {
                Value::Object(o) => Value::Object(
                    o.iter()
                        .filter(|(_, x)| !x.is_null())
                        .map(|(k, x)| (k.clone(), strip(x)))
                        .collect(),
                ),
                x => x.clone(),
            }
        }
        for (k, p) in schema["properties"].as_object().unwrap() {
            let d = &strip(&p["default"]);
            match dumped.get(k) {
                Some(v) => assert_eq!(v, d, "{k}"),
                None => assert!(d.is_null(), "{k}: {d}"),
            }
        }
    }

    #[test]
    fn unwired_node_flags_fail_explicitly_when_misconfigured() {
        let mut c = Config::default();
        c.sync.light_upstream = Some("https://rpc.example".into());
        assert!(c.check().is_err());

        let c2 = Config {
            snapshot_checkpoint_quorum: 2,
            ..Config::default()
        };
        assert!(c2.check().is_err());

        let c3 = Config {
            snapshot_discover: true,
            ..Config::default()
        };
        assert!(c3.check().is_err());

        let c4 = Config {
            snapshot_fallback_providers: vec!["https://snap.example".into()],
            ..Config::default()
        };
        assert!(c4.check().is_err());
    }
}
