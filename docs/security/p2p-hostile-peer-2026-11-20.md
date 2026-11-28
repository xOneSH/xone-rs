# Hostile-peer pass, 2026-11-20 (XOR-AUD-07)

Scripted hostile peer against a real `xone --dev --nodiscover` node on loopback:
`crates/xone-net/tests/hostile_peer.rs`. Run it with a built node (the path is read at compile time):

```
XONE_BIN=/path/to/xone cargo test -p xone-net --test hostile_peer -- --nocapture
```

Without `XONE_BIN` the test returns at once. It uses the real RLPx client (`Conn`), so every case
starts from a valid ECIES and Hello exchange unless the case says otherwise.

| Case | What the peer sends | Result on the node |
|---|---|---|
| A | Hello, then a garbage Status | session closed in under 1 ms |
| B | Hello, then unsolicited response messages | session closed on the first one |
| C | Hello, then a 40 MiB body (compresses to a few KB) | rejected from the snappy header before any allocation, closed in 50 ms, RSS +5 MB |
| D | 2,000 pings in a burst | answered, session kept; no growth |
| E | 10 KB of random bytes where the ECIES auth belongs | closed at once |
| F | a TCP connection that sends nothing | closed by the node after 5 s |
| G | 600 silent connections held at once | node holds them for the 5 s handshake timeout and refuses a valid peer meanwhile (see below) |
| J | 40 inbound peers from one source, each with a matching Status, `--maxpeers 10` | exactly 7 held (the inbound share, `max_peers - max_peers/3`); the rest closed; the dial share stays free, RPC still answers |
| I | 30 peers that finish Hello and never send Status | all 30 closed after 5 s; they hold no peer slot |

The node never died and RSS stayed within 10 MB of its 28 MB baseline.

## Observations

- Case G: pending (pre-handshake) connections share one global budget of 256 for 5 s, so a flood
  that keeps it full can starve valid inbound peers. A single public source is limited by the
  per-source throttle (`source_key`/`admit` in `services/net.rs`), loopback and LAN sources are not,
  so this needs many public addresses. geth has the same shape (`MaxPendingPeers`). No change.
- Case J is the eclipse check on established slots: an attacker that fills the inbound share cannot take the
  slots reserved for outbound dials. Case J needs `--http` on the node to read the genesis hash and
  network id for the Status. Loopback is exempt from the per-prefix limit (5 per /24), which
  `peers/trusted.rs` covers by unit test (`inbound_sessions_are_capped_per_prefix`).
- discv4 has no live socket in this run (`--nodiscover`). Its decoder is fuzzed by the new
  `net_discv4` target, which signs and hashes the input so every packet-body decoder is reached
  (1.78 M runs in 300 s, no crash, and accepted packets re-encode to the same packet).
