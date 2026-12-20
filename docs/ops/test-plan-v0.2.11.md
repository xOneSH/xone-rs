# v0.2.11 test plan

Checks a v0.2.11 candidate must pass before release, beside the standing gates (fmt, clippy
`-D warnings`, `cargo test`, `cargo deny --locked check`). One section per change that needs a
check beyond its unit tests.

## Snap sync with no reachable snap/1 server

Covers the v0.2.10 install where a snap/1 peer connected and headers advanced, the official snap
endpoint was unreachable from the host, and HTTP RPC on 8625 never bound in about 15 minutes.

- **Automated:** `cargo test -p xone-node snaprpc` (stub answers, state methods are errors, vhost
  rule, the port is freed for the real server) and `cargo test -p xone --test cli
  snap_without_a_peer_serves_sync_status_on_the_http_port` (a `--syncmode snap` start with no
  reachable peer binds `--http.port` at once).
- **Manual, default installer path (Apothem, `--syncmode snap`, `--http`), on a host where the snap
  endpoint is blocked** (for example an outbound firewall rule on its port):
  1. Within 30 s of start, `eth_syncing` on 8625 answers an object (`stage`, `highestBlock`,
     `syncedAccounts`, ...), not a refused connection.
  2. `eth_chainId` is `0x33`, `net_version` is `"51"`, `web3_clientVersion` is the build stamp.
  3. `eth_blockNumber`, `eth_getBalance` and `eth_call` return JSON-RPC error `-32000` naming the
     snap download; none returns a value (by design, nothing answers from a partial state).
  4. After each 120 s peer wait the log line `no snap/1 server after ...` names the three fixes:
     `xone p2p check <enode>`, naming a reachable snap server, or `--syncmode full` on a new datadir.
  5. The node does not switch to full sync by itself.
- **Manual, snap completes (normal DNS and egress):** the stub's port is released and the real RPC
  binds the same port; `eth_blockNumber` then answers a number and state methods answer.
  **Status: owed:** to be run on the v0.2.11 candidate against a long-running public-network
  follower node; it needs a full Apothem state download. Until then the port hand-over is covered
  only by the automated `start_binds_the_http_port_and_frees_it` test.
- **Not covered here:** WS stays closed during the download; `--http.tls.*` keeps HTTP closed until
  the install (the stub serves plain HTTP only).

## Snap sync: health check, pivot hint and JWT check at start

Follow-up hardening of the sync-status RPC above.

- **Decision: WS stays closed during the download.** The health check during snap sync is HTTP
  `eth_syncing` (and `eth_blockNumber`, which is JSON-RPC error `-32000` until the install). A
  WS-only check sees the node as down until snap sync finishes. See `docs/ops/monitoring.md`,
  "Health checks during snap sync". The one-line installer starts the node with `--ws`, but its
  checks (the first-RPC wait, `one.sh status`, the activation probe) use HTTP on the RPC port; its
  first-RPC wait polls `eth_blockNumber`, which stays `-32000` for the whole snap download.
- **Automated:**
  - `cargo test -p xone-node snaprpc`: the served methods come from one table (the startup line and
    the hint list all six); `eth_syncing` reports zero counters and the pivot-search stage while
    there is no pivot; notifications get no answer, alone or in a batch; a batch over 1000 calls is
    refused, over HTTP too; a chunked body is decoded and another transfer coding is 501; an
    announced chunk allocates only what arrives; the JWT is checked before the body (a token-less
    request announcing a 64 MiB chunk gets 401 at once); a refused body that is not read is drained
    before the close, and the client reads the whole answer; over 64 connections a new one gets 503; `--rpc.jwtsecret` and `--rpc.acl` over HTTP (no token, a wrong
    key and an unknown principal are 401, a known principal gets only its methods); with
    `--http.tls.cert` nothing listens on the port; the accept backoff is bounded; an unknown
    `--http.api` namespace is named.
  - `cargo test -p xone-node a_failed_pivot_with_peers_connected_names_the_fixes`: with peers
    connected and no usable pivot, the waiting line names the same three fixes as the no-peer line.
  - `cargo test -p xone-node jwt_preflight_names_the_flag_used` and `cargo test -p xone --test cli
    snap_start_refuses_a_wide_jwt_secret_at_once`: a 0644 `--rpc.jwtsecret` or
    `--authrpc.jwtsecret` stops a snap start at once, before the sync-status RPC, and the error
    names the flag used. Later releases load a 0644 or 0666 `--authrpc.jwtsecret` with one warning
    instead; there these tests check only `--rpc.jwtsecret` for the refusal.
  - `cargo test -p xone-snap progress_counts_only_the_current_pivot`,
    `a_phase_change_marks_the_counters_it_starts` and
    `a_pivot_move_keeps_the_counters_and_a_fresh_start_resets_them`.
  - `cargo test -p xone-node snapauth`: the Engine API stub answers 503 over 64 connections, its
    accept backoff is bounded, and it decodes a chunked body and answers 501 to another coding.
- **Manual (Apothem, `--syncmode snap`, `--http`, public discovery):**
  1. With peers connected and a snap/1 peer whose pivot fails, each `no usable peer for a pivot`
     line names `xone p2p check <enode>`, a reachable snap server and `--syncmode full` on a new
     datadir.
  2. While `stage` is `finding a snap/1 peer and a pivot`, `pivotBlock` and every `synced*`
     counter of `eth_syncing` are `0x0`; `healedTrienodes` stays `0x0` until `stage` is `heal`.
     After a `pivot moved to root ... kept N accounts` line, `syncedAccounts` does not drop.
  3. The startup line `snap: HTTP RPC ... answers` lists the six served methods.
  4. `chmod 644` on the `--rpc.jwtsecret` file, then start: the start exits within seconds with an
     error naming `--rpc.jwtsecret` and `chmod 600`, and nothing binds the HTTP port. The same with
     `--authrpc.jwtsecret` names `--authrpc.jwtsecret` (in v0.2.11; later releases start with one
     warning that names the file and its mode).
  5. `--http.api eth,net,web3,nosuchapi`: one warning at start names `nosuchapi`.
