# Running xone on a host

`run-xone.sh` and `xone@.service` keep the env contract of xOneGo's `ops/deploy/run-xone.sh`:
`NETWORK`, `DATADIR`, `NODENAME`, `ETHSTATS_HOST`, `ETHSTATS_SECRET`, `P2P_PORT`, `HTTP_PORT`,
`AUTH_PORT`, `EXTRA_ARGS`, and the per-network file `/etc/xone/<net>.env`. The launch line
uses xone flags (`docs/cli/flags.md`) instead of xone-geth flags.

Release layout (the tarball from `ci/release.sh` unpacks to this): `/opt/xone/{xone,run-xone.sh,xone@.service,bootnodes/}`.
Install and timing: `ops/install.md`. Upgrade and rollback: `ops/upgrade-rollback.md`. Release, signing and
reproducibility: `docs/ops/release.md`.

```bash
install -m644 /opt/xone/xone@.service /etc/systemd/system/xone@.service
install -d -m750 /etc/xone
install -m600 /dev/null /etc/xone/apothem.env     # then edit it, see below
systemctl enable --now xone@apothem
```

`NETWORK` (the instance name) is `apothem`, `xdcmainnet`, `xdcdevnet` or `net2040`; `mainnet`, `xdc-mainnet`,
`devnet` and `xdc-devnet` are still accepted. Bootnodes default to `bootnodes/<net>.txt` (from geth-XDC
`params/bootnodes.go` at the pin); `BOOTNODES` replaces them. `net2040` needs `GENESIS` and `BOOTNODES`.
`NODENAME` defaults to `xone-<net>-<host>`, `ETHSTATS_HOST` to `stats.xdcindia.com:443`.

`/etc/xone/apothem.env`:

```
DATADIR=/data/xone/apothem
ETHSTATS_SECRET=<from the fleet secret store>
# EXTRA_ARGS=--mine --miner.etherbase 0x... --password /etc/xone/pw
```

## Secrets

* The ethstats secret comes only from the env file (or the caller's environment). The
  xOneGo script had a default value for `ETHSTATS_SECRET` in the script text; this one has
  none. Without a secret the node starts without `--ethstats` and logs a warning, which
  means it will not show on the stats board.
* The secret is part of the `--ethstats name:secret@host:port` argument, so it is visible
  in the process list and in `xone dumpconfig` output. Do not paste either into tickets.
* The password for `--mine` is a file path (`--password`), never a value. Keystores are
  not touched by these scripts.
* `jwt.hex` is created in the datadir with mode 600 on first start.

## Stop

`systemctl stop xone@<net>` sends SIGTERM. The node stops its services in reverse order,
each with a deadline, and exits within `limits.stop_timeout_ms` (5 s). More SIGTERMs during
the stop do nothing. Exit code 0 is a clean stop, 3 means a service did not stop in time
(the name is on stderr), 1 is a start-up error (for example a datadir made for another chain).
SIGHUP does not stop the node: it is logged and ignored, and with `--permissions.nodes` it
reloads the allowlist. A dropped SSH session or a logrotate `postrotate` HUP is therefore safe.

## Datadir and chain

The first start (or `xone --datadir D init genesis.json`) writes `D/xone-chain.json` with
the chain id and the genesis hash. A later start for a different chain exits 1 and leaves
the datadir alone. Move the datadir aside by hand to change chains.

## Follower packaging and integrations

* Homebrew / Linuxbrew formula: [`packaging/homebrew/xone.rb`](packaging/homebrew/xone.rb): the release binary with its pinned sha256, Linux x86_64.
* Stereum service definition: [`integrations/stereum/xone-follower.yaml`](integrations/stereum/xone-follower.yaml).
* Kubernetes Helm chart (follower only, one replica, probes, PVC): [`integrations/helm/xone-follower`](integrations/helm/xone-follower). Ethereum mode: `--set chain=hoodi --set network= --set engine.jwtSecretName=<secret>` starts `--chain`, mounts the JWT Secret at `/secrets/jwt` and adds a ClusterIP `<name>-engine` Service on 8551 for the consensus client; chain and network together are refused.
* WSL2 (Linux binary, Linux-backed datadir): [`docs/ops/wsl2.md`](../docs/ops/wsl2.md).
* Compose and Podman remain the local-container quickstarts: `ops/compose/follower.yml`, `ops/podman/`.

## Observability

Code: `xone_node::observe::{ethstats, heartbeat, metrics, logs}`; pages: `spec/ops/`.

* `--ethstats name:secret@host[:port]` (secret from `ETHSTATS_SECRET` in the env file, no default).
  TLS by default: no scheme means `wss://host/api`. `ws://` is refused unless the caller sets
  `allow_plaintext`, which is for private devnets only.
* `--metrics --metrics.addr A --metrics.port P` serves `/metrics`, `/livez`, `/readyz` (503 while
  syncing, with a stale head, degraded or stopping). `/readyz` treats the head as stale after
  `--metrics.readyz.maxheadage` seconds (default 180, above one XDPoS v2 timeout period, so one
  timeout round does not mark every node not ready). Scrape only over localhost or a private network.
  Grafana dashboard, alert rules and a local stack: `ops/grafana/`, `ops/prometheus/`,
  [docs/ops/monitoring.md](../docs/ops/monitoring.md).
* Heartbeat: `HeartbeatCfg { url, allow_plaintext, interval, authorization }`. The URL and the
  authorization value come from the env file; neither is printed.
* Logs: `--verbosity` and per-module levels; budgets 32 KiB/s global; file sink rotates at
  64 MiB x 8. Under systemd with stdout, set `LogRateLimitBurst`/`LogRateLimitIntervalSec` in the
  unit: xone cannot enforce the journald limit.

## Not covered yet


* The node starts no p2p, sync or RPC service yet (this step is only the CLI, config and lifecycle).
  `systemctl start` therefore runs a node that only holds the datadir and waits for SIGTERM.
* Custom chains: `init` and start accept only genesis files whose chain id is one of the
  four built in (mainnet 50, apothem 51, devnet 5551, devnet551); other chain specs need a
  chain-spec loader in `xone-chainspec`.
* The xOneGo `NETWORK=net5050` branch (auto-download of genesis and bootnodes) is not ported;
  pass `GENESIS`, `CHAINID` and `BOOTNODES` for a custom chain.

## Several instances on one host: `xone-ports.sh`

Every instance defaults to the same ports. Plan a distinct set per instance once, then put it in
its env file:

```
sudo ops/xone-ports.sh plan apothem          # -> apothem 30303 8545 8546 8551 6060
sudo ops/xone-ports.sh plan mainnet          # -> mainnet 30304 8555 8556 8561 6061
ops/xone-ports.sh env mainnet | sudo tee -a /etc/xone/mainnet.env
```

Slot k is p2p tcp+udp 30303+k, http 8545+10k, ws 8546+10k, auth 8551+10k and metrics 6060+k, so
slots never overlap and slot 0 is the stock layout. A slot is skipped when another planned
instance or a process bound on the host (`ss`) holds any of its ports. The plan is kept in
`/etc/xone/ports.tsv` (`XONE_PORTS_FILE`); planning an existing instance prints its plan and
changes nothing unless `--replace` is given. `check <instance>` shows which planned ports are
bound now, `list` and `remove <instance>` manage the file. run-xone.sh reads `P2P_PORT`,
`HTTP_PORT`, `WS_PORT`, `AUTH_PORT` and `METRICS_PORT`.

## Firewall plan: `xone-firewall.sh`

`ops/xone-firewall.sh [<instance>] [--nft]` prints (never applies) ufw commands or an nftables
table for a follower: the current SSH session's port first, then the P2P port on TCP and UDP;
HTTP, WS, auth and metrics get no allow rule (they stay private; reach them through an SSH
tunnel). Ports come from `/etc/xone/<instance>.env`, else the defaults.

## Private RPC over SSH: `xone-tunnel.sh`

Keep the node's RPC on `127.0.0.1` and reach it from your workstation with
`ops/xone-tunnel.sh open user@node` (then `http://127.0.0.1:8545`). A busy local port is refused
before connecting (`--local-port 18545`); `--remote-port` selects the node's port. `list` shows
the helper's tunnels and `close user@node [--local-port N]` stops only that one (each tunnel is
an SSH master with its own control socket).

## Logs: `xone-logs.sh`

`ops/xone-logs.sh <instance>` (systemd `xone@<instance>`) or `--container <name>` (docker,
`DOCKER=podman`) with `--since`/`--until` (`30m`, `2h`, `1d` or a date), `--tail N` and
`--follow`. Output is capped at `--max-bytes` (1 MiB) unless following, and secrets (ethstats
secret, bearer tokens, `password=`/`token=` values, URL credentials) are redacted. Ctrl-C stops
the reader only, never the node.

## What is exposed? `xone-exposure.sh`

After installing, `ops/xone-exposure.sh` (or `--pid N`) lists every listener of the local xone
processes and every port an xone container publishes, as `loopback` or `PUBLIC`. Only P2P is
expected to be public; anything else public is flagged, and so are `admin`/`debug`/`personal`
namespaces on a public HTTP or WS listener. It reads this host only (ss, /proc, docker ps) and
exits 1 when something is flagged.

## Notify when the first sync is done: `xone-notify-sync.sh`

`ops/xone-notify-sync.sh --webhook-file /etc/xone/notify.url --network apothem` waits with
`xone wait-ready` and POSTs exactly one JSON event per attempt: `ready`, `failed` (deadline,
wrong network, unreachable) or `cancelled` (the watcher was stopped). Nothing is sent without
`--webhook-file`; the URL is read from that file and never printed. A state file
(`--state`) prevents a second delivery; delivery retries 5 times with backoff.

## Support bundle: `xone-support-bundle.sh`

`ops/xone-support-bundle.sh <instance>` writes one redacted `.tar.gz` (mode 0600, at most 5 MiB)
with the version, doctor, checkconfig, dumpconfig, the env file without secret keys, the last
hour of logs, the exposure report and a datadir listing (names and sizes). It works offline and
never collects the keystore, node key, password files, safety record or chain data. Review it
before sharing.

## Why did it stop? `xone-why-stopped.sh`

`ops/xone-why-stopped.sh <instance>` (or `--container <name>`) reads the service record (exit
status, signal, OOM kill, restart count) and the last xone error line and names one cause:
config (exit 2), start failure with its `XONE-E` id, disk full (4), stop timeout (3), worker
failure (5), OOM, SIGKILL, crash signal or clean stop, with the next step. It says so when the
journal is not readable by the user; secrets in lines are redacted.

## Is the disk fast enough? `xone-disk-bench.sh`

`ops/xone-disk-bench.sh /data/xone [--size 256]` measures flushed 4 KiB writes (like database
commits), a sequential write and a sequential read in a scratch directory it removes at the end
or on Ctrl-C; existing files are never touched. It prints the device, the workload, the
measurement limits and a verdict (`FAIL` above 10 ms per flushed write, `warn` above 2 ms or
under 100 MiB/s).

## Is the network good enough? `xone-net-probe.sh`

`ops/xone-net-probe.sh --network apothem` downloads at most 50 MiB within 20 s (`--bytes`,
`--time`, `--url` to choose another endpoint) and times a TCP connect to each seed in
`ops/bootnodes/<net>.txt`. Each target is reported `ok`, `slow` (under 50 Mbit/s, or seed over
500 ms) or `unreachable`. Peer availability is not measured; check `xone p2p check` once running.

## What will it all need? `xone-resource-plan.sh`

`ops/xone-resource-plan.sh --network apothem [--datadir DIR] [--monitoring] [--snapshot FILE]`
lists each component (node, snapshot import, monitoring, images) with steady-state disk, peak
temporary disk and memory, and the source of each number (the follow trials in docs/ops, the
Prometheus retention setting, the snapshot file size). What the repository has not measured is
shown as `unknown` and makes the verdict `unknown` rather than `ok`. Totals are compared with the
free space and MemAvailable; exit 1 when they do not fit. Read-only.

## Old env files: `xone-env-migrate.sh`

`ops/xone-env-migrate.sh /etc/xone/apothem.env` reports what would change: `GETH_<NAME>`
variables renamed to `XONE_<NAME>` (for flags geth-XDC has), conflicts (both set), network
aliases (reported, never rewritten) and keys nothing reads. `--apply` refuses while a conflict
remains; otherwise it saves `FILE.bak-<time>`, renames only the keys (values, comments, order and
mode stay) and prints the undo command. Values are never printed; a second run does nothing.

## Optional SSH hardening: `xone-ssh-harden.sh`

Host hardening is separate from the node and optional. `ops/xone-ssh-harden.sh plan --user NAME`
shows the checks and the two files it would write: an sshd drop-in (key-only login, no root
password login, `MaxAuthTries 3`, `AllowUsers NAME`) and, when fail2ban is installed, an sshd
jail. `apply --user NAME` refuses when NAME has no `authorized_keys` or sshd does not include
`sshd_config.d`, validates with `sshd -t` (restoring the previous state on failure) and reloads
sshd, so open sessions stay. Keep your session open and test a new login. Rerunning changes
nothing; `rollback` removes only files marked as written by the helper.

## Who changed this instance? `xone-actionlog.sh`

Wrap maintenance commands: `ops/xone-actionlog.sh run apothem --watch /etc/xone/apothem.env --
ops/xone-env-migrate.sh /etc/xone/apothem.env --apply`. It appends a `start` and an `end` JSON
line to `/var/lib/xone/actions/apothem.log` (`XONE_ACTIONLOG_DIR`) with an operation id, UTC
time, caller, the command, the exit code and outcome (failures included), and the sha256 of each
watched file before and after. Values after secret-looking flags and `NAME=value` with a secret
name are stored as `<redacted>`; file contents are never stored. `show apothem` prints the
newest records; the log keeps the newest 2000.

## One lifecycle interface: `xone-service.sh`

`ops/xone-service.sh status|start|stop|restart apothem [--timeout 120]` drives only
`xone@apothem`. `status` shows the process state (systemd state, main pid) and readiness
(`/readyz` on the instance's metrics port from its env file or port plan) separately. Exit 0 is
running and ready, 3 stopped, 4 running but not ready. `stop`/`restart` wait at most `--timeout`
seconds. A timeout, a permission error or a systemd error exits 1 and never reports success.

## Several instances on one host

`ops/xone-instances.sh add NAME --network apothem` lists what is already on the host, refuses a
name, unit or datadir in use, reserves ports through `xone-ports.sh` and records
`/etc/xone/instances/NAME.json`. `show NAME` prints the env lines for `xone@NAME`, `list` lists
the entries, and `remove NAME` deletes only the entry (the datadir and env file stay).

## Resumable setup steps

`ops/xone-setup-journal.py run /etc/xone/NAME.setup.json STEP --artifact FILE -- COMMAND...`
runs a setup step once: a completed step whose artifacts still hash the same is skipped, a
changed or missing artifact makes it run again, and a failed or interrupted step is not recorded
so the next run repeats it. The journal (version 1, mode 600) holds step names, artifact paths
and hashes and the command name only, never arguments, passwords or keys. `status` lists the
steps; `forget STEP` drops one.
