# Safe Validator Restart (`xone exit --wait-for-restart-window`)

Use `xone exit --wait-for-restart-window` before stopping an active masternode so the restart lands outside any upcoming proposer turn or epoch switch.

## How it works

1. `xone_restartWindow` (exposed on IPC in the `admin` namespace) inspects the active masternode schedule, current head/round, and upcoming epoch switch.
2. It reports `validator`, `nextOwnTurn`, `nextOwnTurnSeconds`, `nextEpochSwitch` (a round on V2 chains, a block number on V1), `nextEpochSwitchSeconds`, and `idleSeconds`.
3. Non-validators and paused miners report `validator: false` and high `idleSeconds`, so `xone exit` proceeds immediately.

## CLI usage

```bash
# Wait until at least 30 s of idle time exist, then send SIGTERM
xone exit --wait-for-restart-window --min-idle 30 --datadir /var/lib/xone

# Check the window without stopping the process
xone exit --wait-for-restart-window --min-idle 30 --ipcpath /var/lib/xone/xone.ipc --dry-run --json
```

## Systemd wrapper

```bash
ops/xone-service.sh restart mainnet --wait-for-restart-window --min-idle 30 --ipcpath /var/lib/xone/xone.ipc
```

## Stop over the admin RPC (`admin_quit`)

A controller that has the admin endpoint but no host access can ask for the same clean stop as SIGTERM:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"admin_quit","params":[]}' | nc -U /var/lib/xone/xone.ipc
# {"jsonrpc":"2.0","id":1,"result":"stopping"}
```

- The node answers `"stopping"`. Once the transport has written and flushed that reply (the whole batch reply when `admin_quit` is in a batch; over HTTP the response carries `Connection: close` and the stop follows the connection's close), it stops every service in order, flushes the database, removes its unclean-stop record and exits 0. The next start needs no recovery. A supervisor (systemd `Restart=`) decides whether to start it again.
- It is served only where the `admin` namespace is enabled, and there only over IPC or to a JWT-authenticated HTTP/WebSocket caller (`--rpc.jwtsecret`, and `--rpc.acl` when set). With `admin` on an HTTP or WebSocket endpoint without a JWT it is refused with `-32601`; the default `--http.api` (`eth,net,web3`) does not serve it.
- On a validator inside its signing window (`xone_restartWindow` `idleSeconds` under 30) it is refused with `-32000`; retry later, or pass `[true]` to stop anyway.
- A second call while the stop is pending answers `"stopping"` again and starts nothing new.
- The node logs a warning with the caller's transport (`ipc`, `http`, `ws`), whether a JWT was verified, and the class of the remote address (`ipc`, `loopback`, `private`, `public`). It never logs the address itself or a token.
