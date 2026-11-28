# Safe Validator Restart (`xone exit --wait-for-restart-window`)

Use `xone exit --wait-for-restart-window` before stopping an active masternode so the restart lands outside any upcoming proposer turn or epoch switch.

## How it works

1. `xone_restartWindow` (exposed on IPC in the `admin` namespace) inspects the active masternode schedule, current head/round, and upcoming epoch switch.
2. It reports `validator`, `nextOwnTurn`, `nextOwnTurnSeconds`, `nextEpochSwitch`, `nextEpochSwitchSeconds`, and `idleSeconds`.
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
