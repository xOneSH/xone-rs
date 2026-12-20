# Local gate disk guard

While GitHub Actions is down, gates run on a shared build box. A full debug `cargo test -p xone-node` needs 30-35G (57 test binaries of about 0.7G each) and once filled the shared root filesystem to 100%, which broke the gates of other lanes too. Run every cargo gate through `ci/gate.sh`:

```
ci/gate.sh -- cargo clippy --locked -p xone-node --all-targets -- -D warnings
ci/gate.sh -- cargo test --locked -p xone-node --features xone-evm/evm2-backend
```

## What it does

- Sets `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` unless you set them.
- Refuses to start when the target dir is over 12G, the root filesystem or the target dir's own filesystem has under 8G free, or `/workspace` is at or above 85% used. The target dir is `CARGO_TARGET_DIR`, else `CARGO_BUILD_TARGET_DIR`, else cargo's `target_directory` (which follows `[build] target-dir`), else `./target`.
- Checks every 10 s while the command runs. When the target dir passes 12G, free space on either filesystem drops under 4G, or `/workspace` reaches 85%, it stops the command's process group: SIGINT, then SIGTERM after 10 s, then SIGKILL after another 10 s.
- Fails closed: a limit that is not a number exits 2 before anything runs, and a `df` or `du` reading that fails counts as a refusal (75).
- If the wrapper itself is stopped (Ctrl-C, `kill`, `timeout`, a dropped ssh session), it kills the command's process group, so the command never keeps running unguarded. The command's stdin is `/dev/null`.
- A refusal or a stop prints one line and exits **75**, for example: `GATE STOPPED: disk guard (target /var/tmp/x/tgt = 12.3G > 12G cap). Not a test failure.` Any other exit code is the command's own.

## Limits

| Variable | Default | Meaning |
|---|---|---|
| `GATE_TGT_CAP_G` | 12 | largest target dir, GiB |
| `GATE_ROOT_START_FREE_G` | 8 | free space on `GATE_ROOT_PATH` and the target dir's filesystem needed to start, GiB |
| `GATE_ROOT_MIN_FREE_G` | 4 | free space on the same filesystems while running, GiB |
| `GATE_WS_MAX_PCT` | 85 | use of `GATE_WS_PATH` at which the gate stops |
| `GATE_ROOT_PATH` | `/` | filesystem of the shared target dirs |
| `GATE_WS_PATH` | `/workspace` | worktree filesystem; skipped when missing |
| `GATE_POLL_S` | 10 | seconds between checks |
| `GATE_GRACE_S` | 10 | seconds after SIGINT before SIGTERM, and after SIGTERM before SIGKILL |

Exit code 75 means: free space or shrink the target dir, then run the gate again. It says nothing about the code under test. A command that itself exits 75 looks the same; read the `GATE STOPPED` line.
