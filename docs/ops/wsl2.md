# WSL2: Linux binaries and Linux-backed node storage (#716)

xone on Windows is the Linux binary, run inside WSL2 (Ubuntu 22.04 or 24.04). The datadir must
sit on a Linux filesystem (`ext4` under `\\wsl$`), not on `/mnt/c` or another DrvFs mount.
MDBX memory maps and file locks are not reliable on the Windows volume.

## 1. WSL2

In an elevated PowerShell:

```
wsl --install -d Ubuntu-24.04
```

Restart if Windows asks, then open the Ubuntu terminal and apply updates (`sudo apt update && sudo apt upgrade`).

## 2. Install the Linux follower binary

Use the same Linux tarball as a native host ([first-node](first-node.md) section 2, or a local
`ci/release.sh` build). Copy it into the WSL filesystem and unpack under `/opt/xone` (or `$HOME/xone`).

Do not run a Windows `.exe` or store the binary only on `C:\`. The process that opens the datadir
must be the Linux one.

## 3. Place the datadir on Linux storage

```
sudo mkdir -p /data/xone/apothem
# or: mkdir -p "$HOME/xone-data/apothem"
```

Confirm the path is not under `/mnt/`:

```
findmnt -T /data/xone/apothem
```

The source should be `ext4` (or another Linux fs) on the WSL virtual disk. If it is `9p`/`drvfs`
(`/mnt/c/...`), move the datadir before the first start.

## 4. Check, configure, start

Same commands as [first-node](first-node.md) sections 3–5, with `--datadir` pointing at the Linux path:

```
xone doctor --datadir /data/xone/apothem
xone checkconfig --datadir /data/xone/apothem --network apothem
xone --datadir /data/xone/apothem --network apothem
```

RPC on `127.0.0.1:8545` is reachable from Windows at `localhost:8545` when the WSL localhost relay
is on (the default).

## 5. What this path does not cover

Native Windows builds and Windows named-pipe IPC are [#538](https://github.com/XDCIndia/xOneRS/issues/538).
This guide does not qualify a validator key stored on the Windows volume.
