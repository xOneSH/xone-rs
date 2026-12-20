# Install a follower on a clean VM

Target: Ubuntu 24.04 (the release is built there), x86_64, root access, outbound TCP 30303 and UDP 30303,
50 GB free in `/data`. A follower only: no key, no keystore, no `--mine`. Plan: 15 minutes or less.
Time each step and write it in the table at the end. The 15-minute dry run by someone who did not write
this page is still to do.

Set the version once: `V=0.1.0` (the tag without `v`).

| # | Step | Command | Target |
|---|---|---|---|
| 1 | Get the artifacts | `curl -fLO` the release files: `xone-$V-linux-x86_64.tar.gz`, `xone-$V.provenance.json`, `xone-$V.cdx.json`, `SHA256SUMS`, and `SHA256SUMS.minisig` | 2 min |
| 2 | Confirm `minisign` is on PATH and take the pinned primary public key from the tree (key id is in the file's untrusted comment and in the release notes) | `keys/xone-release.minisign.pub` | 1 min |
| 3 | Verify | `minisign -Vm SHA256SUMS -p keys/xone-release.minisign.pub && sha256sum -c SHA256SUMS` — both must say good; stop on anything else. v0.2.11 to v0.2.13, and any release signed by the first key alone, verify with the first key: use `-p keys/xone-release-2026-v1.minisign.pub` for those (key rotation, `docs/ops/release.md`). A release without `SHA256SUMS.minisig` is unsigned and cannot pass this step. If `minisign` is missing, install it and retry; do not skip this step | 1 min |
| 4 | Install | `tar -xzf xone-$V-linux-x86_64.tar.gz && install -d /opt/xone && cp -r xone-$V-linux-x86_64/. /opt/xone/` | 1 min |
| 5 | Check the stamp | `/opt/xone/xone --version` must read `xOne/v$V-<commit8>-<DDMMYYYY>/linux-x86_64/rustc1.100.1`, with no `unknown` and no `-dirty` | 30 s |
| 6 | User and data | `useradd --system --home-dir /data/xone --shell /usr/sbin/nologin xone && install -d -o xone -g xone -m 0700 /data/xone` | 1 min |
| 7 | Unit | `install -m644 /opt/xone/xone@.service /etc/systemd/system/ && systemctl daemon-reload` | 30 s |
| 8 | Env file | `install -d -m750 /etc/xone && install -m600 /dev/null /etc/xone/apothem.env`, then put `DATADIR=/data/xone/apothem` and `ETHSTATS_SECRET=<from the fleet secret store>` in it | 2 min |
| 9 | Start | `systemctl enable --now xone@apothem` | 30 s |
| 10 | Prove | `journalctl -u xone@apothem -n 50` shows `following from` and `connected`; `curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}' 127.0.0.1:8545` returns the same stamp as step 5; `eth_blockNumber` rises | 3 min |

`NETWORK` is the instance name (`xone@<net>`): `apothem`, `xdcmainnet`, `xdcdevnet` or `net2040`.
Bootnodes come from `/opt/xone/bootnodes/<net>.txt`; set `BOOTNODES=enode://...,enode://...` in the env
file to replace them. `net2040` (chain 2040) needs `GENESIS=/path/net2040-genesis.json` and a `BOOTNODES`
line, and xone refuses chain id 2040 until its chain spec has a net2040 entry (`NoSpec(2040)`; see
`docs/ops/release-rehearsal.md`). Without `ETHSTATS_SECRET` the node runs but is invisible on
stats.xdcindia.com. The RPC listens on loopback only unless the env file says otherwise
(`EXTRA_ARGS=--http.addr ...`); do not open 8545 or 8551 to the internet.

Existing `/etc/xone/*.env` files from xOneGo hosts work unchanged: the variable names are the same.

## One command (verified, switchable)

Steps 2 to 5 and the swap in one script, `ops/xone-install.sh` (tested by `ci/test-xone-install.sh`). Put the
release files in one directory, have `minisign` and the pinned primary key (step 2), then:

```bash
ops/xone-install.sh install --from ./release --version $V   # verify, check the stamp, install, switch
ops/xone-install.sh list                                    # exact binary hashes, * marks the active one
ops/xone-install.sh use 0.1.0 --format-unchanged            # atomic switch; a rollback needs --format-unchanged or --backup DIR
```

Versions live in `/opt/xone-versions/versions/<V>` (`XONE_ROOT`); `/opt/xone` (`XONE_LINK`) is a symlink to the
active one, so the unit paths stay the same. A bad signature, a wrong checksum or a stamp that differs from the
version stops the script before any change; an interrupted run leaves the previous link and no half copy. If another
`xone` is earlier on `PATH` the script says so and prints `export PATH=...; hash -r`. An existing real `/opt/xone`
directory is never replaced: move it first. The script does not stop or start a unit and does not touch a datadir.

## From a package (.deb or .rpm)

The release also carries `xone_$V_amd64.deb` and `xone-$V.x86_64.rpm` (arm64 too), listed in `SHA256SUMS`: verify
them as in steps 2-3, then `sudo apt install ./xone_${V}_amd64.deb` (or `sudo dnf install ./xone-$V.x86_64.rpm`).
The package puts `/usr/bin/xone`, `/usr/lib/xone/run-xone.sh`, `/usr/lib/systemd/system/xone@.service`,
`/usr/share/xone/bootnodes/` in place and creates the `xone` user, `/var/lib/xone` and `/etc/xone`. It never starts
a node and never touches `/etc/xone/*.env` or the datadir. Then:

```bash
sudo install -m600 /usr/share/xone/apothem.env.example /etc/xone/apothem.env   # edit DATADIR and ETHSTATS_SECRET
sudo systemctl enable --now xone@apothem
```

The release script also writes `repo/apt` (signed `Release`, `InRelease`) and `repo/yum`; the owner decides the
host (release assets or a static site). The package install paths replace the `/opt/xone` paths above.

## Stop, start, remove

`systemctl stop xone@apothem` is a bounded stop (SIGTERM, 5 s in the node, SIGKILL after 15 s). `start`
resumes at the same head. The unit is a normal unit, so `stop` does not delete it (the xOneGo
transient-unit problem). `systemctl disable --now xone@apothem` and `rm -r /data/xone/apothem` remove a node.

## Docker

`make release XONE_RELEASE_KEY=...` then `make docker` makes `xone:$V` from the verified tarball. Run:
`docker run -d --name xone-apothem -e NETWORK=apothem --env-file /etc/xone/apothem.env -v xone-apothem:/data -p 30303:30303 -p 30303:30303/udp xone:$V`.
The image runs as uid 10001 and has `/data` as its datadir.
To use a host directory instead of a named volume (`-v /srv/xone/apothem:/data`), prepare its
ownership first with `ops/prepare-datadir.sh /srv/xone/apothem` (a preview: what it would
change), then the same with `--apply`. It changes only that directory tree, refuses system
paths, a datadir a running xone holds and a non-empty non-xone directory, and with `--rootless`
maps uid 10001 through your `/etc/subuid` range (`podman unshare chown` when podman is
installed).

## Timing record

| Step | Minutes | Who | Date |
|---|---|---|---|
| (not yet timed by a second person) | | | |

## Leftover staging after an interruption

A killed `xone-install.sh` can leave `<root>/.incoming.*` or `<link>.new.<pid>`, and a killed
`xone snapshot verify` can leave `snapshot-verify-<pid>.part`. `ops/xone-staging.sh [--root R]
[--link L] [--datadir D]` lists them with sizes and changes nothing; `--clean` removes the stale
ones. Items younger than `--min-age` (60 min), with a running owner pid or open by a process are
kept, and `snapshot.part` is always kept because the next import resumes from it. Only these names
are ever candidates: chain files, keys and installed versions are never touched.

## Choosing the datadir disk

`ops/xone-storage.sh plan /srv/xone/apothem` shows the filesystem, mount point, device, UUID and
capacity, says whether the mount is in `/etc/fstab` (back after a reboot) and prints the fstab
line to add. It exits 1 when the path is on the root filesystem or on tmpfs. It never formats,
mounts or writes. `ops/xone-storage.sh guard apothem /srv/xone/apothem --apply` then installs a
systemd drop-in (`RequiresMountsFor` plus an `ExecStartPre` mountpoint check), so `xone@apothem`
refuses to start while the disk is missing instead of writing to the root disk. Without
`--apply` it shows the drop-in only. Existing disk contents are never touched.

## Uninstall, keeping data and keys

`ops/xone-uninstall.sh` prints what it would remove (xone@ units to stop and disable, the
`10-storage.conf` drop-ins of `xone-storage.sh`, the `xone-install.sh` versions and the
`/opt/xone` link) and what it keeps (`/etc/xone/*.env`, every datadir with its chain, keys and
safety record). `--apply` does it; rerunning after an interruption finishes the job. Other
services and your own drop-ins are never touched; a .deb/.rpm install is left to `apt remove` /
`dnf remove`. Deleting chain data is a separate step (`ops/xone-resync.sh`, then `rm` by hand).

## Is Docker ready?

`ops/xone-runtime-check.sh` checks the docker client (20.10 or newer), the `docker compose` v2
plugin, daemon/socket access for your user, a docker-group membership that needs a new login, and
conflicting packages (docker.io with docker-ce, podman-docker). It prints the install command for
your distro and changes nothing; `--install` (as root) runs exactly that command. It never adds
you to the docker group (root-equivalent); it prints the command instead.

## Adopting a hand-made installation

`ops/xone-adopt.sh /data/xone/apothem --instance apothem` lists what already exists (chain
marker, node identity, xone processes on the datadir with their ports, env files in `/etc/xone`
and systemd units naming the datadir) and the plan. `--apply` writes only
`/etc/xone/instances/apothem.json` (version 1). The datadir is not touched and no process is
started or stopped. Refused: a datadir claimed by two env files or units, an env file of another
instance name, or a name or datadir already recorded differently.

## Unattended installs from an answer file

`ops/xone-answers.py check answers.json` validates a version-1 answer file (instance, network,
datadir required; preset, nodename, syncmode, maxpeers, ports and file references optional) and
exits 1 with every problem listed, without prompting. `render` prints the plan, the
`/etc/xone/<instance>.env` content and, when `ethstats_secret_file` is given, a systemd drop-in
that reads the secret from that file. It writes nothing, and identical answers give identical
output. Inline secrets are refused; secrets are file references only.
