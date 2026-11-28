# Startup failure identifiers

When `xone` stops on a known setup failure, it prints the original message and then a second
line such as:

```
xone: [XONE-E007] a port is already taken or the address is not local; recovery: docs/ops/errors.md#xone-e007
```

Identifiers are stable: they are never renamed or reused. Exit statuses do not change: 2 for an
invalid setting, 1 for other start failures, 3 for a stop timeout, 4 for a full disk and 5 for a
failed critical worker. A message without an identifier is printed as before.

## XONE-E001

**Invalid configuration.** A flag, environment variable or `--config` value is out of range or
used where it does not apply (for example a `--dev.*` option without `--dev`). The message names
the key and the accepted values. Run `xone checkconfig` with the same flags to check a fix
without starting the node.

## XONE-E002

**The datadir is used by another xone.** Another process holds the datadir (or segment tree)
lock. Stop the other node (`systemctl stop xone`, `docker stop …`) or point this one at its own
`--datadir`. Do not delete the `LOCK` file of a running node.

## XONE-E003

**The datadir belongs to another chain.** The datadir was created for a different chain id or
genesis than this start names. Use the `--network`/`--genesis` it was created with
(`xone db stats` shows its marker), or a new `--datadir` for the other chain.

## XONE-E004

**The segment tree does not match the datadir.** `--datadir.ancient` points at another datadir's
segment tree, or at an empty path while this datadir already holds segments. Pass the path of
this datadir's own tree; see [disk-state.md](disk-state.md).

## XONE-E005

**Out of disk space.** The datadir filesystem is below the free-space stop line. Free space or
move the datadir to a larger disk; `xone db usage` shows where the space goes.

## XONE-E006

**Permission denied.** The user running xone cannot read or write a path (datadir, keystore,
config, IPC socket) or the filesystem is read-only. Check ownership with `ls -ld <path>` and run
as the owning user, or `chown` the datadir to the service user.

## XONE-E007

**A port is already taken or the address is not local.** Another process listens on the HTTP,
WS, auth, metrics or p2p port, or the listen address is not on this host. Find the owner with
`ss -ltnup | grep <port>` and stop it, or choose other ports (`--http.port`, `--ws.port`,
`--port`, `--metrics.port`). `127.0.0.1` binds only locally.

## XONE-E008

**A network name or peer address cannot be reached.** A bootnode, static peer or endpoint host
name does not resolve, or the network is down. Check DNS (`getent hosts <name>`) and outbound
connectivity, or use IP addresses.
