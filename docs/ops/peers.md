# Peer denylist (`--peers-denylist`)

Refuse named peers at start, and keep that list across a restart.

`--peers-denylist <file>` (alias `--banned-node-ids`) reads one entry per line. A line is an enode URL, a 64-byte node key (128 hex digits, `0x` optional) or a 32-byte geth-XDC `enode.ID` (the keccak of the node key, 64 hex digits). `#` starts a comment. A comma list works in place of a file. More than 4096 entries, or a line that is not one of those, stops the start and names the line.

Each listed node is refused in and out, a static or trusted peer included. `admin_bannedPeers` returns one object per ban:

| field | meaning |
|---|---|
| `id` | hex id: 128 digits for a node key, 64 for an `enode.ID` |
| `source` | `file` when the line came from the file, `flag` when it came from a comma list, `rpc` when it came from `admin_banPeer` |
| `since` | Unix time, in seconds, when this process applied the ban |

## Runtime bans

Without `--peers-denylist.persist`, a ban from `admin_banPeer` is dropped on restart, and `admin_unbanPeer` of a file entry lasts only until the next start.

With `--peers-denylist.persist`, those two calls are written back to the file named by `--peers-denylist`. The file is replaced atomically and its mode is 0600. The next start reads it, so the ban stays. The flag has to name a file: a comma list is refused. The rewrite stores one hex id per line. Comments and enode URLs that were in the file are not kept.

`admin_unbanPeer` takes the same hex id that `admin_bannedPeers` shows, including a 32-byte `enode.ID`.

The flag list is [flags.md](../cli/flags.md).
