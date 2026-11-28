# The asmap file (`--p2p.asmap`)

`--p2p.asmap <file>` loads a Bitcoin Core asmap file. The file maps an IP prefix to the autonomous system (AS) that announces it. With a map loaded:

- `--p2p.inbound-per-prefix` counts ordinary inbound peers per AS, not per /24 or /48 (#2312).
- `--p2p.outbound-per-group` counts the peers this node dials per AS (#2334).
- `admin_peers` shows `network.asn`, and `xone_peers_by_asn` counts peers per AS (#2335, see [monitoring](monitoring.md)).

An address that the map does not cover keeps its /24 or /48 prefix. The map is read once at start.

## Get a published map

The asmap project publishes maps that several people built independently and then verified, at <https://github.com/asmap/asmap-data>.

1. Download `latest_asmap.dat`, or a dated file from the year folders.
2. Check the file against the `SHA256SUMS` of its run under `attestations/<year>/<run epoch>/`. Check the `SHA256SUMS.asc` signatures with the keys in `builder-keys/`.
3. Put the file on the node host, for example `/etc/xone/asmap.dat`, readable by the user that runs the node.

The default file is "filled": an unmapped range next to a mapped one takes that range's AS, which keeps the file small. An `_unfilled.dat` file keeps only the ranges that the source data covers. Either works with xone.

## Build a map yourself

1. Build the text map, one `<prefix> AS<number>` line per range (for example `1.0.0.0/24 AS13335`). Kartograf (<https://github.com/asmap/kartograf>) builds it from RPKI, IRR and RouteViews data.
2. Encode it with the Bitcoin Core tool `contrib/asmap/asmap-tool.py`:

   ```text
   python3 asmap-tool.py encode final_result.txt asmap.dat
   ```

   Add `--fill` to get a filled map (smaller, but you cannot diff it later).
3. To see what changed since the last map, use `python3 asmap-tool.py diff old.dat new.dat`.

## Refresh

Routing changes all the time, so an old map slowly puts peers in the wrong AS. Get a new map about every 6 months, or when asmap-data publishes a new run. A map more than a year old is out of date.

1. Download and check the new file as above.
2. Replace the file. Use a new name and change the flag, or overwrite the file in place.
3. Restart the node. The node reads the map only at start.

## Check that the map loads

At start, the node logs one line with the file, its size and its SHA-256:

```text
p2p: asmap /etc/xone/asmap.dat loaded (<bytes> bytes, sha256 <hex>); inbound peers are capped per autonomous system
```

Compare the hash with the `SHA256SUMS` you checked. A file that is empty, larger than 64 MiB or not an asmap stops the start with `--p2p.asmap: ...`. When the node runs, `admin_peers` should show `network.asn` for most public peers.
