# EIP-1459 DNS discovery trees (#1159)

`--discovery.dns` is already in xOneRS (PR #1107, #979). It is opt-in: a node
verifies a signed `enrtree://` URL and dials the listed peers through the usual
netrestrict, trust, capacity and handshake rules. No XDC network publishes a
tree yet, and no URL or key is pinned in a chain spec.

This page is the in-repo half of the publishing side. The tool builds and signs
a tree from a list of `enr:` records. Publishing the TXT records, choosing the
domain, and keeping the signing key are the remaining human steps. Do not
publish, and do not pin a URL or key in a chain spec, until the owner has
approved the domain and the key custody.

## Trust model: why there is no DNSSEC check (#1478)

DNS only carries the tree; it is not trusted. Like geth (`p2p/dnsdisc`) and
EIP-1459, xOneRS does not validate DNSSEC. The `enrtree://` URL pins the
public key: that key signs the root, the root commits to the tree by hash,
and every entry must hash to the name that pointed at it
(`crates/xone-net/src/enrtree.rs`). A spoofed or poisoned DNS answer, or an
unsigned zone, can delay or withhold the tree, or replay an older signed
root (refused once a higher sequence was accepted), but cannot add, change or
remove a peer. Signing the zone with DNSSEC is still good practice for
availability, but it is not part of the client's checks. The pinned key's
custody is what matters.

Lookups go to the `nameserver` entries of `/etc/resolv.conf` in order (at most
three, 1.1.1.1 when there is none). A truncated UDP answer is asked again over
TCP (#1477, #1479).

## Build a tree

1. Collect a node list, one `enr:` record per line. Comments (`#`) and blank
   lines are skipped. A status handshake that keeps only nodes of the intended
   chain is still an operator (or crawler) step; the tool signs the list it is
   given and does not crawl the network.
2. Make a signing key and keep it with the release keys. Do not commit it.

```
cargo run -p xone-net --bin xone-enrtree --quiet -- gen-key tree.key
```

3. Sign the tree. Increase `--seq` every time you republish.

```
cargo run -p xone-net --bin xone-enrtree --quiet -- build \
  --nodes nodes.txt --key tree.key --domain nodes.example.org --seq 1 \
  --out ./dns-records
```

The tool writes `dns-records/url.txt` (the `enrtree://` URL) and
`dns-records/zone.txt` (a BIND-style zone snippet: one TXT at the apex, one TXT
at `<entry>.<domain>` for each tree node). Without `--out`, the zone file is
printed on stdout.

## Publish (human)

Create the TXT records from `zone.txt` at the DNS host for the chosen domain.
TTL 60 is a reasonable starting point; the tool already writes that. After the
records are live, check them with `dig TXT <domain>` and
`dig TXT <entry>.<domain>`.

Point a node at the tree, still opt-in:

```
xone --network apothem --discovery.dns "$(cat dns-records/url.txt)"
```

A second, later step — not done here — is to pin that URL and the public key in
the chain spec or to document them as the project default, once the owner has
approved the domain and the key custody.

## Verify in-repo

`xone-net::enrtree::build_signed_tree` signs with the same encoding
`verify_root` and `walk_tree` check (keccak256 of the root text before ` sig=`,
secp256k1 recoverable, 65-byte base64url signature; child names are the base32
of the first 16 bytes of keccak256 of the entry text). The unit tests build a
tree of 20 leaves plus a link and walk it back to the same ENRs.
