#!/usr/bin/env python3
"""Public-id gate: the public tree carries no private tracker id, private repository or private commit.

The public tree is published from this repository, but its issue tracker, its pull requests and
its commit history are not. A reference to them means nothing to a public reader, so public text
says what was done in words instead.

Scope, default mode (the normal local gate: public docs and help output):
  - top-level *.md
  - docs/**  (.md, .json), without the paths listed in ci/public-snapshot-exclude.txt
    (docs/evm2/, docs/plans/, docs/prompts/, and the agent-text inventory page that quotes them), which the public snapshot leaves out; docs/cli/ and docs/config/schema.json are the generated
    help output (`UPDATE_DOCS=1 cargo test -p xone --bin xone -- config_schema flags_doc
    command_pages` keeps them equal to `xone --help`)
  - ops/**/*.md
Scope, --full (the snapshot gate, `release-v0.2.11/snapshot.sh`): every regular file of the tree,
  any type, code comments, scripts and config included. `.git` and symlinks are not followed;
  a binary file (a NUL byte in its first 8 KiB, or not UTF-8) is skipped. `--exclude PATH` (repeat)
  leaves out a path relative to --root; the snapshot gate needs none, because snapshot.sh removes
  the unpublished paths before it runs the gate.

Fails on:
  - tracker ids: GAP-, SEC-, PERF-, XSC-, XB-, XA-, TB-, SYNC-, XOR-AUD-, XOR-INT- (any XOR-*) and a number
  - issue or pull request references: `#123`, `issue 123`, `PR 123`, `xOneTS#12` and other `xOne*#n`
  - the tracker shorthand `I#123` and `P#123` (an issue or pull request of this project, 3 to 5 digits); a
    qualified upstream reference such as `ethereum/execution-apis#907` is not matched
  - any reference to a private repository of the project (the XDCIndia or xOneSH owner and a
    repository name starting with `xOne`), in a URL of any form (https, http, clone `.git`,
    `git@github.com:`, `ssh://`) or as a bare `owner/name` slug such as a `gh -R` argument;
    the public `xOneSH/xone-rs` (lower case) is not matched
  - a hex word of 7 to 40 characters that names a commit of this repository's history
    (`git cat-file`, peeled to a commit). Public xone-rs commits are not in this history, so they
    never match. Without a git directory the gate refuses to run instead of skipping the check.
  - a file name that is a private reference: a name that is only an issue number (`docs/decisions/5235.md`; a
    zero-padded record number such as `0135-storage-architecture.md` is not one), `issue-12`, `pr-12` or
    `pull-12` in a name, and every pattern above or below when it occurs in the path. Name the file after its topic.
  - an IPv4 literal (a dotted quad of four decimal octets 0 to 255 without leading zeros, set off from other
    word characters and dots, so a longer dotted number such as an OID is not read as an address), unless it is
    in an address block no public host sits at or is a documented exception (see the allowlist)
  - an internal host name: a host under the project's own domain with at least one label before it (the bare
    domain and a mail address on it are not host names), and a short numbered lab host token (the three-letter
    chain prefix, a zero and one or two digits, as a whole word). A long hex string that starts the same way
    is an account address, not a host, and is not matched. A mail address on a sub-domain (a plain local part,
    no colon, and no port after the host) is not a host name either.

Allowlist (keep it short; each entry says why):
  - upstream issue numbers written with the project name: `geth #n`, `geth-XDC #n`, `XDPoSChain #n`,
    `go-ethereum #n`, `go-ethereum#n`, `Besu #n`, `nethermind #n`,
    `reth #n`, `Nethermind #n`, `erigon #n`, `Lighthouse #n`, `PQAI #n`, `ethereum/<repo>#n`
  - block numbers written `block #n` or `headers #n`, and CSS colours (`color:#555`)
  - docs/ops/first-mint-local.md: the recorded `--dev.seed 'cold598-#598'` command input; the block
    hashes recorded below it come from that seed
  - upstream pull request numbers of other public projects, each keyed by file and exact text:
    docs/pq/hybrid-kem.md `bnb-chain/BEPs PR 708`; docs/pq/precompile-lab.md `(PR 736, merged` (bnb-chain/BEPs),
    `ethereum/EIPs PR 12812` and `Bor PR 2516` (0xPolygon/bor). These are citations of public sources that
    the reader can open, not references to this project's tracker
  - ci/test-check-commits.sh: `XOR-INT-01` and `Refs #1`, the fixture commit messages of the
    audit-id exemption that ci/check-commits.sh tests
  - files: this script and ci/tests/test_check_public_ids.py, whose fixtures are the patterns
    themselves (synthetic repository names and numbers only)
  - IPv4 literals: the IANA special-purpose blocks (loopback, 0.0.0.0/8, the broadcast address, private 10/8,
    172.16/12 and 192.168/16, link-local 169.254/16, shared 100.64/10, 192.0.0.0/24, benchmarking 198.18/15,
    the documentation ranges 192.0.2/24, 198.51.100/24 and 203.0.113/24, multicast 224/4, reserved 240/4): no
    public host sits there. Also two public DNS resolvers (1.1.1.1, 8.8.8.8) and the placeholder block 1.2.3.0/24,
    which tests and examples use, and the values of IP_ALLOW_FILE keyed by file and exact text (test prefixes of
    the ASN-map tests, a /24 next to the documentation range, a BSI section number written as a dotted quad).
    The published bootnode lists (BOOTNODE_LISTS) may carry an address only as the host of an enode URL (a
    bootnode must name its address); a mention in a comment of those files is a hit. Lock files are not scanned
    for IPv4 literals (third-party version numbers and hashes); host names are still checked there.
  - host names: the public network services that the shipped defaults and docs name, and one API group name
    (HOST_ALLOW, each with its reason). Any other host under the project domain is a hit.

Usage: check-public-ids.py [--root DIR] [--git-dir DIR] [--full [--exclude PATH]...]
  --root     tree to scan (default: this repository; the snapshot gate passes the archived tree)
  --git-dir  git directory whose history defines private commits (default: the one of --root)
Exit 0: clean. Exit 1: hits, one `path:line: kind: text` per hit. Exit 2: usage or no git history.
"""
import argparse, fnmatch, ipaddress, os, re, subprocess, sys

PREFIX = re.compile(r"(?<![A-Za-z0-9-])(?:GAP|SEC|PERF|XSC|XB|XA|TB|SYNC|XOR-[A-Z]+)-\d{1,5}\b")
UPSTREAM = r"(?<!geth-XDC )(?<!XDPoSChain )(?<!go-ethereum )(?<!nethermind )(?<!headers )(?<!block )(?<!geth )(?<!Besu )(?<!reth )(?<!Nethermind )(?<!erigon )(?<!Lighthouse )(?<!PQAI )"
ISSUE = re.compile(UPSTREAM + r"(?<![&\w/\]:])#\d{1,5}\b(?!-)")
WORDREF = re.compile(r"\b(?:[Ii]ssues?|PRs?|[Pp]ull [Rr]equests?)\s+\d{2,5}\b")
REPOREF = re.compile(r"\bxOne\w*#\d+")
SHORTREF = re.compile(r"(?<![\w/#.-])[IP]#\d{3,5}\b")
PRIVREPO = re.compile(r"(?<![\w.-])(?:XDCIndia|xOneSH)/xOne[\w.-]*")
HEX = re.compile(r"(?<![\w])[0-9a-f]{7,40}(?![\w])")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4 = re.compile(r"(?<![\w.])(?:" + _OCTET + r"\.){3}" + _OCTET + r"(?!\w)(?!\.\d)")
# a host under the project domain (a label before it), or a short numbered lab host token
INTERNAL_HOST = re.compile(r"(?<![\w.])(?:[A-Za-z0-9-]+\.)+xdcindia\.com(?![\w-])|(?<!\w)xdc0\d{1,2}(?![A-Za-z0-9_])", re.I)
MAIL_LOCAL = re.compile(r"(?:^|[\s<(\[=,;\x22\x27])[\w.+-]+@$")  # a plain local part, not user:secret@host
ENODE_AT = re.compile(r"enode://[0-9a-fA-F]{128}@$")

ALLOW_TEXT = [  # (path or None for every file, exact text that may carry a hit)
    ("docs/ops/first-mint-local.md", "--dev.seed 'cold598-#598'"),
    # upstream pull requests of other public projects, cited as sources (see the header)
    ("docs/pq/hybrid-kem.md", "bnb-chain/BEPs PR 708"),
    ("docs/pq/precompile-lab.md", "(PR 736, merged"),
    ("docs/pq/precompile-lab.md", "ethereum/EIPs PR 12812"),
    ("docs/pq/precompile-lab.md", "Bor PR 2516"),
    ("ci/test-check-commits.sh", "XOR-INT-01"),
    ("ci/test-check-commits.sh", "Refs #1"),
]
# IPv4 blocks that name no public host, and a few values tests and examples use (see the header)
IP_OK_NETS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "0.0.0.0/8", "255.255.255.255/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "1.1.1.1/32", "8.8.8.8/32", "1.2.3.0/24")]
# path: exact address texts that may appear in that file only, each a made-up value or not an address
IP_ALLOW_FILE = {
    "ci/test-packaging.sh": {"6.7.8.9"},  # placeholder in a launcher test
    "crates/xone-builder/tests/pq_tx_pool.rs": {"203.0.114.7"},  # a /24 next to the documentation range, on purpose
    "crates/xone-net/src/peers/trusted.rs": {"1.0.0.0", "128.0.0.0", "45.6.7.8", "50.0.0.1"},  # ASN-map test prefixes
    "crates/xone-net/src/discv4.rs": {"100.128.0.1"},  # the first address above the shared 100.64/10 block, a boundary case
    "crates/xone-node/tests/p2p_asmap.rs": {"1.0.0.0", "128.0.0.0"},  # ASN-map test prefixes
    "docs/ops/asmap.md": {"1.0.0.0"},  # the ASN-map file format example
    "docs/pq/standards.md": {"5.3.4.1"},  # a section number of a BSI guideline
}
# published bootnode lists: an address may be the host of an enode URL there, and nowhere else in those files
BOOTNODE_LISTS = ("ops/bootnodes/*.txt", "crates/xone-node/src/bootnodes/*/*.txt")
LOCKFILES = {"Cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "poetry.lock"}
# (path or None for every file, host, reason): public network services and one API group name
HOST_ALLOW = [
    (None, "stats.xdcindia.com", "the public network stats service: the default of the ethstats flag and of ops/run-xone.sh"),
    (None, "skynet.xdcindia.com", "the public network monitor that the follow guides link to"),
    ("ops/integrations/stereum/xone-follower.yaml", "xone.xdcindia.com", "an apiVersion group name, not a host that is dialled"),
]
ALLOW_FILES = {"ci/check-public-ids.py", "ci/tests/test_check_public_ids.py"}
ALLOW_COMMITS = set()  # empty: no private commit is public
SUFFIXES = (".md", ".json", ".1", ".fish", ".bash", ".zsh")
BARE_NUMBER_NAME = re.compile(r"[1-9]\d{0,4}")  # the stem of a file named only with an issue number
NAME_ISSUE = re.compile(r"(?i)(?<![a-z0-9])(?:issue|pr|pull)[-_]\d{1,5}(?![0-9])")


def name_hits(rel):
    """Private references in a file name (the path): the content patterns, and a name that is only an issue number."""
    for kind, rx in (("tracker id", PREFIX), ("issue ref", ISSUE), ("issue ref", WORDREF), ("issue ref", SHORTREF),
                     ("private repo ref", REPOREF), ("private repo", PRIVREPO), ("issue ref", NAME_ISSUE)):
        for m in rx.finditer(rel):
            yield kind, m.group(0)
    for m in INTERNAL_HOST.finditer(rel):
        yield "internal host name", m.group(0)
    if BARE_NUMBER_NAME.fullmatch(os.path.basename(rel).split(".")[0]):
        yield "issue ref", os.path.basename(rel)


def ipv4_hits(rel, line):
    """IPv4 literals of a line that no allowance covers (see the header)."""
    if os.path.basename(rel) in LOCKFILES:
        return
    for m in IPV4.finditer(line):
        txt = m.group(0)
        if any(ipaddress.IPv4Address(txt) in net for net in IP_OK_NETS) or txt in IP_ALLOW_FILE.get(rel, ()):
            continue
        if any(fnmatch.fnmatchcase(rel, g) for g in BOOTNODE_LISTS) and ENODE_AT.search(line[:m.start()]):
            continue
        yield txt


def host_hits(rel, line):
    """Internal host names of a line that no allowance covers (see the header)."""
    for m in INTERNAL_HOST.finditer(line):
        txt = m.group(0)
        before, after = line[:m.start()], line[m.end():]
        if before.endswith("@") and MAIL_LOCAL.search(before) and not re.match(r":\d", after):
            continue  # a mail address on a sub-domain, not a host that is dialled
        if any(p in (None, rel) and txt.lstrip("-").lower() == h for p, h, _ in HOST_ALLOW):
            continue
        yield txt


def snapshot_excluded(root):
    """Paths the public snapshot leaves out, from ci/public-snapshot-exclude.txt (one per line, # comments).
    A tree without that file (an archived or partial tree) leaves nothing out."""
    path = os.path.join(root, "ci", "public-snapshot-exclude.txt")
    if not os.path.isfile(path):
        return set()
    with open(path) as fh:
        return {l.split("#")[0].strip().rstrip("/") for l in fh if l.split("#")[0].strip()}


def public_files(root):
    skip = snapshot_excluded(root)
    for name in sorted(os.listdir(root)):
        if name.endswith(".md") and os.path.isfile(os.path.join(root, name)):
            yield name
    for top, want in (("docs", None), ("ops", (".md",))):
        base = os.path.join(root, top)
        for d, dirs, files in os.walk(base):
            rel = os.path.relpath(d, root)
            dirs[:] = sorted(x for x in dirs if os.path.join(rel, x) not in skip)
            for f in sorted(files):
                ok = f.endswith(want) if want else (f.endswith(SUFFIXES) or f.startswith("_"))
                if os.path.join(rel, f) in skip:  # a single file the snapshot leaves out
                    continue
                if ok and not os.path.islink(os.path.join(d, f)):
                    yield os.path.join(rel, f)


def all_files(root, exclude=()):
    """Full-tree mode: every regular file under root, any type; binary files are skipped by the caller."""
    for d, dirs, files in os.walk(root):
        rel = os.path.relpath(d, root)
        rel = "" if rel == "." else rel
        dirs[:] = sorted(x for x in dirs if x != ".git" and not os.path.islink(os.path.join(d, x))
                         and os.path.join(rel, x) not in exclude)
        for f in sorted(files):
            p = os.path.join(rel, f)
            if p not in exclude and not os.path.islink(os.path.join(d, f)):
                yield p


def read_text(path):
    """Text of a file, or None for a binary one (a NUL byte, or not UTF-8)."""
    with open(path, "rb") as fh:
        data = fh.read()
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def private_commits(git_dir, tokens):
    if not tokens:
        return set()
    toks = sorted(tokens)
    out = subprocess.run(["git", "--git-dir", git_dir, "cat-file", "--batch-check"],
                         input="".join(t + "^{commit}\n" for t in toks), capture_output=True, text=True,
                         check=True).stdout.splitlines()
    return {t for t, o in zip(toks, out) if not o.endswith(("missing", "ambiguous"))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    ap.add_argument("--git-dir")
    ap.add_argument("--full", action="store_true", help="scan every file of the tree, any type")
    ap.add_argument("--exclude", action="append", default=[], help="with --full: path to leave out (repeat)")
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    git_dir = a.git_dir
    if not git_dir:
        r = subprocess.run(["git", "-C", root, "rev-parse", "--absolute-git-dir"], capture_output=True, text=True)
        git_dir = r.stdout.strip() if r.returncode == 0 else None
    if not git_dir or subprocess.run(["git", "--git-dir", git_dir, "rev-parse", "-q", "--verify", "HEAD^{commit}"],
                                     capture_output=True).returncode != 0:
        print("check-public-ids: no git history to tell private commits; pass --git-dir", file=sys.stderr)
        return 2
    hits, hexes = [], []
    files = all_files(root, {e.rstrip("/") for e in a.exclude}) if a.full else public_files(root)
    for rel in files:
        if rel in ALLOW_FILES:
            continue
        hits += [(rel, 0, "file name: " + kind, txt) for kind, txt in name_hits(rel)]
        text = read_text(os.path.join(root, rel))
        if text is None:
            continue
        lines = text.split("\n")
        for n, line in enumerate(lines, 1):
            for path, text in ALLOW_TEXT:
                if path in (None, rel):
                    line = line.replace(text, "")
            for kind, rx in (("tracker id", PREFIX), ("issue ref", ISSUE), ("issue ref", WORDREF),
                             ("issue ref", SHORTREF), ("private repo ref", REPOREF), ("private repo", PRIVREPO)):
                for m in rx.finditer(line):
                    hits.append((rel, n, kind, m.group(0)))
            hits += [(rel, n, "ipv4 literal", t) for t in ipv4_hits(rel, line)]
            hits += [(rel, n, "internal host name", t) for t in host_hits(rel, line)]
            for m in HEX.finditer(line):
                t = m.group(0)
                if re.search("[a-f]", t) and re.search("[0-9]", t) and t not in ALLOW_COMMITS:
                    hexes.append((rel, n, t))
    priv = private_commits(git_dir, {t for _, _, t in hexes})
    hits += [(rel, n, "private commit", t) for rel, n, t in hexes if t in priv]
    for rel, n, kind, text in sorted(hits):
        print(f"{rel}:{n}: {kind}: {text}")
    if hits:
        print(f"check-public-ids: {len(hits)} hit(s); describe the work in words instead "
              "(allowlist: ci/check-public-ids.py header)", file=sys.stderr)
        return 1
    print("check-public-ids: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
