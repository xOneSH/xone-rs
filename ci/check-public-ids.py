#!/usr/bin/env python3
"""Public-id gate: the public tree carries no private tracker id, private repository or private commit.

The public tree is published from this repository, but its issue tracker, its pull requests and
its commit history are not. A reference to them means nothing to a public reader, so public text
says what was done in words instead.

Scope, default mode (the normal local gate: public docs and help output):
  - top-level *.md
  - docs/**  (.md, .json, .1, .fish, .bash, completions), without docs/plans/ and docs/prompts/,
    which the public snapshot leaves out; docs/cli/ and docs/config/schema.json are the generated
    help output (`UPDATE_DOCS=1 cargo test -p xone --bin xone -- config_schema flags_doc
    completions_and_manpage command_pages` keeps them equal to `xone --help`)
  - ops/**/*.md
Scope, --full (the snapshot gate, `release-v0.2.11/snapshot.sh`): every regular file of the tree,
  any type, code comments, scripts and config included. `.git` and symlinks are not followed;
  a binary file (a NUL byte in its first 8 KiB, or not UTF-8) is skipped. `--exclude PATH` (repeat)
  leaves out a path relative to --root; the snapshot gate needs none, because snapshot.sh removes
  the unpublished paths before it runs the gate.

Fails on:
  - tracker ids: GAP-, SEC-, PERF-, XSC-, XB-, XA-, TB-, SYNC-, XOR-AUD-, XOR-INT- (any XOR-*) and a number
  - issue or pull request references: `#123`, `issue 123`, `PR 123`, `xOneTS#12` and other `xOne*#n`
  - any reference to a private repository of the project (the XDCIndia or xOneSH owner and a
    repository name starting with `xOne`), in a URL of any form (https, http, clone `.git`,
    `git@github.com:`, `ssh://`) or as a bare `owner/name` slug such as a `gh -R` argument;
    the public `xOneSH/xone-rs` (lower case) is not matched
  - a hex word of 7 to 40 characters that names a commit of this repository's history
    (`git cat-file`, peeled to a commit). Public xone-rs commits are not in this history, so they
    never match. Without a git directory the gate refuses to run instead of skipping the check.

Allowlist (keep it short; each entry says why):
  - upstream issue numbers written with the project name: `geth #n`, `geth-XDC #n`, `XDPoSChain #n`,
    `go-ethereum #n`, `go-ethereum#n`, `Besu #n`, `nethermind #n`,
    `reth #n`, `Nethermind #n`, `erigon #n`, `Lighthouse #n`, `PQAI #n`, `ethereum/<repo>#n`
  - block numbers written `block #n` or `headers #n`, and CSS colours (`color:#555`)
  - docs/ops/first-mint-local.md: the recorded `--dev.seed 'cold598-#598'` command input; the block
    hashes recorded below it come from that seed
  - ci/test-check-commits.sh: `XOR-INT-01` and `Refs #1`, the fixture commit messages of the
    audit-id exemption that ci/check-commits.sh tests
  - files: this script and ci/tests/test_check_public_ids.py, whose fixtures are the patterns
    themselves (synthetic repository names and numbers only)

Usage: check-public-ids.py [--root DIR] [--git-dir DIR] [--full [--exclude PATH]...]
  --root     tree to scan (default: this repository; the snapshot gate passes the archived tree)
  --git-dir  git directory whose history defines private commits (default: the one of --root)
Exit 0: clean. Exit 1: hits, one `path:line: kind: text` per hit. Exit 2: usage or no git history.
"""
import argparse, os, re, subprocess, sys

PREFIX = re.compile(r"(?<![A-Za-z0-9-])(?:GAP|SEC|PERF|XSC|XB|XA|TB|SYNC|XOR-[A-Z]+)-\d{1,5}\b")
UPSTREAM = r"(?<!geth-XDC )(?<!XDPoSChain )(?<!go-ethereum )(?<!nethermind )(?<!headers )(?<!block )(?<!geth )(?<!Besu )(?<!reth )(?<!Nethermind )(?<!erigon )(?<!Lighthouse )(?<!PQAI )"
ISSUE = re.compile(UPSTREAM + r"(?<![&\w/\]:])#\d{1,5}\b(?!-)")
WORDREF = re.compile(r"\b(?:[Ii]ssues?|PRs?|[Pp]ull [Rr]equests?)\s+\d{2,5}\b")
REPOREF = re.compile(r"\bxOne\w*#\d+")
PRIVREPO = re.compile(r"(?<![\w.-])(?:XDCIndia|xOneSH)/xOne[\w.-]*")
HEX = re.compile(r"(?<![\w])[0-9a-f]{7,40}(?![\w])")

ALLOW_TEXT = [  # (path or None for every file, exact text that may carry a hit)
    ("docs/ops/first-mint-local.md", "--dev.seed 'cold598-#598'"),
    ("ci/test-check-commits.sh", "XOR-INT-01"),
    ("ci/test-check-commits.sh", "Refs #1"),
]
ALLOW_FILES = {"ci/check-public-ids.py", "ci/tests/test_check_public_ids.py"}
ALLOW_COMMITS = set()  # empty: no private commit is public
SUFFIXES = (".md", ".json", ".1", ".fish", ".bash", ".zsh")


def public_files(root):
    for name in sorted(os.listdir(root)):
        if name.endswith(".md") and os.path.isfile(os.path.join(root, name)):
            yield name
    for top, want in (("docs", None), ("ops", (".md",))):
        base = os.path.join(root, top)
        for d, dirs, files in os.walk(base):
            rel = os.path.relpath(d, root)
            dirs[:] = sorted(x for x in dirs if os.path.join(rel, x) not in ("docs/plans", "docs/prompts"))
            for f in sorted(files):
                ok = f.endswith(want) if want else (f.endswith(SUFFIXES) or f.startswith("_"))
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
        text = read_text(os.path.join(root, rel))
        if text is None:
            continue
        lines = text.split("\n")
        for n, line in enumerate(lines, 1):
            for path, text in ALLOW_TEXT:
                if path in (None, rel):
                    line = line.replace(text, "")
            for kind, rx in (("tracker id", PREFIX), ("issue ref", ISSUE), ("issue ref", WORDREF),
                             ("private repo ref", REPOREF), ("private repo", PRIVREPO)):
                for m in rx.finditer(line):
                    hits.append((rel, n, kind, m.group(0)))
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
