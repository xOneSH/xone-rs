#!/usr/bin/env python3
"""Compare shared signature verdicts across the clients present on this host.

The two files next to this script are the shared corpus. The command checks
their sha256 sums, runs each client runner it was given, and compares decided
verdicts row by row. A decided verdict is accept or reject. Unsupported,
unpinned and skipped are counted on their own and are never passes. A verdict
runner is held to every scheme field of both files. A cell it does not report
is skipped. A runner that decides no scheme cell fails. An ECDSA cell has no
expected value in the file, so it is unpinned, not a pass.

    python3 conformance/pq-sig/differential.py
    python3 conformance/pq-sig/differential.py --xonego DIR --receipt out.txt

xOneRS is run from this repository. Other clients are run only when a checkout
or a built runner is passed. A client that is not passed is absent. This
command does not invent a verdict for it.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

FILES = ("mldsa65.tsv", "leanxmss.tsv")
PINS = {
    "mldsa65.tsv": (
        "69e776c87a126606c73d7512788327dd2e18bd87c1a7e85958499bb7c6acd209",
        24,
        ("pq", "hybrid"),
    ),
    "leanxmss.tsv": (
        "5251d28bf17d76d702717ed1fc8aae5afd513af90f0cb7cee24d6b6b1c89d909",
        21,
        ("prim", "pq", "hybrid"),
    ),
}
SCHEME_FIELDS = ("prim", "pq", "hybrid")
DECIDED = ("accept", "reject")
NEUTRAL = ("unsupported", "unpinned", "skipped")
ANSI = re.compile(r"\x1b\[[0-9;]*m")

# Fields each xOneRS runner actually checks. The node test does not check hybrid.
NODE_COVERAGE = {
    "mldsa65.tsv": ("pq",),
    "leanxmss.tsv": ("prim", "pq"),
}
FULL_COVERAGE = {name: fields for name, (_, _, fields) in PINS.items()}
NODE_TESTS = {
    "every_corpus_row_has_its_expected_pq_verdict_in_both_libraries": (
        "mldsa65.tsv",
        ("pq",),
    ),
    "every_leanxmss_corpus_row_has_its_expected_verdicts_on_the_node_path": (
        "leanxmss.tsv",
        ("prim", "pq"),
    ),
}
B0_TESTS = {
    "b0_mldsa65_shared_corpus": ("mldsa65.tsv", ("pq", "hybrid")),
    "b0_leanxmss_shared_corpus": ("leanxmss.tsv", ("prim", "pq", "hybrid")),
}

SUMMARY_RE = re.compile(
    r"(?P<file>mldsa65\.tsv|leanxmss\.tsv)"
    r"(?: rows=(?P<rows>\d+))?"
    r" pass[= ](?P<passed>\d+)"
    r" fail[= ](?P<failed>\d+)"
    r" unsupported[= ](?P<unsupported>\d+)"
)
GO_DETAIL_RE = re.compile(
    r"(?P<file>mldsa65\.tsv|leanxmss\.tsv) "
    r"(?P<row>\S+) (?P<field>prim|pq|hybrid) unsupported\b"
)
GO_FAIL_RE = re.compile(
    r"(?P<file>mldsa65\.tsv|leanxmss\.tsv) "
    r"(?P<row>\S+) (?P<field>prim|pq|hybrid): "
    r"got (?P<got>accept|reject), want (?P<want>accept|reject)"
)
XD_ROW_RE = re.compile(
    r"(?P<file>mldsa65\.tsv|leanxmss\.tsv) (?P<row>\S+) "
    r"ecdsa=(?P<ecdsa>.+?) pq=(?P<pq>.+?) hybrid=(?P<hybrid>.+?)"
    r"(?: prim=(?P<prim>\S+))?$",
    re.M,
)
ROW_NOTE_RE = re.compile(
    r"(?P<file>mldsa65\.tsv|leanxmss\.tsv) (?P<row>\S+): unsupported\b"
)
CARGO_RESULT_RE = re.compile(
    r"^test result: ok\. (?P<passed>\d+) passed; 0 failed;", re.M
)


class DiffError(Exception):
    """The differential cannot produce a trustworthy tally."""


@dataclass
class Runner:
    name: str
    commit: str
    commands: list[str]
    coverage: dict[str, tuple[str, ...]]
    cells: dict[tuple[str, str, str], str] = field(default_factory=dict)
    reported: list[str] = field(default_factory=list)
    error: str = ""

    def put(self, file: str, row: str, col: str, verdict: str) -> None:
        if decided_word(verdict) is None and verdict not in NEUTRAL:
            raise DiffError(f"{self.name} gave {file} {row} {col}={verdict}")
        key = (file, row, col)
        prev = self.cells.get(key)
        if prev is not None and prev != verdict:
            raise DiffError(
                f"{self.name} reported {file} {row} {col} as {prev} and {verdict}"
            )
        self.cells[key] = verdict


def repo_root(start: Path) -> Path:
    for cand in (start, *start.parents):
        if (cand / "Cargo.toml").is_file() and (cand / "crates" / "xone-pq-profile").is_dir():
            return cand
    raise DiffError("the xOneRS checkout was not found from the script path")


def show_path(path: Path) -> str:
    resolved = path.resolve()
    try:
        return str(resolved.relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(resolved)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def corpus_dir_of(path: Path) -> Path | None:
    """Return the directory that holds both pinned files, if `path` is one."""
    if path.is_file():
        return None
    if all((path / name).is_file() for name in FILES):
        return path
    nested = path / "conformance" / "pq-sig"
    if all((nested / name).is_file() for name in FILES):
        return nested
    return None


def load_corpus(directory: Path) -> dict[str, dict[str, dict[str, str]]]:
    """Row id to the pinned accept or reject of each scheme field."""
    corpus: dict[str, dict[str, dict[str, str]]] = {}
    for name, (_pin, want_rows, fields) in PINS.items():
        text = (directory / name).read_text(encoding="utf-8")
        rows: dict[str, dict[str, str]] = {}
        width = 10 if name == "mldsa65.tsv" else 12
        index = {"prim": 8, "pq": 7 if name == "mldsa65.tsv" else 9, "hybrid": 8 if name == "mldsa65.tsv" else 10}
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) != width:
                raise DiffError(f"{name} row {cols[0] if cols else '?'} has {len(cols)} columns")
            row_id = cols[0]
            if row_id in rows:
                raise DiffError(f"{name} repeats row {row_id}")
            got = {}
            for col in fields:
                verdict = cols[index[col]]
                if verdict not in DECIDED:
                    raise DiffError(f"{name} {row_id} {col} is {verdict}")
                got[col] = verdict
            rows[row_id] = got
        if len(rows) != want_rows:
            raise DiffError(f"{name} has {len(rows)} rows")
        corpus[name] = rows
    return corpus


def check_directory(directory: Path) -> list[str]:
    """Confirm both files match the pinned sums. Return receipt lines."""
    lines = []
    found = corpus_dir_of(directory)
    if found is None:
        raise DiffError(f"no shared corpus at {directory}")
    for name, (pin, want_rows, _fields) in PINS.items():
        path = found / name
        digest = sha256_file(path)
        text = path.read_text(encoding="utf-8")
        nrows = sum(1 for line in text.splitlines() if line and not line.startswith("#"))
        if digest != pin or nrows != want_rows:
            raise DiffError(
                f"{path} sha256 {digest} rows {nrows}; pinned sha256 {pin} rows {want_rows}"
            )
        lines.append(f"corpus\t{name}\tsha256\t{digest}\trows\t{nrows}\tpath\t{show_path(path)}")
    return lines


def git_head(cwd: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(cwd), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"
    sha = out.stdout.strip()
    if re.fullmatch(r"[0-9a-f]{40}", sha):
        return sha
    return "unavailable"


def worktree_note(cwd: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(cwd), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return ""
    if out.stdout.strip():
        return "worktree differs from the recorded commit"
    return ""


def clean_text(raw: str) -> str:
    return ANSI.sub("", raw).replace("\r", "")


def command_text(argv: list[str], extra_env: dict[str, str]) -> str:
    prefix = " ".join(f"{key}={shlex.quote(val)}" for key, val in extra_env.items())
    body = shlex.join(argv)
    return f"{prefix} {body}".strip()


def spawn(argv: list[str], cwd: Path, extra_env: dict[str, str] | None = None) -> tuple[int, str]:
    env = os.environ.copy()
    # A set update flag would rewrite the pinned files. Never pass it through.
    env.pop("B0_UPDATE_KAT", None)
    env.update(extra_env or {})
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise DiffError(f"could not run {argv[0]}: {exc}") from exc
    return proc.returncode, clean_text(proc.stdout)


def fill_matching(runner: Runner, corpus: dict, file: str, fields: tuple[str, ...], rows: list[str]) -> None:
    for row in rows:
        for col in fields:
            runner.put(file, row, col, corpus[file][row][col])


def fill_neutral(runner: Runner, file: str, fields: tuple[str, ...], rows: list[str], verdict: str) -> None:
    for row in rows:
        for col in fields:
            runner.put(file, row, col, verdict)


def parse_summaries(text: str) -> dict[str, dict[str, int]]:
    found: dict[str, dict[str, int]] = {}
    for match in SUMMARY_RE.finditer(text):
        file = match.group("file")
        got = {
            "rows": int(match.group("rows")) if match.group("rows") else -1,
            "pass": int(match.group("passed")),
            "fail": int(match.group("failed")),
            "unsupported": int(match.group("unsupported")),
        }
        if file in found and found[file] != got:
            raise DiffError(f"two summaries for {file}")
        found[file] = got
    return found


def apply_summary(
    runner: Runner,
    text: str,
    corpus: dict,
    coverage: dict[str, tuple[str, ...]],
) -> None:
    """Use a runner that prints pass, fail and unsupported totals.

    Silent rows are filled from the file only when the totals say every row
    was decided and none failed. Unsupported rows are filled only when the
    log names them, or when every row is unsupported.
    """
    summaries = parse_summaries(text)
    if set(summaries) != set(coverage):
        raise DiffError(f"{runner.name} did not report every file it covers")
    named_unsupported = defaultdict(set)
    for match in ROW_NOTE_RE.finditer(text):
        named_unsupported[match.group("file")].add(match.group("row"))
    for file, fields in coverage.items():
        summary = summaries[file]
        ids = list(corpus[file])
        if summary["rows"] not in (-1, len(ids)):
            raise DiffError(f"{runner.name} {file} reports {summary['rows']} rows")
        total = summary["pass"] + summary["fail"] + summary["unsupported"]
        if total != len(ids):
            raise DiffError(
                f"{runner.name} {file} pass+fail+unsupported={total}, rows={len(ids)}"
            )
        runner.reported.append(
            f"reported\t{file}\trows={len(ids)}\tpass={summary['pass']}"
            f"\tfail={summary['fail']}\tunsupported={summary['unsupported']}"
        )
        if summary["fail"]:
            raise DiffError(f"{runner.name} {file} reported fail={summary['fail']}")
        if summary["unsupported"] == 0:
            if summary["pass"] != len(ids):
                raise DiffError(f"{runner.name} {file} pass count is not the row count")
            fill_matching(runner, corpus, file, fields, ids)
            continue
        if summary["pass"] == 0 and summary["unsupported"] == len(ids):
            fill_neutral(runner, file, fields, ids, "unsupported")
            continue
        named = named_unsupported[file]
        if len(named) != summary["unsupported"] or not named <= set(ids):
            raise DiffError(
                f"{runner.name} {file} did not name each unsupported row"
            )
        fill_neutral(runner, file, fields, sorted(named), "unsupported")
        rest = [row for row in ids if row not in named]
        if len(rest) != summary["pass"]:
            raise DiffError(f"{runner.name} {file} named rows do not match the totals")
        fill_matching(runner, corpus, file, fields, rest)


def apply_go_ethereum(runner: Runner, text: str, corpus: dict) -> None:
    """The Go client counts checks. Unsupported lines name the check."""
    summaries = parse_summaries(text)
    if set(summaries) != set(FULL_COVERAGE):
        raise DiffError(f"{runner.name} did not report both files")
    unsupported = defaultdict(set)
    failed: dict[tuple[str, str, str], str] = {}
    for match in GO_DETAIL_RE.finditer(text):
        unsupported[(match.group("file"), match.group("row"))].add(match.group("field"))
    for match in GO_FAIL_RE.finditer(text):
        failed[(match.group("file"), match.group("row"), match.group("field"))] = match.group("got")
    for file, fields in FULL_COVERAGE.items():
        summary = summaries[file]
        ids = list(corpus[file])
        if summary["rows"] != len(ids):
            raise DiffError(f"{runner.name} {file} reports {summary['rows']} rows")
        checks = len(ids) * len(fields)
        total = summary["pass"] + summary["fail"] + summary["unsupported"]
        if total != checks:
            raise DiffError(
                f"{runner.name} {file} pass+fail+unsupported={total}, checks={checks}"
            )
        runner.reported.append(
            f"reported\t{file}\trows={summary['rows']}\tpass={summary['pass']}"
            f"\tfail={summary['fail']}\tunsupported={summary['unsupported']}\tunit=check"
        )
        for (got_file, row), cols in unsupported.items():
            if got_file == file and (row not in corpus[file] or not cols <= set(fields)):
                raise DiffError(f"{runner.name} unsupported line {got_file} {row} {cols}")
        for got_file, row, col in failed:
            if got_file == file and (row not in corpus[file] or col not in fields):
                raise DiffError(f"{runner.name} failure line {got_file} {row} {col}")
        seen_unsup = sum(
            1 for row in ids for col in fields if col in unsupported[(file, row)]
        )
        seen_fail = sum(1 for (got_file, _row, _col) in failed if got_file == file)
        if seen_unsup != summary["unsupported"] or seen_fail != summary["fail"]:
            raise DiffError(f"{runner.name} {file} detail lines do not match the totals")
        for row in ids:
            for col in fields:
                key = (file, row, col)
                if col in unsupported[(file, row)]:
                    runner.put(file, row, col, "unsupported")
                elif key in failed:
                    runner.put(file, row, col, f"fail:{failed[key]}")
                else:
                    # A check that is not named failed or unsupported matched the file.
                    runner.put(file, row, col, corpus[file][row][col])


def decided_word(verdict: str) -> str | None:
    """The accept or reject a cell states, including a cell the runner itself rejected."""
    if verdict in DECIDED:
        return verdict
    if verdict.startswith("fail:") and verdict[5:] in DECIDED:
        return verdict[5:]
    return None


def _xd_verdict(token: str) -> str:
    if token == "unsupported":
        return "unsupported"
    if token.startswith("ran:"):
        word = token.split(":", 1)[1]
        if word not in DECIDED:
            raise DiffError(f"unpinned verdict {token}")
        return "unpinned"
    if token.startswith("pass:"):
        word = token.split(":", 1)[1]
        if word not in DECIDED:
            raise DiffError(f"pass verdict {token}")
        return word
    if token.startswith("fail:"):
        match = re.search(r"got (accept|reject)", token)
        if not match:
            raise DiffError(f"fail verdict {token}")
        # Keep the failure mark so an unpinned ECDSA miss is not counted as a pass.
        return "fail:" + match.group(1)
    raise DiffError(f"verdict {token}")


def apply_xdposchain(runner: Runner, text: str, corpus: dict) -> None:
    seen: dict[str, set[str]] = {name: set() for name in FILES}
    for match in XD_ROW_RE.finditer(text):
        file = match.group("file")
        row = match.group("row")
        if row not in corpus[file]:
            raise DiffError(f"XDPoSChain names unknown row {file} {row}")
        if row in seen[file]:
            raise DiffError(f"XDPoSChain repeats {file} {row}")
        seen[file].add(row)
        for col in ("ecdsa", "pq", "hybrid"):
            runner.put(file, row, col, _xd_verdict(match.group(col)))
        prim = match.group("prim")
        if file == "leanxmss.tsv":
            if prim is None:
                raise DiffError(f"XDPoSChain {row} has no primitive verdict")
            runner.put(file, row, "prim", _xd_verdict(prim))
        elif prim is not None:
            raise DiffError(f"XDPoSChain {file} {row} has a primitive verdict")
    for file, ids in seen.items():
        if ids != set(corpus[file]):
            raise DiffError(f"XDPoSChain did not report every {file} row")
    for line in text.splitlines():
        if "ecdsa_pass=" in line and ("mldsa65.tsv" in line or "leanxmss.tsv" in line):
            message = re.sub(r"^.*\t", "", line.strip())
            message = re.sub(r"^.*?(mldsa65\.tsv|leanxmss\.tsv)", r"\1", message)
            runner.reported.append("reported\t" + message)


def apply_verdicts(runner: Runner, text: str, corpus: dict) -> dict[str, tuple[str, ...]]:
    fields: dict[str, set[str]] = defaultdict(set)
    any_line = False
    for raw in text.splitlines():
        if not raw.startswith("VERDICT\t"):
            continue
        any_line = True
        parts = raw.split("\t")
        if len(parts) != 5:
            raise DiffError(f"bad verdict line: {raw}")
        _tag, file, row, col, verdict = parts
        if file not in corpus or row not in corpus[file]:
            raise DiffError(f"verdict line names unknown row {file} {row}")
        if col not in SCHEME_FIELDS and col != "ecdsa":
            raise DiffError(f"verdict line field {col}")
        runner.put(file, row, col, verdict)
        if col in SCHEME_FIELDS:
            fields[file].add(col)
    if not any_line:
        raise DiffError(f"{runner.name} printed no VERDICT lines")
    return {
        file: tuple(col for col in SCHEME_FIELDS if col in got)
        for file, got in fields.items()
    }


def cargo_test_status(text: str, name: str) -> str | None:
    """Libtest prints `test NAME ... ok`. A test that prints splits that line."""
    match = re.search(rf"^test {re.escape(name)} \.\.\. ?(.*)$", text, re.M)
    if not match:
        return None
    rest = match.group(1).strip()
    if rest in ("ok", "FAILED", "ignored"):
        return rest
    after = text[match.end():]
    for line in after.splitlines():
        word = line.strip()
        if word in ("ok", "FAILED", "ignored"):
            return word
        if word.startswith("test ") or word.startswith("test result:"):
            return None
    return None


def apply_cargo_ok(runner: Runner, text: str, corpus: dict, tests: dict) -> None:
    if not CARGO_RESULT_RE.search(text):
        raise DiffError(f"{runner.name} cargo result was not ok")
    for name, (file, cols) in tests.items():
        status = cargo_test_status(text, name)
        if status != "ok":
            raise DiffError(f"{runner.name} test {name} status is {status}")
        runner.reported.append(f"test\t{name}\tok")
        fill_matching(runner, corpus, file, cols, list(corpus[file]))
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("B0 ") or stripped.startswith(
            ("corpus\t", "rows\t", "accept\t", "reject\t", "prim_accept\t", "pq_accept\t", "hybrid_accept\t")
        ):
            runner.reported.append("note\t" + stripped)


def cell_status(verdict: str, want: str | None) -> str:
    if verdict in NEUTRAL:
        return verdict
    word = decided_word(verdict)
    if word is None:
        raise DiffError(f"verdict {verdict}")
    if verdict.startswith("fail:"):
        return "fail"
    # No expected value means the cell was not compared. That is unpinned, not a pass.
    if want is None:
        return "unpinned"
    return "pass" if word == want else "fail"


def classify_row(statuses: list[str]) -> str:
    if any(item == "fail" for item in statuses):
        return "fail"
    if any(item == "skipped" for item in statuses):
        return "skipped"
    if all(item == "pass" for item in statuses):
        return "pass"
    if all(item == "unsupported" for item in statuses):
        return "unsupported"
    if all(item == "unpinned" for item in statuses):
        return "unpinned"
    if all(item in ("unsupported", "unpinned") for item in statuses):
        return "partial"
    return "partial"


def complete_coverage(runner: Runner, corpus: dict) -> None:
    """A covered field with no verdict was not run. That is skipped, and it is not a pass."""
    if runner.error:
        return
    for file, cols in runner.coverage.items():
        for row in corpus[file]:
            for col in cols:
                runner.cells.setdefault((file, row, col), "skipped")


def tally_lines(runner: Runner, corpus: dict) -> list[str]:
    lines = []
    for file, cols in runner.coverage.items():
        row_counts = defaultdict(int)
        cell_counts = defaultdict(int)
        for row, want_row in corpus[file].items():
            statuses = []
            for col in cols:
                verdict = runner.cells.get((file, row, col), "skipped")
                status = cell_status(verdict, want_row[col])
                statuses.append(status)
                cell_counts[status] += 1
            row_counts[classify_row(statuses)] += 1
        lines.append(
            "row\t{file}\tpass\t{pass}\tfail\t{fail}\tunsupported\t{unsupported}"
            "\tunpinned\t{unpinned}\tpartial\t{partial}\tskipped\t{skipped}".format(
                file=file,
                **{key: row_counts[key] for key in ("pass", "fail", "unsupported", "unpinned", "partial", "skipped")},
            )
        )
        lines.append(
            "cell\t{file}\tpass\t{pass}\tfail\t{fail}\tunsupported\t{unsupported}"
            "\tunpinned\t{unpinned}\tskipped\t{skipped}".format(
                file=file,
                **{key: cell_counts[key] for key in ("pass", "fail", "unsupported", "unpinned", "skipped")},
            )
        )
    ecdsa = defaultdict(int)
    ecdsa_files = set()
    for (file, _row, col), verdict in runner.cells.items():
        if col != "ecdsa":
            continue
        ecdsa_files.add(file)
        ecdsa[(file, cell_status(verdict, None))] += 1
    for file in sorted(ecdsa_files):
        lines.append(
            "ecdsa\t{file}\tpass\t{pass}\tfail\t{fail}\tunsupported\t{unsupported}"
            "\tunpinned\t{unpinned}\tskipped\t{skipped}".format(
                file=file,
                **{key: ecdsa[(file, key)] for key in ("pass", "fail", "unsupported", "unpinned", "skipped")},
            )
        )
    return lines


def disagreements(runners: list[Runner], corpus: dict) -> list[str]:
    """One line when decided verdicts differ from the file or from each other."""
    present: dict[tuple[str, str, str], list[tuple[str, str]]] = defaultdict(list)
    for runner in runners:
        if runner.error:
            continue
        for (file, row, col), verdict in runner.cells.items():
            word = decided_word(verdict)
            if col not in SCHEME_FIELDS or word is None:
                continue
            present[(file, row, col)].append((runner.name, verdict))
    lines = []
    for key in sorted(present):
        file, row, col = key
        want = corpus[file][row][col]
        decided = present[key]
        words = {decided_word(verdict) for _name, verdict in decided}
        marked = any(verdict.startswith("fail:") for _name, verdict in decided)
        if words != {want} or marked:
            shown = " ".join(f"{name}={verdict}" for name, verdict in decided)
            lines.append(f"disagreement\t{file}\t{row}\t{col}\tfile={want}\t{shown}")
    return lines


def decided_scheme_cells(runner: Runner) -> int:
    """Scheme cells that are accept or reject, including a cell the runner itself rejected."""
    total = 0
    for (_file, _row, col), verdict in runner.cells.items():
        if col in SCHEME_FIELDS and decided_word(verdict) is not None:
            total += 1
    return total


def runner_failed(runner: Runner, corpus: dict) -> bool:
    if runner.error:
        return True
    # A runner that compared no scheme cell did not run the corpus.
    if decided_scheme_cells(runner) == 0:
        return True
    for line in tally_lines(runner, corpus):
        if not line.startswith(("row\t", "ecdsa\t")):
            continue
        parts = line.split("\t")
        data = dict(zip(parts[2::2], parts[3::2]))
        if data.get("fail") != "0" or data.get("skipped") != "0":
            return True
    return False


def receipt_body(
    corpus_lines: list[str],
    runners: list[Runner],
    corpus: dict,
    absent: list[tuple[str, str]],
    problems: list[str],
) -> str:
    lines = [
        "pq-sig-differential\t1",
        "rule\tA row is a pass only when every scheme field that runner covers is accept or reject and matches the file.",
        "rule\tUnsupported, unpinned, skipped and partial rows are counted separately and are not passes.",
        "rule\tA runner with no decided scheme cell fails.",
        "rule\tAn ECDSA cell with no expected value in the file is unpinned, not a pass.",
    ]
    lines.extend(corpus_lines)
    for runner in runners:
        lines.append(f"runner\t{runner.name}\tcommit\t{runner.commit}")
        for command in runner.commands:
            lines.append(f"command\t{runner.name}\t{command}")
        fields = " ".join(
            f"{file}:" + ",".join(cols) for file, cols in runner.coverage.items()
        )
        if fields:
            lines.append(f"fields\t{runner.name}\t{fields}")
        lines.extend(f"log\t{runner.name}\t{item}" for item in runner.reported)
        if runner.error:
            lines.append(f"error\t{runner.name}\t{runner.error}")
        lines.extend(f"count\t{runner.name}\t{item}" for item in tally_lines(runner, corpus))
    for name, reason in absent:
        lines.append(f"absent\t{name}\t{reason}")
    lines.extend(problems)
    disagreement = "disagreement\t"
    lines.append(f"disagreements\t{sum(1 for item in problems if item.startswith(disagreement))}")
    failed = bool(problems) or any(runner_failed(runner, corpus) for runner in runners)
    lines.append("result\tfail" if failed else "result\tpass")
    return "\n".join(lines) + "\n"


def resolve_argv(argv: list[str]) -> list[str]:
    """Record the program that will actually run."""
    if not argv:
        return argv
    if argv[0] in ("go", "bun", "cargo"):
        found = shutil.which(argv[0])
        if found:
            return [found, *argv[1:]]
    return list(argv)


def record_run(
    runner: Runner,
    argv: list[str],
    cwd: Path,
    extra_env: dict[str, str],
    corpus: dict,
    apply,
) -> None:
    argv = resolve_argv(argv)
    runner.commands.append(command_text(argv, extra_env))
    saved_cells = dict(runner.cells)
    saved_coverage = dict(runner.coverage)
    try:
        code, text = spawn(argv, cwd, extra_env)
    except DiffError as exc:
        runner.error = str(exc).replace("\n", " ")
        return
    tail = " | ".join(line for line in text.splitlines()[-8:] if line.strip())
    try:
        if code != 0:
            raise DiffError(f"exit {code}; {tail}")
        apply(text)
    except DiffError as exc:
        runner.cells = saved_cells
        runner.coverage = saved_coverage
        message = str(exc).replace("\n", " ")
        runner.error = f"{runner.error}; {message}" if runner.error else message


def run_cargo(runner: Runner, argv: list[str], cwd: Path, corpus: dict, tests: dict) -> None:
    env = {"CARGO_TERM_COLOR": "never"}

    def apply(text: str) -> None:
        apply_cargo_ok(runner, text, corpus, tests)

    record_run(runner, argv, cwd, env, corpus, apply)


def known_absent() -> list[tuple[str, str]]:
    return [
        ("xOneGo", "no checkout path"),
        ("xOneTS", "no checkout path"),
        ("xOnePy", "no checkout path"),
        ("xOneC", "no built runner"),
        ("go-ethereum", "no checkout path"),
        ("go-ethereum-leanxmss", "tag not requested"),
        ("XDPoSChain", "no checkout path"),
    ]


def take_absent(absent: list[tuple[str, str]], name: str) -> None:
    absent[:] = [item for item in absent if item[0] != name]


def add_checkout_runner(
    runners: list[Runner],
    absent: list[tuple[str, str]],
    name: str,
    root: Path,
    corpus: dict,
    kind: str,
) -> None:
    take_absent(absent, name)
    directory = corpus_dir_of(root)
    if directory is None:
        runners.append(
            Runner(name, git_head(root), [], FULL_COVERAGE, error=f"no shared corpus under {root}")
        )
        return
    try:
        check_directory(directory)
    except DiffError as exc:
        runners.append(Runner(name, git_head(root), [], FULL_COVERAGE, error=str(exc)))
        return
    runner = Runner(name, git_head(root), [], dict(FULL_COVERAGE))
    note = worktree_note(root)
    if note:
        runner.reported.append("note\t" + note)
    if kind == "summary":
        if name == "xOneGo":
            argv = ["go", "test", "-C", str(root), "-count=1", "-v", "./pkg/crypto/pqverify/", "-run", "^TestSharedPQSigVectors$"]
        elif name == "xOneTS":
            argv = ["bun", "test", "conformance/pq-sig/src/corpus.test.ts"]
        elif name == "xOnePy":
            argv = [sys.executable, "-m", "unittest", "packages/primitives/tests/test_pq_sig.py"]
        else:
            raise DiffError(f"no summary command for {name}")
        extra: dict[str, str] = {}
        if name == "xOnePy":
            src = root / "packages" / "primitives" / "src"
            pkg = root / "packages" / "primitives"
            if src.is_dir():
                extra["PYTHONPATH"] = str(src)
            elif pkg.is_dir():
                extra["PYTHONPATH"] = str(pkg)

        def apply(text: str, bound=runner) -> None:
            apply_summary(bound, text, corpus, bound.coverage)

        record_run(runner, argv, root, extra, corpus, apply)
    elif kind == "go-ethereum":
        argv = [
            "go", "test", "-C", str(root), "-count=1", "-v",
            "./consensus/XDPoS/engines/engine_v2/", "-run", "^TestPQSigSharedCorpusRunner$",
        ]

        def apply(text: str, bound=runner) -> None:
            apply_go_ethereum(bound, text, corpus)

        record_run(runner, argv, root, {}, corpus, apply)
    elif kind == "go-ethereum-leanxmss":
        argv = [
            "go", "test", "-C", str(root), "-tags", "leanxmss", "-count=1", "-v",
            "./consensus/XDPoS/engines/engine_v2/", "-run", "^TestPQSigSharedCorpusRunner$",
        ]

        def apply(text: str, bound=runner) -> None:
            apply_go_ethereum(bound, text, corpus)

        record_run(runner, argv, root, {}, corpus, apply)
    elif kind == "xdposchain":
        package = directory
        argv = ["go", "test", "-C", str(package), "-count=1", "-v", "-run", "^TestSharedSignatureVectors$"]

        def apply(text: str, bound=runner) -> None:
            apply_xdposchain(bound, text, corpus)

        record_run(runner, argv, package, {}, corpus, apply)
    else:
        raise DiffError(f"unknown kind {kind}")
    if name in ("xOneGo", "go-ethereum", "go-ethereum-leanxmss", "XDPoSChain"):
        try:
            go = shutil.which("go") or "go"
            version = subprocess.run(
                [go, "version"], check=False, capture_output=True, text=True
            )
            if version.stdout.strip():
                runner.reported.append("note\t" + version.stdout.strip())
        except OSError:
            pass
    runners.append(runner)


def parse_runner_spec(spec: str) -> tuple[str, str, list[str]]:
    if spec.count("@") != 1 or "=" not in spec.split("@", 1)[1]:
        raise DiffError("a built runner is name@kind=command")
    name, rest = spec.split("@", 1)
    kind, command = rest.split("=", 1)
    if not re.fullmatch(r"[A-Za-z0-9._+-]+", name):
        raise DiffError(f"runner name {name}")
    if kind not in ("verdict", "summary", "go-ethereum", "xdposchain", "xonec"):
        raise DiffError(f"runner kind {kind}")
    argv = shlex.split(command)
    if not argv:
        raise DiffError("runner command is empty")
    return name, kind, argv


def build_parser() -> argparse.ArgumentParser:
    # A unique prefix is not an option. nightly.sh only treats the full --receipt spelling as the kept file.
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--corpus", type=Path, help="directory of the two pinned files")
    parser.add_argument("--receipt", type=Path, help="also write the receipt to this path")
    parser.add_argument("--no-xone-rs", action="store_true", help="do not run the xOneRS node test")
    parser.add_argument("--no-b0", action="store_true", help="do not run the xOneRS B0 corpus tests")
    parser.add_argument("--xonego", type=Path)
    parser.add_argument("--xonets", type=Path)
    parser.add_argument("--xonepy", type=Path)
    parser.add_argument("--xonec-bin", type=Path, help="built pq_sig_test; the corpus directory is appended")
    parser.add_argument("--go-ethereum", type=Path, help="checkout of XDCIndia/go-ethereum")
    parser.add_argument(
        "--go-ethereum-tag",
        action="store_true",
        help="also run XDCIndia/go-ethereum with -tags leanxmss",
    )
    parser.add_argument("--xdposchain", type=Path)
    parser.add_argument(
        "--runner",
        action="append",
        default=[],
        help="built program as name@kind=command; kind is verdict, summary, go-ethereum, xdposchain or xonec",
    )
    parser.add_argument(
        "--check-copy",
        action="append",
        default=[],
        type=Path,
        help="another directory whose two files must match the pins",
    )
    return parser


def from_env(args: argparse.Namespace) -> None:
    mapping = {
        "xonego": "PQSIG_XONEGO",
        "xonets": "PQSIG_XONETS",
        "xonepy": "PQSIG_XONEPY",
        "xonec_bin": "PQSIG_XONEC_BIN",
        "go_ethereum": "PQSIG_GO_ETHEREUM",
        "xdposchain": "PQSIG_XDPOSCHAIN",
    }
    for attr, key in mapping.items():
        if getattr(args, attr) is None and os.environ.get(key):
            setattr(args, attr, Path(os.environ[key]))
    if not args.go_ethereum_tag and os.environ.get("PQSIG_GO_ETHEREUM_TAG") == "leanxmss":
        args.go_ethereum_tag = True


def execute(args: argparse.Namespace) -> int:
    here = Path(__file__).resolve().parent
    corpus_path = (args.corpus or here).resolve()
    lines: list[str] = []
    runners: list[Runner] = []
    problems: list[str] = []
    absent = known_absent()
    corpus: dict = {}
    try:
        lines.extend(check_directory(corpus_path))
        for extra in args.check_copy:
            lines.extend(check_directory(extra.resolve()))
        corpus = load_corpus(corpus_path)
        root = repo_root(here)
        own = root / "conformance" / "pq-sig"
        if own.resolve() != corpus_path:
            lines.extend(check_directory(own))
        if not args.no_xone_rs:
            node = Runner("xOneRS-node", git_head(root), [], dict(NODE_COVERAGE))
            note = worktree_note(root)
            if note:
                node.reported.append("note\t" + note)
            run_cargo(
                node,
                [
                    "cargo", "test", "--locked", "-p", "xone-pq-profile",
                    "--test", "pq_sig_corpus", "--", "--test-threads=1", "--nocapture",
                ],
                root,
                corpus,
                NODE_TESTS,
            )
            runners.append(node)
        else:
            absent.append(("xOneRS-node", "left out"))
        if not args.no_b0:
            b0 = Runner("xOneRS-b0", git_head(root), [], dict(FULL_COVERAGE))
            run_cargo(
                b0,
                [
                    "cargo", "test", "--locked", "--manifest-path", "labs/pq/b0/Cargo.toml",
                    "--release", "--test", "mldsa65", "--", "b0_mldsa65_shared_corpus",
                    "--test-threads=1", "--nocapture",
                ],
                root,
                corpus,
                {"b0_mldsa65_shared_corpus": B0_TESTS["b0_mldsa65_shared_corpus"]},
            )
            run_cargo(
                b0,
                [
                    "cargo", "test", "--locked", "--manifest-path", "labs/pq/b0/Cargo.toml",
                    "--release", "--test", "leanxmss", "--", "b0_leanxmss_shared_corpus",
                    "--test-threads=1", "--nocapture",
                ],
                root,
                corpus,
                {"b0_leanxmss_shared_corpus": B0_TESTS["b0_leanxmss_shared_corpus"]},
            )
            runners.append(b0)
        else:
            absent.append(("xOneRS-b0", "left out"))
        if args.xonego:
            add_checkout_runner(runners, absent, "xOneGo", args.xonego.resolve(), corpus, "summary")
        if args.xonets:
            add_checkout_runner(runners, absent, "xOneTS", args.xonets.resolve(), corpus, "summary")
        if args.xonepy:
            add_checkout_runner(runners, absent, "xOnePy", args.xonepy.resolve(), corpus, "summary")
        if args.xonec_bin:
            take_absent(absent, "xOneC")
            binary = args.xonec_bin.resolve()
            built = Runner("xOneC", "unavailable", [], dict(FULL_COVERAGE))
            argv = [str(binary), str(corpus_path)]

            def apply_c(text: str, bound=built) -> None:
                apply_summary(bound, text, corpus, bound.coverage)

            record_run(built, argv, corpus_path, {}, corpus, apply_c)
            runners.append(built)
        if args.go_ethereum:
            add_checkout_runner(
                runners, absent, "go-ethereum", args.go_ethereum.resolve(), corpus, "go-ethereum"
            )
            if args.go_ethereum_tag:
                add_checkout_runner(
                    runners, absent, "go-ethereum-leanxmss",
                    args.go_ethereum.resolve(), corpus, "go-ethereum-leanxmss",
                )
        elif args.go_ethereum_tag:
            raise DiffError("--go-ethereum-tag needs --go-ethereum")
        if args.xdposchain:
            add_checkout_runner(
                runners, absent, "XDPoSChain", args.xdposchain.resolve(), corpus, "xdposchain"
            )
        for spec in args.runner:
            name, kind, argv = parse_runner_spec(spec)
            take_absent(absent, name)
            extra = {"PQSIG_CORPUS": str(corpus_path)}
            if kind == "xonec":
                argv = [*argv, str(corpus_path)]
            # Verdict coverage is both files, every scheme field. Printed lines do not shrink it.
            coverage = dict(FULL_COVERAGE)
            custom = Runner(name, "unavailable", [], coverage)
            if kind == "verdict":
                def apply_v(text: str, bound=custom) -> None:
                    apply_verdicts(bound, text, corpus)
            elif kind == "summary" or kind == "xonec":
                def apply_v(text: str, bound=custom) -> None:
                    apply_summary(bound, text, corpus, bound.coverage)
            elif kind == "go-ethereum":
                def apply_v(text: str, bound=custom) -> None:
                    apply_go_ethereum(bound, text, corpus)
            else:
                def apply_v(text: str, bound=custom) -> None:
                    apply_xdposchain(bound, text, corpus)
            record_run(custom, argv, corpus_path, extra, corpus, apply_v)
            runners.append(custom)
        if not runners:
            raise DiffError("no client runner was run")
        for runner in runners:
            complete_coverage(runner, corpus)
        problems.extend(disagreements(runners, corpus))
    except DiffError as exc:
        problems.append("error\t" + str(exc).replace("\n", " "))
    text = receipt_body(lines, runners, corpus, absent, problems)
    sys.stdout.write(text)
    if args.receipt:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(text, encoding="utf-8")
    return 0 if text.endswith("result\tpass\n") else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    from_env(args)
    return execute(args)


if __name__ == "__main__":
    sys.exit(main())
