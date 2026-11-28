"""Offline execution-timings comparison report (#709).

    python3 -I bench/report/report.py RUN.json [RUN.json ...] --out DIR
                                      [--client-version V ...] [--run RUN_ID ...]

Each RUN.json is a run record (the template in bench/README.md, as JSON) plus a `samples` entry:
    "samples": {"csv": "lat.csv", "total": "latency_ms", "stages": ["exec_ms", "commit_ms"]}
The CSV path is relative to the record. Writes DIR/report.html (self-contained, no network) and
DIR/summary.json (version 1).

Runs are grouped by everything that must match before two runs can be compared: chain range
(start/end hash), workload id and input hash, hardware tier, durability, sync and prune mode,
and cold/warm state. Only runs in the same group are ranked (by p50 of the total). Runs in
different groups are listed as incompatible with the fields that differ; no pooled ranking and no
averaged percentile is ever produced. Percentiles are true nearest-rank percentiles of the raw
samples (bench/collect/summarise.py), never averages of per-run percentiles. A stage column that
is absent from a run's CSV is reported as missing, not as zero. Every result links to its raw
record and CSV and shows the binary SHA-256 and version stamp. A record with "synthetic": true is
labelled SYNTHETIC everywhere it appears.
"""
import argparse
import csv
import html
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "collect"))
from summarise import check, pct  # noqa: E402

GROUP_FIELDS = {
    "chain": lambda r: (r["chain"].get("network"), r["chain"]["start"].get("hash"), r["chain"]["end"].get("hash")),
    "workload": lambda r: (r["workload"].get("id"), r["workload"].get("input_hash")),
    "hardware tier": lambda r: r["host"].get("tier"),
    "durability": lambda r: r["durability"].get("mdbx_sync_mode"),
    "mode": lambda r: (r["node_mode"].get("sync_mode"), r["node_mode"].get("prune_mode")),
    "state": lambda r: r["state"].get("cold_or_warm"),
}
BUCKETS = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000]  # upper bounds, ms


def stats(vals):
    v = sorted(vals)
    hist = [0] * (len(BUCKETS) + 1)
    for x in v:
        hist[next((i for i, b in enumerate(BUCKETS) if x <= b), len(BUCKETS))] += 1
    return {"n": len(v), "p50": pct(v, 500), "p95": pct(v, 950), "p99": pct(v, 990), "max": v[-1], "histogram": hist}


def load(path):
    with open(path) as f:
        rec = json.load(f)
    s = rec["samples"]
    csv_path = os.path.join(os.path.dirname(os.path.abspath(path)), s["csv"])
    cols = [s.get("total", "latency_ms")] + list(s.get("stages", []))
    data, missing = {c: [] for c in cols}, []
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        present = set(reader.fieldnames or [])
        missing = [c for c in cols if c not in present]
        if cols[0] in missing:
            raise ValueError(f"{csv_path}: total column {cols[0]} is missing")
        for row, r in enumerate(reader, start=2):
            for c in cols:
                if c in missing or r[c] in ("", None):
                    continue
                data[c].append(check(float(r[c]), f"{csv_path} row {row} column {c}"))
    if not data[cols[0]]:
        raise ValueError(f"{csv_path}: no samples")
    return {
        "run_id": rec["run_id"], "record": os.path.abspath(path), "csv": csv_path,
        "synthetic": bool(rec.get("synthetic")),
        "client": rec["client"].get("name"), "version": rec["client"].get("version_stamp"),
        "binary_sha256": rec["client"].get("binary_sha256"),
        "group": {k: f(rec) for k, f in GROUP_FIELDS.items()},
        "total": stats(data[cols[0]]),
        "stages": {c: (None if c in missing or not data[c] else stats(data[c])) for c in cols[1:]},
    }


def build(paths, versions=None, run_ids=None):
    runs = [load(p) for p in paths]
    runs = [r for r in runs if (not versions or r["version"] in versions) and (not run_ids or r["run_id"] in run_ids)]
    if not runs:
        raise ValueError("no run matches the selection")
    groups = {}
    for r in runs:
        groups.setdefault(json.dumps(r["group"], sort_keys=True), []).append(r)
    out = []
    for key, members in groups.items():
        g = {"group": json.loads(key), "runs": [r["run_id"] for r in members]}
        if len(members) > 1:
            g["ranking_by_p50"] = [r["run_id"] for r in sorted(members, key=lambda r: r["total"]["p50"])]
        out.append(g)
    incompatible = []
    if len(out) > 1:
        for f in GROUP_FIELDS:
            vals = {json.dumps(g["group"][f]) for g in out}
            if len(vals) > 1:
                incompatible.append(f)
    return {"version": 1, "runs": runs, "groups": out, "incompatible_fields": incompatible,
            "note": "rankings are within a group only; groups are not pooled or averaged"}


def fmt(s):
    if s is None:
        return "<td colspan=5><em>missing</em></td>"
    return "".join(f"<td>{s[k]:g}</td>" for k in ("n", "p50", "p95", "p99", "max"))


def render(summary):
    e = html.escape
    by_id = {r["run_id"]: r for r in summary["runs"]}
    h = ["<!doctype html><meta charset=utf-8><title>xone execution timings</title>",
         "<style>body{font:14px sans-serif;margin:2em}td,th{border:1px solid #ccc;padding:.2em .5em}"
         "table{border-collapse:collapse;margin:.5em 0 1.5em}.syn{color:#b00;font-weight:bold}</style>",
         "<h1>Execution timings (offline)</h1><p>All values in ms; nearest-rank percentiles of raw samples. "
         + e(summary["note"]) + ".</p>"]
    if summary["incompatible_fields"]:
        h.append("<p class=syn>Incompatible inputs across groups: " + e(", ".join(summary["incompatible_fields"]))
                 + ". These groups are shown side by side and are not compared.</p>")
    for i, g in enumerate(summary["groups"], 1):
        h.append(f"<h2>Group {i}</h2><p>" + e("; ".join(f"{k}: {v}" for k, v in g["group"].items())) + "</p>")
        if "ranking_by_p50" in g:
            h.append("<p>Ranking by total p50: " + e(" < ".join(g["ranking_by_p50"])) + "</p>")
        h.append("<table><tr><th>run</th><th>client / version / sha256</th><th>series</th><th>n</th><th>p50</th>"
                 "<th>p95</th><th>p99</th><th>max</th><th>histogram (&le;" + e(",".join(map(str, BUCKETS))) + ",&gt;)</th></tr>")
        for rid in g["runs"]:
            r = by_id[rid]
            syn = " <span class=syn>SYNTHETIC</span>" if r["synthetic"] else ""
            ident = f"{e(str(r['client']))} {e(str(r['version']))}<br><code>{e(str(r['binary_sha256']))}</code>"
            link = f"<a href='file://{e(r['record'])}'>{e(rid)}</a>{syn}<br><a href='file://{e(r['csv'])}'>raw csv</a>"
            series = [("total", r["total"])] + list(r["stages"].items())
            for j, (name, s) in enumerate(series):
                lead = f"<td rowspan={len(series)}>{link}</td><td rowspan={len(series)}>{ident}</td>" if j == 0 else ""
                hist = "" if s is None else " ".join(map(str, s["histogram"]))
                h.append(f"<tr>{lead}<td>{e(name)}</td>{fmt(s)}<td>{hist}</td></tr>")
        h.append("</table>")
    return "\n".join(h)


def main():
    p = argparse.ArgumentParser(description="offline execution-timings report")
    p.add_argument("records", nargs="+")
    p.add_argument("--out", required=True)
    p.add_argument("--client-version", action="append")
    p.add_argument("--run", action="append")
    a = p.parse_args()
    try:
        summary = build(a.records, a.client_version, a.run)
    except (OSError, KeyError, ValueError) as err:
        sys.exit(f"report: {err}")
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1, allow_nan=False)
    with open(os.path.join(a.out, "report.html"), "w") as f:
        f.write(render(summary))
    print(f"report: {len(summary['runs'])} runs in {len(summary['groups'])} groups -> {a.out}/report.html")


if __name__ == "__main__":
    main()
