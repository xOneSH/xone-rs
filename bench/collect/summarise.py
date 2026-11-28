"""Summarise per-block latencies. Run as: python3 -I summarise.py FILE.csv [COLUMN]
CSV has a header; COLUMN names the latency column (default latency_ms), values in ms.
Prints JSON: n, p50, p95, p99, p99.9, max. Percentile = nearest rank (no interpolation),
so p99.9 over fewer than 1000 samples equals max; the output carries n so that is visible.
A NaN, infinite or negative latency (or a non-number) is refused with its CSV row number and
exit status 1; no JSON is printed then, and printed JSON is always strict (finite numbers).
"""
import csv, json, math, sys


class BadSample(ValueError):
    pass


def check(val, where):
    """A latency is a finite number >= 0 (0 is valid)."""
    if not math.isfinite(val) or val < 0:
        raise BadSample(f"{where}: latency {val!r} is not a finite number >= 0")
    return val


def pct(sorted_vals, permille):
    # integer arithmetic: float 99.9/100*n can round up past the true rank
    return sorted_vals[max(0, -(-permille * len(sorted_vals) // 1000) - 1)]


def summarise(vals):
    v = sorted(check(float(x), f"sample {i}") for i, x in enumerate(vals))
    if not v:
        raise ValueError("no samples")
    return {"n": len(v), "p50": pct(v, 500), "p95": pct(v, 950), "p99": pct(v, 990), "p99.9": pct(v, 999), "max": v[-1]}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    col = sys.argv[2] if len(sys.argv) > 2 else "latency_ms"
    vals = []
    try:
        with open(sys.argv[1], newline="") as f:
            # row 1 is the header, so the first sample is row 2
            for row, r in enumerate(csv.DictReader(f), start=2):
                where = f"{sys.argv[1]} row {row} column {col}"
                try:
                    x = float(r[col])
                except (KeyError, TypeError, ValueError):
                    raise BadSample(f"{where}: {r.get(col)!r} is not a number")
                vals.append(check(x, where))
        out = summarise(vals)
    except (BadSample, ValueError) as e:
        sys.exit(f"summarise: {e}")
    print(json.dumps(out, allow_nan=False))
