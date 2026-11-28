"""Check: python3 -I bench/collect/test_summarise.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, subprocess, tempfile
from summarise import summarise, BadSample
s = summarise(range(1, 1001))
assert s == {"n": 1000, "p50": 500, "p95": 950, "p99": 990, "p99.9": 999, "max": 1000}, s
assert summarise([7])["p99.9"] == 7
assert summarise([0, 0])["max"] == 0  # zero latency is valid
# #702: NaN, infinities and negatives are refused, never summarised
for bad in ([-10.0, -1.0], [1.0, float("nan")], [1.0, float("inf")]):
    try:
        summarise(bad)
        raise AssertionError(bad)
    except BadSample:
        pass
here = os.path.dirname(os.path.abspath(__file__))
def run(body):
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
        f.write("latency_ms\n" + body)
    r = subprocess.run([sys.executable, "-I", os.path.join(here, "summarise.py"), f.name], capture_output=True, text=True)
    os.unlink(f.name)
    return r
r = run("1\n2\nnan\n")
assert r.returncode == 1 and r.stdout == "" and "row 4" in r.stderr, r
r = run("1\n-3\n")
assert r.returncode == 1 and "row 3" in r.stderr, r
r = run("0\n2.5\n")
assert r.returncode == 0 and json.loads(r.stdout, parse_constant=lambda c: 1 / 0)["n"] == 2, r
print("ok")
