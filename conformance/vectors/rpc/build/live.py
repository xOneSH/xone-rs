"""Record the archive's answer to parameterless live methods into `<network>/<method>.jsonl`.

python3 live.py net2040|apothem eth_config [method ...]
python3 live.py net2040|apothem 'eth_getCheckpointFromEpoch=["0x5"]' ...   (one file per method, one row per call)
Read-only, through build.py's rate-limited ssh + curl. Never edit by hand: run this again.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build

if __name__ == "__main__":
    net = sys.argv[1]
    rows = {}
    for a in sys.argv[2:]:
        m, _, p = a.partition("=")
        params = json.loads(p) if p else []
        resp = dict(build.run(build.NETS[net]["port"], [(m, params)])[0])
        resp["id"] = 1
        rows.setdefault(m, []).append({"network": net, "block": None, "class": "live",
               "request": {"jsonrpc": "2.0", "id": 1, "method": m, "params": params}, "response": resp})
    for m, rs in rows.items():
        with open(os.path.join(build.OUT, net, m + ".jsonl"), "w") as f:
            for row in rs:
                f.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        print(net, m, len(rs))
