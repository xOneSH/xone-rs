#!/usr/bin/env python3
"""Check the monitoring path of one xone node (issue #696). Read-only: only HTTP GET requests.
  check-monitoring.py [--node HOST:PORT] [--prometheus URL] [--job xone]
Steps: (1) the node serves /metrics with the dashboard series; (2) Prometheus has an active target of the job
for that host:port and it is up (a target on another port is named); (3) the dashboard series
xone_head_block_number is non-empty for that instance; (4) every xone_ metric a shipped dashboard
panel queries (ops/grafana/*.json, ops/grafana/dashboards/*.json) has a "# TYPE" line on /metrics (#2084).
Exit 0 only when all four pass."""
import argparse, glob, json, os, re, sys, urllib.parse, urllib.request

def get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read().decode()

def dashboard_metrics(root):
    """{file: {metric names}} of the xone_ series in the panel queries of the shipped dashboards."""
    out = {}
    for f in sorted(glob.glob(os.path.join(root, "*.json")) + glob.glob(os.path.join(root, "dashboards", "*.json"))):
        d = json.load(open(f))
        names = set()
        for p in d.get("panels", []):
            for t in p.get("targets", []):
                names |= set(re.findall(r"(?<![A-Za-z0-9_])xone_[a-z0-9_]+", t.get("expr", "")))
        out[os.path.relpath(f, root)] = names
    return out

def families(text):
    return {l.split()[2] for l in text.splitlines() if l.startswith("# TYPE ")}

def absent(names, have):
    """Names no family explains; a histogram is queried through _bucket, _sum and _count."""
    return sorted(n for n in names if n not in have and not any(n.endswith(x) and n[: -len(x)] in have for x in ("_bucket", "_sum", "_count")))

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--node", default="127.0.0.1:6060")
    a.add_argument("--prometheus", default="http://127.0.0.1:9090")
    a.add_argument("--job", default="xone")
    a.add_argument("--dashboards", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "grafana"),
                   help="directory of the dashboard JSON files (default ops/grafana)")
    o = a.parse_args()
    bad = []
    try:
        text = get(f"http://{o.node}/metrics")
        if "xone_head_block_number" not in text:
            bad.append(f"node {o.node}: /metrics has no xone_head_block_number (not an xone node, or --metrics is off)")
    except Exception as e:
        bad.append(f"node {o.node}: /metrics unreachable ({e}); start the node with --metrics")
    else:
        have = families(text)
        for f, names in dashboard_metrics(o.dashboards).items():
            for n in absent(names, have):
                bad.append(f"dashboard {f}: a panel queries {n}, which node {o.node} does not export")
    port = o.node.rsplit(":", 1)[-1]
    inst = None
    try:
        t = json.loads(get(o.prometheus + "/api/v1/targets"))["data"]["activeTargets"]
        mine = [x for x in t if x["labels"].get("job") == o.job]
        hit = [x for x in mine if urllib.parse.urlparse(x["scrapeUrl"]).netloc.endswith(":" + port)]
        if not mine:
            bad.append(f"prometheus: no active target for job {o.job}")
        elif not hit:
            bad.append("prometheus: job %s scrapes %s, not port %s: fix the target (ops/prometheus/xone-targets.sh)"
                       % (o.job, ", ".join(sorted(x["scrapeUrl"] for x in mine)), port))
        else:
            h = hit[0]
            inst = h["labels"].get("instance")
            if h.get("health") != "up":
                bad.append(f"prometheus: target {h['scrapeUrl']} is {h.get('health')}: {h.get('lastError', '')}")
    except Exception as e:
        bad.append(f"prometheus {o.prometheus}: targets unreadable ({e})")
    if inst:
        q = urllib.parse.quote('xone_head_block_number{instance="%s"}' % inst)
        try:
            r = json.loads(get(f"{o.prometheus}/api/v1/query?query={q}"))["data"]["result"]
            if not r:
                bad.append(f"prometheus: xone_head_block_number is empty for instance {inst}; the dashboard would be empty")
        except Exception as e:
            bad.append(f"prometheus: query failed ({e})")
    for b in bad:
        print("FAIL", b)
    if not bad:
        print(f"ok node {o.node}, prometheus target up, dashboard series present")
    return 1 if bad else 0

sys.exit(main())
