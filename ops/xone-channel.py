#!/usr/bin/env python3
"""xone-channel.py (#687): resolve a release channel to one exact, recorded version.

  ops/xone-channel.py list
  ops/xone-channel.py resolve --channel stable|preview [--platform linux-x86_64] [--plan FILE]
  ops/xone-channel.py check                                   # validate ops/release-channels.json

Channels live in ops/release-channels.json (version 1): each release has its channel, datadir
format, per-platform artifact name and qualification link. `stable` resolves only to a release
whose channel is stable AND that has a qualification link; with none, it says so and exits 1:
it never falls back to a preview. A preview result is labelled PREVIEW. The platform is checked
before any download: a missing artifact exits 1 naming the platforms that exist. --plan FILE
records the resolved exact version on first use and afterwards keeps it (a recorded plan never
moves to a newer release by itself; delete the file to resolve again).
"""
import argparse, json, os, platform, sys
from pathlib import Path

FILE = Path(os.environ.get("XONE_CHANNELS_FILE") or Path(__file__).resolve().parent / "release-channels.json")


def key(v):
    return tuple(int(x) for x in v.split("-")[0].split("."))


def load():
    d = json.loads(FILE.read_text())
    if d.get("version") != 1:
        sys.exit("xone-channel: unsupported release-channels.json version")
    return d["releases"]


def problems(rels):
    out = []
    for r in rels:
        if r.get("channel") not in ("stable", "preview"):
            out.append(f"{r.get('version')}: channel must be stable or preview")
        if r.get("channel") == "stable" and not r.get("qualification"):
            out.append(f"{r.get('version')}: stable without a qualification link")
        if not isinstance(r.get("datadir_format"), int) or not r.get("platforms"):
            out.append(f"{r.get('version')}: datadir_format and platforms are required")
    return out


def host():
    m = platform.machine().lower()
    return f"linux-{ {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(m, m) }"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["list", "resolve", "check"])
    ap.add_argument("--channel", choices=["stable", "preview"])
    ap.add_argument("--platform", default=None)
    ap.add_argument("--plan")
    a = ap.parse_args()
    rels = load()
    bad = problems(rels)
    if a.cmd == "check" or bad:
        for p in bad:
            print(f"xone-channel: {p}", file=sys.stderr)
        if bad:
            sys.exit(1)
        print(f"release-channels.json: {len(rels)} release(s) valid")
        return
    if a.cmd == "list":
        for r in sorted(rels, key=lambda r: key(r["version"]), reverse=True):
            print(f"{r['version']:<10} {r['channel'].upper() if r['channel'] == 'preview' else r['channel']:<8} "
                  f"format {r['datadir_format']}  {', '.join(sorted(r['platforms']))}  "
                  f"qualification: {r.get('qualification') or 'none'}" + (f"  ({r['caveat']})" if r.get("caveat") else ""))
        return
    if not a.channel:
        sys.exit("xone-channel: resolve needs --channel")
    plat = a.platform or host()
    plan = Path(a.plan) if a.plan else None
    if plan and plan.exists():
        p = json.loads(plan.read_text())
        r = next((x for x in rels if x["version"] == p["version"]), None)
        if not r:
            sys.exit(f"xone-channel: recorded version {p['version']} is no longer listed; resolve again deliberately")
    else:
        cands = [r for r in rels if r["channel"] == a.channel and (a.channel == "preview" or r.get("qualification"))]
        if not cands:
            sys.exit(f"xone-channel: no qualified {a.channel} release yet; refusing to fall back to a preview")
        r = max(cands, key=lambda r: key(r["version"]))
    art = r["platforms"].get(plat)
    if not art:
        sys.exit(f"xone-channel: {r['version']} has no artifact for {plat}; available: {', '.join(sorted(r['platforms']))}")
    label = "PREVIEW (not qualified)" if r["channel"] == "preview" else "stable"
    print(f"version {r['version']} [{label}] datadir format {r['datadir_format']} artifact {art}")
    print(f"qualification: {r.get('qualification') or 'none'}; notes: {r.get('notes', '-')}")
    if plan and not plan.exists():
        plan.write_text(json.dumps({"version": r["version"], "channel": r["channel"], "platform": plat}) + "\n")
        print(f"recorded {r['version']} in {plan}")


if __name__ == "__main__":
    main()
