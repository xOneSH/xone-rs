#!/usr/bin/env python3
"""xone-answers.py (#630): render an unattended installation plan from an answer file.

  ops/xone-answers.py check  answers.json        # validate only; exit 0/1, never prompts
  ops/xone-answers.py render answers.json        # print the plan and the env file; writes nothing

Answer file (JSON, "version": 1):
  required: instance (name), network (apothem | xdcmainnet | xdcdevnet | net2040), datadir (absolute)
  optional: preset (follower | rpc-provider), nodename, syncmode (full | snap), maxpeers (1..500),
            ports {p2p, http, ws, auth, metrics} (1024..65535, distinct),
            ethstats_secret_file (absolute path), genesis (absolute path, required for net2040)
Secrets are accepted only as file references: a key ending in _secret / _password / _key, or any
value that looks like an inline secret, is refused. Output is deterministic (same answers, same
plan, byte for byte) and holds no secret values. The env lines follow ops/run-xone.sh; the
ethstats secret is read by systemd from its own file through a rendered drop-in (EnvironmentFile=),
so it is never copied.
"""
import json, re, sys

NETWORKS = {"apothem", "xdcmainnet", "xdcdevnet", "net2040"}
PRESETS = {"follower", "rpc-provider"}
ALLOWED = {"version", "instance", "network", "datadir", "preset", "nodename", "syncmode", "maxpeers",
           "ports", "ethstats_secret_file", "genesis"}
PORTS = {"p2p": "P2P_PORT", "http": "HTTP_PORT", "ws": "WS_PORT", "auth": "AUTH_PORT", "metrics": "METRICS_PORT"}


def validate(a):
    err = []
    if not isinstance(a, dict) or a.get("version") != 1:
        return ["version must be 1"]
    for k in a:
        if k not in ALLOWED:
            err.append(f"{k}: unknown key" + ("; secrets go in a file (ethstats_secret_file)" if re.search(r"(secret|password|key)$", k) else ""))
    for k in ("instance", "network", "datadir"):
        if k not in a:
            err.append(f"{k}: required")
    if "instance" in a and not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", str(a["instance"])):
        err.append("instance: letters, digits, _ and - only")
    if "network" in a and a["network"] not in NETWORKS:
        err.append(f"network: one of {', '.join(sorted(NETWORKS))}")
    for k in ("datadir", "ethstats_secret_file", "genesis"):
        if k in a and not (isinstance(a[k], str) and a[k].startswith("/") and re.fullmatch(r"[A-Za-z0-9/._-]+", a[k])):
            err.append(f"{k}: an absolute path (letters, digits, / . _ -)")
    if a.get("network") == "net2040" and "genesis" not in a:
        err.append("genesis: required for net2040")
    if "preset" in a and a["preset"] not in PRESETS:
        err.append(f"preset: one of {', '.join(sorted(PRESETS))}")
    if "syncmode" in a and a["syncmode"] not in ("full", "snap"):
        err.append("syncmode: full or snap")
    if "maxpeers" in a and not (isinstance(a["maxpeers"], int) and 1 <= a["maxpeers"] <= 500):
        err.append("maxpeers: 1..500")
    if "nodename" in a and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(a["nodename"])):
        err.append("nodename: letters, digits, _ . - only")
    p = a.get("ports", {})
    if not isinstance(p, dict) or any(k not in PORTS for k in p):
        err.append(f"ports: keys {', '.join(PORTS)}")
    else:
        vals = list(p.values())
        if any(not (isinstance(v, int) and 1024 <= v <= 65535) for v in vals):
            err.append("ports: 1024..65535")
        elif len(set(vals)) != len(vals):
            err.append("ports: must be distinct")
    for k, v in a.items():
        if isinstance(v, str) and k not in ("datadir", "ethstats_secret_file", "genesis") and re.search(r"(?i)secret|password|0x[0-9a-f]{64}", v):
            err.append(f"{k}: looks like an inline secret; use a file reference")
    return err


def render(a):
    env = [f"# rendered by ops/xone-answers.py (#630) from answer file version 1; instance {a['instance']}",
           f"NETWORK={a['network']}", f"DATADIR={a['datadir']}"]
    if "genesis" in a:
        env.append(f"GENESIS={a['genesis']}")
    for k, var in (("nodename", "NODENAME"), ("syncmode", "SYNCMODE"), ("maxpeers", "MAXPEERS")):
        if k in a:
            env.append(f"{var}={a[k]}")
    for k in PORTS:
        if k in a.get("ports", {}):
            env.append(f"{PORTS[k]}={a['ports'][k]}")
    plan = [f"instance: {a['instance']} (systemd unit xone@{a['instance']})",
            f"network: {a['network']}", f"datadir: {a['datadir']}",
            f"preset: {a.get('preset', 'none')}" + (f" (copy ops/presets/{a['preset']}.env lines first)" if "preset" in a else ""),
            f"env file: /etc/xone/{a['instance']}.env (mode 600)"]
    if "ethstats_secret_file" in a:
        plan.append(f"ethstats secret: {a['ethstats_secret_file']} (holds ETHSTATS_SECRET=...; mode 600) is read by the drop-in below, never copied")
    out = "\n".join(plan) + "\n--- /etc/xone/%s.env ---\n" % a["instance"] + "\n".join(env) + "\n"
    if "ethstats_secret_file" in a:
        out += (f"--- /etc/systemd/system/xone@{a['instance']}.service.d/20-secret.conf ---\n"
                f"[Service]\nEnvironmentFile={a['ethstats_secret_file']}\n")
    return out


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("check", "render"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    try:
        a = json.load(open(sys.argv[2]))
    except (OSError, ValueError) as e:
        print(f"xone-answers: {sys.argv[2]}: {e}", file=sys.stderr)
        sys.exit(1)
    err = validate(a)
    if err:
        for e in err:
            print(f"xone-answers: {e}", file=sys.stderr)
        sys.exit(1)
    print("answers: valid" if sys.argv[1] == "check" else render(a), end="\n" if sys.argv[1] == "check" else "")


if __name__ == "__main__":
    main()
