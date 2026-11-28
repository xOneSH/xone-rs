#!/usr/bin/env python3
"""Port plan, firewall plan and listener exposure report for xone instances (#642 #647 #697).

  xone-ports.py plan  --state plan.json NAME [NAME...]   allocate and persist ports; reruns keep them
  xone-ports.py firewall --state plan.json NAME [--ssh-port N] [--tool ufw|nft]   print a plan, apply nothing
  xone-ports.py exposure --state plan.json [--apis eth,net]   read `ss -H -ltnu` of THIS host

Only the P2P port (TCP and UDP) is ever opened by the firewall plan. Everything else stays private.
"""
import json, os, socket, subprocess, sys

DEFAULTS = {"p2p": 30303, "http": 8545, "ws": 8546, "auth": 8551, "metrics": 6060}
PRIVATE = ("http", "ws", "auth", "metrics")
RISKY_APIS = {"admin", "debug", "personal", "miner", "txpool"}


def free(port, udp=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    try:
        s.bind(("0.0.0.0", port)); return True
    except OSError:
        return False
    finally:
        s.close()


def allocate(state, names, is_free=free):
    """state: {"version":1,"instances":{name:{kind:port}}}. Existing assignments are kept as they are."""
    inst = state.setdefault("instances", {})
    state.setdefault("version", 1)
    used = {p for v in inst.values() for p in v.values()}
    for n in names:
        if n in inst:
            continue
        got = {}
        for kind, base in DEFAULTS.items():
            p = base
            # TCP and UDP are checked separately; P2P needs both.
            while p in used or not is_free(p) or (kind == "p2p" and not is_free(p, True)):
                p += 1
            got[kind] = p; used.add(p)
        inst[n] = got
    return state


def firewall(ports, ssh_port=22, tool="ufw"):
    p = ports["p2p"]
    if tool == "ufw":
        return [f"# review first; apply by hand. SSH is allowed BEFORE the firewall is enabled.",
                f"ufw allow {ssh_port}/tcp", f"ufw allow {p}/tcp", f"ufw allow {p}/udp", "ufw enable",
                f"# rollback: ufw delete allow {p}/tcp; ufw delete allow {p}/udp   (keep the SSH rule)"]
    return ["# review first; load with `nft -c -f` (check) then `nft -f`. Table xone only; other tables are untouched.",
            "table inet xone {", "  chain input {", "    type filter hook input priority 0; policy accept;",
            f"    tcp dport {ssh_port} accept", "    ct state established,related accept",
            f"    tcp dport {p} accept", f"    udp dport {p} accept",
            "    # management ports stay closed to the network:",
            "    tcp dport { " + ", ".join(str(ports[k]) for k in PRIVATE) + " } iif != lo drop", "  }", "}",
            "# rollback: nft delete table inet xone"]


def parse_ss(text):
    out = []
    for l in text.splitlines():
        f = l.split()
        if len(f) < 5:
            continue
        addr, _, port = f[4].rpartition(":")
        if port.isdigit():
            out.append((f[0], addr.strip("[]"), int(port)))
    return out


def exposure(plan_ports, ss_text, apis=""):
    rep = []
    by_port = {v: k for k, v in plan_ports.items()}
    for proto, addr, port in parse_ss(ss_text):
        kind = by_port.get(port)
        if not kind:
            continue
        loop = addr.startswith("127.") or addr == "::1"
        if kind == "p2p":
            st = "ok"  # peering is meant to be public
        else:
            st = "ok" if loop else "EXPOSED"
        rep.append((st, f"{kind} {proto} {addr}:{port} " + ("loopback" if loop else "all or non-loopback")))
    if set(a.strip() for a in apis.split(",")) & RISKY_APIS:
        rep.append(("EXPOSED", "debug or admin API is enabled: " + apis))
    if not rep:
        rep.append(("unknown", "no planned port is listening"))
    return rep


def main(argv):
    if not argv or argv[0] not in ("plan", "firewall", "exposure"):
        print(__doc__); return 2
    cmd, rest = argv[0], argv[1:]
    opt = {}
    pos = []
    i = 0
    while i < len(rest):
        if rest[i].startswith("--"):
            opt[rest[i][2:]] = rest[i + 1]; i += 2
        else:
            pos.append(rest[i]); i += 1
    sp = opt.get("state")
    if not sp:
        print("--state is required"); return 2
    try:
        state = json.load(open(sp))
    except FileNotFoundError:
        state = {}
    if cmd == "plan":
        if not pos:
            print("name an instance"); return 2
        allocate(state, pos)
        tmp = sp + ".tmp"
        json.dump(state, open(tmp, "w"), indent=1); os.replace(tmp, sp)
        for n in pos:
            print(n, state["instances"][n])
        return 0
    name = pos[0] if pos else next(iter(state.get("instances", {})), None)
    if name not in state.get("instances", {}):
        print("unknown instance; run plan first"); return 1
    ports = state["instances"][name]
    if cmd == "firewall":
        ssh = int(opt.get("ssh-port") or (os.environ.get("SSH_CONNECTION", "").split() or [0, 0, 0, 22])[3])
        print("\n".join(firewall(ports, ssh, opt.get("tool", "ufw")))); return 0
    ss = subprocess.run(["ss", "-H", "-ltnu"], capture_output=True, text=True).stdout
    rep = exposure(ports, ss, opt.get("apis", ""))
    for st, m in rep:
        print(f"{st:8} {m}")
    return 1 if any(s == "EXPOSED" for s, _ in rep) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
