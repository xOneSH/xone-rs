#!/usr/bin/env python3
"""Optional monitoring on/off without touching the node (#722). Plan by default; --yes runs the printed compose command.

  xone-monitoring.py enable  [--yes]    docker compose up -d for ops/grafana/docker-compose.yml
  xone-monitoring.py disable [--yes]    docker compose stop (containers stop; volumes with history are KEPT)

Never calls `down -v`, never touches the xone unit or its container. Prints the ports and disk budget first.
"""
import os, subprocess, sys

COMPOSE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "grafana", "docker-compose.yml")
ADDED = "adds 127.0.0.1:9090 (prometheus) and 127.0.0.1:3000 (grafana); metrics disk budget PROMETHEUS_RETENTION_SIZE (default 5GB) in volume prometheus-data"


def plan(action):
    base = ["docker", "compose", "-f", os.path.normpath(COMPOSE)]
    if action == "enable":
        return [ADDED, "re-enabling reuses the retained prometheus-data and grafana-data volumes"], base + ["up", "-d"]
    return ["removes no volume: history stays in prometheus-data and grafana-data", "the xone node is not stopped"], base + ["stop"]


def main(argv):
    if not argv or argv[0] not in ("enable", "disable"):
        print(__doc__); return 2
    notes, cmd = plan(argv[0])
    print("\n".join(notes)); print("command:", " ".join(cmd))
    if "--yes" in argv:
        return subprocess.call(cmd)
    print("plan only; add --yes to run")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
