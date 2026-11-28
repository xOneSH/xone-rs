#!/usr/bin/env bash
# xone-runtime-check.sh (#632): is Docker (with Compose v2) ready for the xone container
# deployment? Diagnoses first; installs only on request.
#
#   ops/xone-runtime-check.sh             # report; exit 0 ready, 1 not ready
#   ops/xone-runtime-check.sh --install   # as root: install the distro packages, then report
#
# Checks: docker client present and >= 20.10, `docker compose` (v2) present, the daemon socket
# reachable by this user, docker group membership not yet active in this login, and conflicting
# runtime packages (docker.io with docker-ce, podman-docker). A healthy host is reported and left
# unchanged. Install commands per distro (Debian/Ubuntu, Fedora/RHEL family) come from
# /etc/os-release; --install runs exactly the printed command and nothing else. Adding a user to
# the docker group is never done for you (it grants root-equivalent access); the command is printed.
# DOCKER and OS_RELEASE override the docker command and /etc/os-release (tests).
set -euo pipefail

dk=${DOCKER:-docker}; osr=${OS_RELEASE:-/etc/os-release}; inst=0
[ "${1:-}" = --install ] && inst=1 || [ $# = 0 ] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
id_like=$( [ -r "$osr" ] && . "$osr" && echo "${ID:-} ${ID_LIKE:-}" || echo unknown)
case " $id_like " in
  *" debian "*|*" ubuntu "*) pkgcmd="apt-get update && apt-get install -y docker.io docker-compose-v2" ;;
  *" fedora "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*) pkgcmd="dnf install -y moby-engine docker-compose || dnf install -y docker-ce docker-ce-cli docker-compose-plugin" ;;
  *) pkgcmd="" ;;
esac
bad=0; say() { echo "$1"; }; no() { echo "MISSING $1"; bad=1; }

if [ $inst = 1 ]; then
  if command -v "$dk" >/dev/null && "$dk" compose version >/dev/null 2>&1; then say "install: docker and compose already present; nothing installed"
  else
    [ -n "$pkgcmd" ] || { echo "install: unsupported distro ($id_like); see https://docs.docker.com/engine/install/" >&2; exit 1; }
    [ "$(id -u)" = 0 ] || { echo "install: run as root: $pkgcmd" >&2; exit 1; }
    echo "install: $pkgcmd"; sh -c "$pkgcmd"
  fi
fi

if ! command -v "$dk" >/dev/null; then
  no "docker client not found"
else
  v=$("$dk" version --format '{{.Client.Version}}' 2>/dev/null || "$dk" --version 2>/dev/null | sed -n 's/.*version \([0-9.]*\).*/\1/p')
  maj=${v%%.*}; min=${v#*.}; min=${min%%.*}
  if [[ "$maj" =~ ^[0-9]+$ ]] && { [ "$maj" -gt 20 ] || { [ "$maj" = 20 ] && [ "${min:-0}" -ge 10 ]; }; }; then say "ok      docker client $v"
  else no "docker client ${v:-unknown} is older than 20.10"; fi
  if cv=$("$dk" compose version --short 2>/dev/null); then say "ok      docker compose $cv"
  else no "docker compose v2 plugin (\`docker compose\`); docker-compose v1 is not supported"; fi
  if "$dk" info >/dev/null 2>&1; then say "ok      daemon reachable as $(id -un)"
  else
    sock=${DOCKER_HOST:-unix:///var/run/docker.sock}; s=${sock#unix://}
    if [ -S "$s" ] && [ ! -w "$s" ]; then
      if id -nG "$(id -un)" 2>/dev/null | tr ' ' '\n' | grep -qx docker || getent group docker | grep -qE "[:,]$(id -un)(,|$)"; then
        if ! id -nG | tr ' ' '\n' | grep -qx docker; then no "you were added to the docker group, but this login predates it: log out and in (or: newgrp docker)"
        else no "socket $s not writable"; fi
      else no "no access to $s: sudo usermod -aG docker $(id -un), then log in again (docker group = root-equivalent)"; fi
    else no "daemon not running or socket $s missing: systemctl enable --now docker"; fi
  fi
fi
if command -v dpkg-query >/dev/null; then
  have() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
  have docker.io && have docker-ce && no "conflicting packages docker.io and docker-ce are both installed; remove one"
  have podman-docker && no "podman-docker provides a 'docker' shim; xone's compose files expect Docker"
fi
if [ $bad = 1 ]; then
  [ -n "$pkgcmd" ] && echo "install command for this distro ($id_like): $pkgcmd   (or rerun with --install as root)"
  echo "xone-runtime-check: not ready"; exit 1
fi
echo "xone-runtime-check: ready; nothing changed"
