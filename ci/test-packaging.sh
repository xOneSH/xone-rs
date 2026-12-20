#!/usr/bin/env bash
# Packaging checks: shellcheck, `systemd-analyze verify` on the unit template, the unit's
# contract lines, and the launcher's NETWORK presets (the launcher runs `echo` instead of xone).
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }

shellcheck ops/run-xone.sh ops/xone-instances.sh ops/xone-join-bundle.sh ops/xone-service.sh ops/xone-adopt.sh ops/xone-follower-backup.sh ops/xone-runtime-check.sh ops/xone-actionlog.sh ops/xone-health-watch.sh ops/xone-ssh-harden.sh ops/xone-uninstall.sh ops/xone-resync.sh ops/xone-storage-grow.sh ops/xone-storage.sh ops/xone-env-migrate.sh ops/xone-resource-plan.sh ops/xone-staging.sh ops/xone-monitoring.sh ops/xone-net-probe.sh ops/xone-disk-bench.sh ops/xone-why-stopped.sh ops/xone-support-bundle.sh ops/xone-exposure.sh ops/xone-logs.sh ops/xone-tunnel.sh ops/xone-firewall.sh ops/xone-version.sh ops/xone-images.sh ops/prepare-datadir.sh ops/xone-ports.sh ci/release.sh ci/test-release.sh ci/test-packaging.sh ci/package.sh ops/packaging/postinst && ok "shellcheck: ops/run-xone.sh ci/release.sh ci/test-release.sh ci/test-packaging.sh"

R=$(mktemp -d); trap 'rm -rf "$R"' EXIT
mkdir -p "$R/opt/xone" "$R/etc/systemd/system" "$R/usr/lib/systemd"
cp -r /usr/lib/systemd/system "$R/usr/lib/systemd/"          # the host's targets, so the unit's dependencies resolve
install -m755 ops/run-xone.sh "$R/opt/xone/run-xone.sh"; install -m755 /bin/true "$R/opt/xone/xone"
cp ops/xone@.service "$R/etc/systemd/system/"
out=$(systemd-analyze verify --root="$R" /etc/systemd/system/xone@apothem.service 2>&1) || fail "systemd-analyze verify: $out"
[ -z "$out" ] || fail "systemd-analyze verify printed: $out"
ok "systemd-analyze verify xone@apothem.service: no output, exit 0"

for l in 'EnvironmentFile=-/etc/xone/%i.env' 'Restart=on-failure' 'LimitNOFILE=65536' 'KillSignal=SIGTERM' 'TimeoutStopSec=15' 'NoNewPrivileges=true' 'ProtectSystem=full'; do
  grep -qxF "$l" ops/xone@.service || fail "unit lacks $l"
done
! grep -q '^ProtectSystem=strict\|^ReadOnlyPaths\|^ProtectHome=read-only' ops/xone@.service || fail "unit would make the datadir read-only"
ok "unit has the issue contract lines and no read-only datadir option"

launch() { env -i PATH="$PATH" HOME=/nonexistent XONE_BIN=echo DATADIR="$D/d" "$@" ops/run-xone.sh 2>"$D/err"; }
D=$(mktemp -d); trap 'rm -rf "$R" "$D"' EXIT
chk() { case "$out" in *"$1"*) ;; *) fail "$2: expected '$1' in: $out" ;; esac; }
out=$(launch NETWORK=apothem); chk "--apothem" apothem; chk "--bootnodes enode://" "apothem bootnodes"; chk "--identity xone-apothem-$(hostname -s)" nodename; chk "--authrpc.jwtsecret $D/d/jwt.hex" jwt
[ "$(wc -c < "$D/d/jwt.hex")" = 64 ] || fail "jwt.hex is not 64 chars"
[ "$(stat -c %a "$D/d/jwt.hex")" = 600 ] || fail "jwt.hex mode is not 600"
ok "apothem: profile flag, bootnodes from ops/bootnodes, NODENAME xone-apothem-<host>, jwt.hex created (64 chars, 0600)"
jwt=$(cat "$D/d/jwt.hex"); launch NETWORK=apothem >/dev/null; [ "$jwt" = "$(cat "$D/d/jwt.hex")" ] || fail "jwt.hex replaced on second start"
ok "jwt.hex kept on the second start"
out=$(launch NETWORK=xdcmainnet); chk "--xdcmainnet" mainnet; chk "xone-xdcmainnet-" nodename
out=$(launch NETWORK=mainnet); chk "--xdcmainnet" "alias mainnet"
out=$(launch NETWORK=xdc-devnet); chk "--xdcdevnet" "alias xdc-devnet"
out=$(launch NETWORK=xdcdevnet); chk "--xdcdevnet" devnet
ok "xdcmainnet, xdcdevnet and the xOneGo aliases (mainnet, xdc-devnet)"
out=$(launch NETWORK=net2040 GENESIS=/g.json BOOTNODES=enode://aa@1.2.3.4:1); chk "--override.genesis /g.json --networkid 2040" net2040; chk "--bootnodes enode://aa@1.2.3.4:1" "net2040 bootnodes"
! launch NETWORK=net2040 >/dev/null || fail "net2040 without GENESIS did not stop"
ok "net2040: chain id 2040, GENESIS required, BOOTNODES from the env"
out=$(launch NETWORK=apothem ETHSTATS_SECRET=s3cret); chk "--ethstats xone-apothem-$(hostname -s):s3cret@stats.xdcindia.com:443" ethstats
out=$(launch NETWORK=apothem); case "$out" in *--ethstats*) fail "ethstats without a secret" ;; esac; grep -q "ETHSTATS_SECRET is not set" "$D/err" || fail "no warning"
ok "ethstats: default host stats.xdcindia.com:443; no secret default (no --ethstats, warning on stderr)"
! grep -rIE '(^|[^A-Za-z_$])ETHSTATS_SECRET=\"?[A-Za-z0-9]{8,}|BEGIN (PGP|RSA|EC|OPENSSH) PRIVATE' ops Dockerfile Makefile ci/release.sh >/dev/null || fail "secret-like text in ops"
ok "no secret default in ops/, Dockerfile, Makefile, ci/release.sh"
# arguments keep their boundaries, EXTRA_ARGS is not glob-expanded, quotes in it are
# refused, and without NETWORK arguments run xone directly with no datadir
printf '#!/bin/sh\nfor a; do echo "<$a>"; done\n' > "$D/argv"; chmod +x "$D/argv"
out=$(cd "$D" && env -i PATH="$PATH" HOME=/nonexistent XONE_BIN="$D/argv" NETWORK=apothem DATADIR="$D/a" EXTRA_ARGS='--x *' "$OLDPWD/ops/run-xone.sh" --config "/e/my node.toml" '*' 2>/dev/null)
[ "$(echo "$out" | tail -5 | tr -d '\n')" = '<--x><*><--config></e/my node.toml><*>' ] || fail "argument boundaries: $out"
! env -i PATH="$PATH" XONE_BIN="$D/argv" NETWORK=apothem DATADIR="$D/a" EXTRA_ARGS="--c 'a b'" ops/run-xone.sh >/dev/null 2>&1 || fail "quoted EXTRA_ARGS accepted"
[ "$(env -i PATH="$PATH" XONE_BIN="$D/argv" DATADIR="$D/v" ops/run-xone.sh --version)" = '<--version>' ] && [ ! -e "$D/v" ] || fail "--version without NETWORK"
ok "launcher: exact argument boundaries, no globbing, quoted EXTRA_ARGS refused, --version without NETWORK"

# --- OS packages, built from a fake musl tarball (/bin/true is the "binary") ---
P=$(mktemp -d); trap 'rm -rf "$R" "$D" "$P"' EXIT
n=xone-9.9.9-linux-x86_64-musl; mkdir -p "$P/dist" "$P/t/$n"
install -m755 /bin/true "$P/t/$n/xone"; install -m755 ops/run-xone.sh "$P/t/$n/run-xone.sh"
install -m644 ops/xone@.service "$P/t/$n/xone@.service"; cp -r ops/bootnodes "$P/t/$n/bootnodes"; install -m644 LICENSE "$P/t/$n/LICENSE"; install -m644 LICENSING.md "$P/t/$n/LICENSING.md"; install -m644 NOTICE "$P/t/$n/NOTICE"; install -d "$P/t/$n/licenses/xone-xdcx-precompiles"; for f in NOTICE COPYING.LESSER COPYING; do install -m644 "crates/xone-xdcx-precompiles/$f" "$P/t/$n/licenses/xone-xdcx-precompiles/$f"; done; install -d "$P/t/$n/tools"; for t in ops/tools/xone-*; do install -m755 "$t" "$P/t/$n/tools/"; done; install -d "$P/t/$n/completions"; for c in xone.bash _xone xone.fish; do echo "# fake $c" > "$P/t/$n/completions/$c"; done; echo ".TH xone 1" > "$P/t/$n/xone.1"
tar -C "$P/t" -czf "$P/dist/$n.tar.gz" "$n"
XONE_DIST="$P/dist" SOURCE_DATE_EPOCH=1700000000 ci/package.sh >"$P/out" 2>&1 || fail "package.sh: $(cat "$P/out")"
deb=$P/dist/xone_9.9.9_amd64.deb; [ -f "$deb" ] || fail "no .deb"
mkdir "$P/x"; dpkg-deb -x "$deb" "$P/x"
cmp "$P/x/usr/bin/xone" "$P/t/$n/xone" || fail "packaged binary differs from the tarball binary"
ok "deb: binary is byte-equal to the tarball binary"
for pair in usr/share/bash-completion/completions/xone:completions/xone.bash usr/share/zsh/vendor-completions/_xone:completions/_xone usr/share/fish/vendor_completions.d/xone.fish:completions/xone.fish usr/share/man/man1/xone.1:xone.1; do
  cmp "$P/x/${pair%%:*}" "$P/t/$n/${pair##*:}" || fail "packaged ${pair%%:*} differs from the tarball's"
done
ok "deb: completions and man page are byte-equal to the tarball's"
for f in usr/lib/xone/run-xone.sh usr/lib/systemd/system/xone@.service usr/share/xone/bootnodes/apothem.txt usr/share/xone/apothem.env.example; do
  [ -f "$P/x/$f" ] || fail "deb lacks $f"
done
# every ops/tools/xone-* file is in the deb, executable, and `xone-ops` is on the PATH by a relative symlink
want=$(cd ops/tools && find . -maxdepth 1 -name "xone-*" -type f -printf "%f\n" | sort); got=$(cd "$P/x/usr/lib/xone/tools" && find . -maxdepth 1 -type f -printf "%f\n" | sort)
[ "$want" = "$got" ] || fail "packaged tools differ from ops/tools: $(diff <(echo "$want") <(echo "$got") | tr '\n' ' ')"
for t in $want; do [ -x "$P/x/usr/lib/xone/tools/$t" ] || fail "tool $t is not executable"; done
[ "$(readlink "$P/x/usr/bin/xone-ops")" = "../lib/xone/tools/xone-ops" ] || fail "xone-ops symlink"
[ "$("$P/x/usr/bin/xone-ops" list | sort)" = "$(echo "$want" | sed -e 's/^xone-//' -e 's/\.[a-z]*$//' | grep -v '^ops$' | sort)" ] || fail "xone-ops list differs from the packaged tools"
ok "deb: ops tools packaged (listed, executable), xone-ops reachable through the symlink"
grep -q '^Recommends: python3$' <(dpkg-deb -f "$deb") || fail "deb Recommends python3"
# shellcheck disable=SC2016
[ "$(dpkg-deb -W --showformat='${Package} ${Version} ${Architecture}' "$deb")" = "xone 9.9.9 amd64" ] || fail "deb control"
dpkg-deb -I "$deb" | grep -q postinst || fail "deb has no postinst"
# shellcheck disable=SC2016
[ "$(dpkg-deb -W --showformat='${Depends}' "$deb")" = "bash, coreutils, grep, passwd, libc-bin" ] || fail "deb Depends"
grep -q '^  - /usr/sbin/useradd$' ops/packaging/nfpm.yaml || fail "rpm does not depend on useradd"
dpkg-deb -I "$deb" | grep -qE 'prerm|postrm|preinst' && fail "deb has a stop-capable script"
# the only systemctl call is daemon-reload: it changes no running process
! grep -v '^#' ops/packaging/postinst | sed 's/systemctl daemon-reload//; s/systemd\/system//; s/command -v systemctl//' | grep -qE 'systemctl|service |invoke-rc|start|stop|restart' || fail "postinst touches a unit"
grep -q '^    systemctl daemon-reload || true$' ops/packaging/postinst || fail "postinst does not reload unit files"
ok "deb: layout, control, one script (postinst): daemon-reload only, no start, stop or restart"
mkdir -p "$P/root/usr/lib/systemd" "$P/root/etc/systemd/system"; cp -r /usr/lib/systemd/system "$P/root/usr/lib/systemd/"
install -d "$P/root/usr/bin" "$P/root/usr/lib/xone"; cp "$P/x/usr/bin/xone" "$P/root/usr/bin/"; cp "$P/x/usr/lib/xone/run-xone.sh" "$P/root/usr/lib/xone/"
cp "$P/x/usr/lib/systemd/system/xone@.service" "$P/root/etc/systemd/system/"
out=$(systemd-analyze verify --root="$P/root" /etc/systemd/system/xone@apothem.service 2>&1) || fail "verify packaged unit: $out"
[ -z "$out" ] || fail "verify packaged unit printed: $out"
grep -q '^ExecStart=/usr/lib/xone/run-xone.sh' "$P/x/usr/lib/systemd/system/xone@.service" || fail "unit ExecStart"
grep -qxF 'Environment=DATADIR=/var/lib/xone/%i' "$P/x/usr/lib/systemd/system/xone@.service" || fail "packaged unit DATADIR is not under /var/lib/xone"
[ "$(grep -n '^Environment=DATADIR' "$P/x/usr/lib/systemd/system/xone@.service" | cut -d: -f1)" -lt "$(grep -n '^EnvironmentFile=' "$P/x/usr/lib/systemd/system/xone@.service" | cut -d: -f1)" ] || fail "DATADIR default after EnvironmentFile"
ok "packaged unit: systemd-analyze verify clean, paths under /usr"
grep -q 'xone_9.9.9_amd64.deb' "$P/dist/repo/apt/dists/stable/main/binary-amd64/Packages" || fail "apt Packages"
grep -q 'main/binary-amd64/Packages' "$P/dist/repo/apt/dists/stable/Release" || fail "apt Release"
ok "apt repository layout: pool, Packages, Release"
if [ "${XONE_PKG_CONTAINERS:-0}" = 1 ]; then
  for img in debian:12-slim ubuntu:24.04; do
    docker run --rm -v "$P/dist:/d:ro" "$img" sh -ec '
      apt-get update -qq >/dev/null && apt-get install -y -qq /d/xone_9.9.9_amd64.deb >/dev/null
      getent passwd xone >/dev/null; test -d /var/lib/xone; test -d /etc/xone
      touch /etc/xone/keep.env; apt-get install -y -qq --reinstall /d/xone_9.9.9_amd64.deb >/dev/null; test -f /etc/xone/keep.env
      apt-get remove -y -qq xone >/dev/null; test ! -e /usr/bin/xone; test -d /var/lib/xone' || fail "container $img"
    ok "container $img: install, upgrade (reinstall) keeps /etc/xone, remove keeps the datadir"
  done
  ls "$P"/dist/*.rpm >/dev/null 2>&1 && docker run --rm -v "$P/dist:/d:ro" rockylinux:9 sh -ec '
    dnf install -y -q /d/xone-9.9.9.x86_64.rpm; getent passwd xone >/dev/null; test -d /var/lib/xone
    dnf remove -y -q xone; test ! -e /usr/bin/xone' && ok "container rockylinux:9: install and remove"
fi
# port plans never collide, are stable, and are only replaced on request
PF="$D/ports.tsv"; xp() { XONE_PORTS_FILE="$PF" ops/xone-ports.sh "$@"; }
a=$(xp plan a) && b=$(xp plan b) && [ "$(xp plan a)" = "$a" ] || fail "port plan not stable"
[ "$(echo "$a" "$b" | tr ' ' '\n' | grep -E '^[0-9]+$' | sort | uniq -d)" = "" ] || fail "port plans collide: $a / $b"
[ "$(xp env b | grep -c '^[A-Z0-9_]*_PORT=[0-9]*$')" = 5 ] || fail "port env"
xp remove a && c=$(xp plan c) && [ "${c#c }" = "${a#a }" ] || fail "freed slot not reused"
! xp plan 'x y' >/dev/null 2>&1 || fail "bad instance name accepted"
w=$(env -i PATH="$PATH" XONE_BIN="$D/argv" NETWORK=apothem DATADIR="$D/w" WS_PORT=8556 METRICS_PORT=6061 ops/run-xone.sh 2>/dev/null | paste -sd' ')
case "$w" in *"<--ws.port> <8556>"*"<--metrics.port> <6061>"*) ;; *) fail "WS_PORT/METRICS_PORT not passed";; esac
ok "port plan: distinct slots, stable, freed slot reused, ports reach the launcher"
# the bind-mount helper previews, refuses system paths and foreign directories
! ops/prepare-datadir.sh /etc >/dev/null 2>&1 || fail "prepare-datadir accepted /etc"
ops/prepare-datadir.sh "$D/pd" | grep -q 'would run:  chown -R 10001:10001' && [ ! -e "$D/pd" ] || fail "prepare-datadir preview"
mkdir "$D/pf" && touch "$D/pf/other" && ! ops/prepare-datadir.sh "$D/pf" >/dev/null 2>&1 || fail "prepare-datadir accepted a foreign directory"
ok "prepare-datadir: preview changes nothing, system and foreign paths refused"
# image cleanup lists only xone-labelled images, keeps used and rollback ones, previews
cat > "$D/docker" <<'STUB'
#!/bin/sh
case "$1" in
  ps) echo "sha256:bbbb" ;;
  images) case "$*" in *title=xone*) printf 'sha256:aaaa 2026-11-01 10:00:00 +0000 UTC|xone:1.0\nsha256:bbbb 2026-10-01 10:00:00 +0000 UTC|xone:0.9\nsha256:cccc 2026-11-10 10:00:00 +0000 UTC|xone:1.1\nsha256:dddd 2026-09-01 10:00:00 +0000 UTC|xone:0.8\n' ;; *) echo "sha256:ffff 2026-01-01 00:00:00 +0000 UTC|other:1" ;; esac ;;
  rmi) echo "$2" >> "$RMLOG" ;;
esac
STUB
chmod +x "$D/docker"
out=$(DOCKER="$D/docker" RMLOG="$D/rm" ops/xone-images.sh)
grep -q '^remove  dddd' <<<"$out" && ! grep -q 'other\|remove  \(aaaa\|bbbb\|cccc\)' <<<"$out" && [ ! -e "$D/rm" ] || fail "xone-images preview: $out"
DOCKER="$D/docker" RMLOG="$D/rm" ops/xone-images.sh --apply >/dev/null && [ "$(cat "$D/rm")" = dddd ] || fail "xone-images apply"
ok "xone-images: only labelled, unused, beyond-rollback images are removed"
# a process whose binary was replaced is stale (exit 1); no RPC is incomplete (exit 3)
cp "$(command -v sleep)" "$D/xone"; "$D/xone" 30 & vp=$!; sleep 0.2
rm "$D/xone"; cp "$(command -v sleep)" "$D/xone"
rc=0; XONE_BIN="$D/xone" ops/xone-version.sh --pid $vp --rpc http://127.0.0.1:1 >/dev/null || rc=$?
kill $vp 2>/dev/null; [ $rc = 1 ] || fail "xone-version: replaced binary not stale (rc $rc)"
sleep 30 & vp=$!; rc=0; XONE_BIN="$D/xone" ops/xone-version.sh --pid $vp --rpc http://127.0.0.1:1 >/dev/null || rc=$?
kill $vp 2>/dev/null; [ $rc = 3 ] || fail "xone-version: missing RPC not incomplete (rc $rc)"
ok "xone-version: stale process and incomplete result detected"
# the firewall plan opens p2p tcp+udp and the session's ssh port first, never management ports
printf 'P2P_PORT=30304\nHTTP_PORT=8555\n' > "$D/fw.env"
fw=$(SSH_CONNECTION="1.2.3.4 5 6.7.8.9 2222" XONE_ENV_DIR="$D" ops/xone-firewall.sh fw)
[ "$(grep '^ufw allow' <<<"$fw" | head -1)" = "ufw allow 2222/tcp comment 'ssh (keep first)'" ] || fail "firewall: ssh not first"
grep -q '^ufw allow 30304/tcp' <<<"$fw" && grep -q '^ufw allow 30304/udp' <<<"$fw" || fail "firewall: p2p"
! grep -E '^ufw allow (8555|8546|8551|6060)' <<<"$fw" || fail "firewall: management port opened"
ok "firewall plan: ssh first, p2p public, management private"
# the tunnel forwards loopback to loopback, refuses a busy local port, closes only its own
printf '#!/bin/sh\necho "$*" >> "%s/sshlog"\nfor a; do case "$a" in *.sock) touch "$a";; esac; done\n' "$D" > "$D/ssh"; chmod +x "$D/ssh"
tn() { XONE_TUNNEL_DIR="$D/tn" SSH="$D/ssh" ops/xone-tunnel.sh "$@"; }
tn open u@h --local-port 18777 >/dev/null && grep -q -- '-L 127.0.0.1:18777:127.0.0.1:8545 u@h' "$D/sshlog" || fail "tunnel open"
! tn open u@h --local-port 18777 >/dev/null 2>&1 || fail "tunnel opened twice"
tn close u@h --local-port 18777 >/dev/null && [ -z "$(tn list)" ] || fail "tunnel close"
ok "ssh tunnel: loopback forward, no duplicate, close removes only its own"
# one time filter for both runtimes, bounded output, secrets redacted
printf '#!/bin/sh\necho "ARGS: $*"\necho "--ethstats=n:s3cr3t@stats:443 Bearer abc password=pw1"\n' > "$D/logsrc"; chmod +x "$D/logsrc"
lj=$(JOURNALCTL="$D/logsrc" ops/xone-logs.sh apothem --since 10m)
ld=$(DOCKER="$D/logsrc" ops/xone-logs.sh --container c --since 10m)
grep -q -- '-u xone@apothem --since @[0-9]' <<<"$lj" && grep -q -- 'logs --since 20[0-9-]*T' <<<"$ld" || fail "logs: time filter"
! grep -q 's3cr3t\|abc\|pw1' <<<"$lj$ld" || fail "logs: secret not redacted"
[ "$(JOURNALCTL="$D/logsrc" ops/xone-logs.sh x --max-bytes 10 | wc -c)" -le 10 ] || fail "logs: not bounded"
ok "logs: same --since for systemd and docker, bounded, redacted"
# loopback vs public listeners, p2p expected, public management namespaces flagged
sh -c 'sleep 30; :' x --ws.api eth,debug & ep=$!; sleep 0.2
printf '#!/bin/sh\necho "tcp LISTEN 0 1 0.0.0.0:30303 0.0.0.0:* users:((\\"xone\\",pid=%s,fd=9))"\necho "tcp LISTEN 0 1 127.0.0.1:8545 0.0.0.0:* users:((\\"xone\\",pid=%s,fd=10))"\n' $ep $ep > "$D/ss1"; chmod +x "$D/ss1"
sed 's/127.0.0.1:8545/0.0.0.0:8546/' "$D/ss1" > "$D/ss2"; chmod +x "$D/ss2"
SS="$D/ss1" DOCKER=/nonexistent ops/xone-exposure.sh --pid $ep >/dev/null || fail "exposure: loopback rpc flagged"
ex=$(SS="$D/ss2" DOCKER=/nonexistent ops/xone-exposure.sh --pid $ep) && fail "exposure: public ws not flagged"
grep -q 'MANAGE' <<<"$ex" || fail "exposure: debug on public ws not flagged"
kill $ep 2>/dev/null || true
ok "exposure: loopback ok, public ws and its debug namespace flagged"
# the support bundle holds no secret fixture, skips key material, is 0600 and capped
mkdir -p "$D/sb/dd/keystore" "$D/sb/dd/xone/safety" && echo SECRETKEY > "$D/sb/dd/keystore/k"
printf 'DATADIR=%s/sb/dd\nETHSTATS_SECRET=topsecret\nEXTRA_ARGS=--ethstats n:hunter2@s:443\n' "$D" > "$D/sb/t.env"
printf '#!/bin/sh\necho "args $* password=pw123"\n' > "$D/sb/xone"; chmod +x "$D/sb/xone"
XONE_BIN="$D/sb/xone" XONE_ENV_DIR="$D/sb" JOURNALCTL=/bin/echo ops/xone-support-bundle.sh t --out "$D/sb/b.tgz" >/dev/null
mkdir "$D/sb/x" && tar -C "$D/sb/x" -xzf "$D/sb/b.tgz"
! grep -rqE 'topsecret|hunter2|pw123|SECRETKEY|keystore' "$D/sb/x" && [ "$(stat -c %a "$D/sb/b.tgz")" = 600 ] || fail "support bundle leaks or is not 0600"
! XONE_BIN="$D/sb/xone" XONE_ENV_DIR="$D/sb" JOURNALCTL=/bin/echo ops/xone-support-bundle.sh t --out "$D/sb/c.tgz" --max-bytes 10 >/dev/null 2>&1 && [ ! -e "$D/sb/c.tgz" ] || fail "support bundle size cap"
ok "support bundle: redacted, no key material, 0600, size-capped"
# fixture incidents map to distinct causes, an unreadable journal is explicit, args redacted
printf '#!/bin/sh\necho "xone: failed --ethstats n:sec123@h:1"\n' > "$D/wj"; chmod +x "$D/wj"
ws() { printf '#!/bin/sh\nprintf "ActiveState=failed\\nResult=%s\\nExecMainStatus=%s\\nExecMainCode=%s\\nNRestarts=0\\n"\n' "$1" "$2" "$3" > "$D/ws"; chmod +x "$D/ws"
  SYSTEMCTL="$D/ws" JOURNALCTL="${4:-$D/wj}" ops/xone-why-stopped.sh a; }
causes=$(for c in "exit-code 2 1" "exit-code 4 1" "oom-kill 9 2" "signal 11 2" "success 0 1"; do ws $c | sed -n 's/^cause: \([a-z ]*\):.*/\1/p'; done | sort -u | wc -l)
[ "$causes" = 5 ] || fail "why-stopped: causes not distinct ($causes)"
wo=$(ws exit-code 1 1); ! grep -q sec123 <<<"$wo" || fail "why-stopped: secret not redacted"
printf '#!/bin/sh\necho "No journal files were opened due to insufficient permissions."\n' > "$D/wj2"; chmod +x "$D/wj2"
wo=$(ws exit-code 1 1 "$D/wj2"); grep -q 'journal not readable' <<<"$wo" || fail "why-stopped: journal permission not explicit"
ok "why-stopped: distinct causes, redacted, journal permission explicit"
# the disk benchmark reports device, workload and limits, and leaves only what was there
mkdir "$D/bench" && echo keep > "$D/bench/chain.mdbx"
bo=$(ops/xone-disk-bench.sh "$D/bench" --size 16 || true)
grep -q '^device ' <<<"$bo" && grep -q '^workload ' <<<"$bo" && grep -q '^limits ' <<<"$bo" || fail "disk bench report"
[ "$(ls -A "$D/bench")" = chain.mdbx ] && [ "$(cat "$D/bench/chain.mdbx")" = keep ] || fail "disk bench touched or left files"
ok "disk bench: device, workload and limits reported; scratch removed, existing files untouched"
# the network probe calls an unreachable target unreachable and fails, without hanging
rc=0; po=$(timeout 30 ops/xone-net-probe.sh --url http://127.0.0.1:1/x --time 5) || rc=$?
[ $rc = 1 ] && grep -q '^unreachable download' <<<"$po" || fail "net probe unreachable ($rc)"
ok "net probe: unreachable target reported, exit 1"
# monitoring on/off touches only the monitoring project, keeps history unless purged
cp -r ops "$D/mops" && rm -f "$D/mops/grafana/grafana_admin_password" "$D/mops/grafana/.monitoring-state"
printf '#!/bin/sh\necho "$*" >> "%s/mlog"\n' "$D" > "$D/fdocker" && chmod +x "$D/fdocker"
rc=0; DOCKER="$D/fdocker" "$D/mops/xone-monitoring.sh" enable --yes >/dev/null 2>&1 || rc=$?
[ $rc = 1 ] && [ ! -e "$D/mlog" ] || fail "monitoring enable without password must refuse"
echo pw > "$D/mops/grafana/grafana_admin_password"
mo=$(DOCKER="$D/fdocker" "$D/mops/xone-monitoring.sh" enable --yes)
grep -q '127.0.0.1:9090' <<<"$mo" && grep -q '^disk: ' <<<"$mo" || fail "monitoring plan lacks ports/disk"
rc=0; DOCKER="$D/fdocker" "$D/mops/xone-monitoring.sh" disable --purge >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] || fail "purge without --yes"
DOCKER="$D/fdocker" "$D/mops/xone-monitoring.sh" disable --yes >/dev/null
[ "$(cat "$D/mlog")" = "$(printf 'compose -f %s up -d\ncompose -f %s down' "$D/mops/grafana/docker-compose.yml" "$D/mops/grafana/docker-compose.yml")" ] \
  || fail "monitoring docker calls: $(cat "$D/mlog")"
grep -q '^enabled=no' "$D/mops/grafana/.monitoring-state" || fail "monitoring state"
ok "monitoring helper: plan shows ports/disk, refusals, down keeps volumes, node untouched"
# staging cleanup removes only stale installer/snapshot staging, keeps fresh, resumable and chain files
S="$D/stg"; mkdir -p "$S/r/versions/1.0.0" "$S/r/.incoming.old" "$S/r/.incoming.new" "$S/dd"
echo c > "$S/dd/chain.mdbx"; echo k > "$S/dd/nodekey"; echo s > "$S/dd/snapshot.part"; echo v > "$S/dd/snapshot-verify-999998.part"
ln -s "$S/r/versions/1.0.0" "$S/link.new.999999"; touch -d '-3 hours' "$S/r/.incoming.old" "$S/dd/"*; touch -h -d '-3 hours' "$S/link.new.999999"
so=$(ops/xone-staging.sh --root "$S/r" --link "$S/link" --datadir "$S/dd")
grep -q 'stale .*incoming.old' <<<"$so" && grep -q 'keep .*incoming.new' <<<"$so" && [ -d "$S/r/.incoming.old" ] || fail "staging preview: $so"
ops/xone-staging.sh --root "$S/r" --link "$S/link" --datadir "$S/dd" --clean >/dev/null
[ ! -e "$S/r/.incoming.old" ] && [ ! -L "$S/link.new.999999" ] && [ ! -e "$S/dd/snapshot-verify-999998.part" ] || fail "staging not cleaned"
[ -d "$S/r/.incoming.new" ] && [ -d "$S/r/versions/1.0.0" ] && [ -f "$S/dd/chain.mdbx" ] && [ -f "$S/dd/nodekey" ] && [ -f "$S/dd/snapshot.part" ] || fail "staging cleanup removed a kept file"
ok "staging cleanup: preview changes nothing; only stale staging removed"
# resource plan separates steady and peak disk, monitoring raises it, missing evidence is unknown
r1=$(ops/xone-resource-plan.sh --network apothem || true); r2=$(ops/xone-resource-plan.sh --network apothem --monitoring || true)
grep -q '^node  *unknown' <<<"$r1" && grep -q 'verdict: unknown' <<<"$r1" || fail "resource plan unknown: $r1"
s1=$(sed -n 's/^total: steady \([0-9]*\) MiB, peak \([0-9]*\).*/\1 \2/p' <<<"$r1"); s2=$(sed -n 's/^total: steady \([0-9]*\) MiB, peak \([0-9]*\).*/\1 \2/p' <<<"$r2")
[ "${s2% *}" -gt "${s1% *}" ] && [ "${s2#* }" -gt "${s2% *}" ] || fail "resource plan monitoring/peak: $s1 / $s2"
ok "resource plan: steady vs peak disk, monitoring changes the estimate, unknowns labelled"
# env migration renames GETH_* once, keeps comments, reports conflicts/unknowns first, never prints values
E="$D/mig.env"; printf '# mine\nNETWORK=mainnet\nGETH_MAXPEERS=25 # low\nGETH_HTTP_API=eth\nXONE_HTTP_API=eth,net\nFOO=1\nETHSTATS_SECRET=s3cret\n' > "$E"
cp "$E" "$D/mig.orig"; rc=0; eo=$(ops/xone-env-migrate.sh "$E" --apply 2>&1) || rc=$?
[ $rc = 1 ] && cmp -s "$E" "$D/mig.orig" && grep -q '^conflict GETH_HTTP_API' <<<"$eo" && grep -q '^unknown  FOO' <<<"$eo" || fail "env migrate conflict: $eo"
sed -i /GETH_HTTP_API/d "$E"; eo=$(ops/xone-env-migrate.sh "$E" --apply)
grep -qx 'XONE_MAXPEERS=25 # low' "$E" && grep -qx '# mine' "$E" && grep -qx 'NETWORK=mainnet' "$E" && ! grep -q s3cret <<<"$eo" || fail "env migrate apply: $eo"
ls "$D"/mig.env.bak-* >/dev/null || fail "env migrate backup"
eo=$(ops/xone-env-migrate.sh "$E" --apply); grep -q 'nothing to migrate' <<<"$eo" && [ "$(ls "$D"/mig.env.bak-* | wc -l)" = 1 ] || fail "env migrate not idempotent"
ok "env migrate: conflicts refused first, rename once with backup, comments kept, values not printed"
# the storage guard makes xone@ require its mount; preview writes nothing; bad input refused
if [ -d /dev/shm ] && mountpoint -q /dev/shm; then
  SD="$D/systemd"; go=$(SYSTEMD_DIR="$SD" ops/xone-storage.sh guard apothem /dev/shm); [ ! -e "$SD" ] || fail "storage guard preview wrote"
  SYSTEMD_DIR="$SD" ops/xone-storage.sh guard apothem /dev/shm --apply >/dev/null
  grep -qx 'RequiresMountsFor=/dev/shm' "$SD/xone@apothem.service.d/10-storage.conf" && grep -qx 'ExecStartPre=/usr/bin/mountpoint -q /dev/shm' "$SD/xone@apothem.service.d/10-storage.conf" || fail "storage guard drop-in"
fi
rc=0; ops/xone-storage.sh guard apothem relative/dir >/dev/null 2>&1 || rc=$?; [ $rc = 2 ] || fail "storage guard relative path ($rc)"
rc=0; po=$(ops/xone-storage.sh plan /dev/shm/x) || rc=$?; [ $rc = 1 ] && grep -q 'warn: tmpfs' <<<"$po" || fail "storage plan tmpfs ($rc)"
ok "storage: guard drop-in requires the mount, preview writes nothing, tmpfs refused"
# the LVM growth plan names the exact device and stops on ambiguity or a shrink (stub LVM tools)
rc=0; ops/xone-storage-grow.sh "$D" --add -5G >/dev/null 2>&1 || rc=$?; [ $rc = 2 ] || fail "storage grow accepted a shrink"
case "$(df -PT "$D" | awk 'NR==2 { print $2 }')" in ext4|xfs)
  LB="$D/lvmstub"; mkdir -p "$LB"
  printf '#!/bin/sh\necho "  data|xone|/dev/data/xone|/dev/mapper/data-xone|abc-123|500.00"\n' > "$LB/lvs"
  printf '#!/bin/sh\ncase "$*" in *vg_free*) echo "  200.00";; *) echo "  data"; [ -n "${DUPVG:-}" ] && echo "  data";; esac; exit 0\n' > "$LB/vgs"
  chmod +x "$LB/lvs" "$LB/vgs"
  go=$(PATH="$LB:$PATH" ops/xone-storage-grow.sh "$D" --add 100G)
  grep -q '^  lvextend -L +100G /dev/data/xone$' <<<"$go" && grep -q 'LV uuid abc-123' <<<"$go" || fail "storage grow plan: $go"
  rc=0; PATH="$LB:$PATH" DUPVG=1 ops/xone-storage-grow.sh "$D" --add 100G >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] || fail "storage grow ambiguous vg" ;;
esac
ok "storage grow: exact device in plan; shrink and ambiguous volume group stop it"
# resync quarantines chain data only, keeps custody files, refuses a held LOCK, restores
R="$D/rs"; mkdir -p "$R/keystore" "$R/xone/safety" "$R/xone/static"
echo k > "$R/nodekey"; echo a > "$R/keystore/UTC"; echo m > "$R/xone-chain.json"; echo s > "$R/xone/safety/rec"
echo c > "$R/xone/chain.mdbx"; echo h > "$R/xone/static/h.seg"; touch "$R/LOCK"
ro=$(ops/xone-resync.sh "$R"); grep -q '^chain  xone/chain.mdbx' <<<"$ro" && grep -q '^keep   xone/safety' <<<"$ro" && [ -f "$R/xone/chain.mdbx" ] || fail "resync preview: $ro"
if command -v flock >/dev/null; then
  flock -o "$R/LOCK" sleep 2 & fp=$!; sleep 0.3
  rc=0; ops/xone-resync.sh "$R" --apply >/dev/null 2>&1 || rc=$?; kill $fp 2>/dev/null; wait $fp 2>/dev/null || true
  [ $rc = 1 ] && [ -f "$R/xone/chain.mdbx" ] || fail "resync ran with LOCK held ($rc)"
fi
ops/xone-resync.sh "$R" --apply >/dev/null
[ ! -e "$R/xone/chain.mdbx" ] && [ ! -e "$R/xone-chain.json" ] && [ -f "$R/nodekey" ] && [ -f "$R/keystore/UTC" ] && [ -f "$R/xone/safety/rec" ] || fail "resync apply"
ops/xone-resync.sh "$R" --restore "$(ls -d "$R"/.resync-quarantine-*)" >/dev/null
[ "$(cat "$R/xone/chain.mdbx")" = c ] && [ -f "$R/xone/static/h.seg" ] && [ -z "$(ls -d "$R"/.resync-quarantine-* 2>/dev/null)" ] || fail "resync restore"
ok "resync: chain data quarantined and restorable, custody files kept, held LOCK refused"
# uninstall removes only managed software, keeps env files and datadirs, leaves other units alone
U="$D/un"; mkdir -p "$U/r/versions/1.0" "$U/sd/multi-user.target.wants" "$U/sd/xone@apothem.service.d" "$U/etc" "$U/data"
ln -s "$U/r/versions/1.0" "$U/link"; ln -s /x "$U/sd/multi-user.target.wants/xone@apothem.service"; ln -s /x "$U/sd/multi-user.target.wants/nginx.service"
echo a > "$U/sd/xone@apothem.service.d/10-storage.conf"; echo b > "$U/sd/xone@apothem.service.d/my.conf"; echo "DATADIR=$U/data" > "$U/etc/apothem.env"; echo k > "$U/data/nodekey"
printf '#!/bin/sh\necho "$*" >> "%s/sclog"\n' "$U" > "$U/sc"; chmod +x "$U/sc"
ue() { XONE_ROOT="$U/r" XONE_LINK="$U/link" SYSTEMD_DIR="$U/sd" XONE_ETC="$U/etc" SYSTEMCTL="$U/sc" ops/xone-uninstall.sh "$@"; }
uo=$(ue); [ -d "$U/r" ] && grep -q "^keep   $U/data" <<<"$uo" && grep -q '^stop+disable xone@apothem.service' <<<"$uo" || fail "uninstall plan: $uo"
ue --apply >/dev/null
[ ! -e "$U/r" ] && [ ! -L "$U/link" ] && [ ! -e "$U/sd/xone@apothem.service.d/10-storage.conf" ] || fail "uninstall did not remove managed files"
[ -f "$U/data/nodekey" ] && [ -f "$U/etc/apothem.env" ] && [ -f "$U/sd/xone@apothem.service.d/my.conf" ] && [ -L "$U/sd/multi-user.target.wants/nginx.service" ] || fail "uninstall removed a kept file"
! grep -q nginx "$U/sclog" || fail "uninstall touched another unit"
ok "uninstall: managed software removed, data/keys/env and other units kept"
# SSH hardening refuses a lockout, is idempotent, restores on a failed sshd -t, rolls back only its files
H="$D/sshharden"; mkdir -p "$H/etc/sshd_config.d" "$H/f2b" "$H/home/.ssh"; echo 'Include /etc/ssh/sshd_config.d/*.conf' > "$H/etc/sshd_config"
printf '#!/bin/sh\nexit ${SSHD_RC:-0}\n' > "$H/sshd"; chmod +x "$H/sshd"; echo mine > "$H/etc/sshd_config.d/10-own.conf"
he() { SSH_ETC="$H/etc" F2B_ETC="$H/f2b" SSHD="$H/sshd" SSH_HOME="$H/home" ops/xone-ssh-harden.sh "$@"; }
rc=0; he apply --user ci >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] && [ ! -e "$H/etc/sshd_config.d/50-xone-hardening.conf" ] || fail "ssh harden without authorized_keys"
echo 'ssh-ed25519 AAAA ci' > "$H/home/.ssh/authorized_keys"
he apply --user ci >/dev/null; c1=$(cat "$H/etc/sshd_config.d/50-xone-hardening.conf")
ho=$(he apply --user ci); grep -q '^unchanged .*50-xone-hardening.conf' <<<"$ho" || fail "ssh harden not idempotent"
rc=0; SSHD_RC=1 he apply --user other >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] && [ "$(cat "$H/etc/sshd_config.d/50-xone-hardening.conf")" = "$c1" ] || fail "ssh harden failed sshd -t not restored"
he rollback >/dev/null
[ ! -e "$H/etc/sshd_config.d/50-xone-hardening.conf" ] && [ ! -e "$H/f2b/jail.d/xone-sshd.local" ] && [ -f "$H/etc/sshd_config.d/10-own.conf" ] || fail "ssh harden rollback"
ok "ssh harden: lockout refused, idempotent, failed validation restored, rollback removes only its files"
# health watcher sends one event per debounced transition and never prints the URL
W="$D/hw"; mkdir -p "$W"; echo "http://127.0.0.1:18733/hook?token=SECRET" > "$W/url"
python3 ci/fixtures/health_seq_server.py 18733 200,200,503,503,503,200,503,200,200,200 "$W/posts" & hs=$!; sleep 0.5
wo=$(XONE_WATCH_ONCE=10 ops/xone-health-watch.sh --webhook-file "$W/url" --instance ci --url http://127.0.0.1:18733/readyz --interval 0 --debounce 2 2>&1 || true)
kill $hs 2>/dev/null || true
[ "$(grep -o '"event":"[a-z]*"' "$W/posts" | paste -sd, -)" = '"event":"unhealthy","event":"recovered"' ] || fail "health watch events: $(cat "$W/posts" 2>/dev/null)"
! grep -q SECRET <<<"$wo" || fail "health watch printed the webhook URL"
ok "health watch: one event per debounced transition, URL not printed"
# action log records who/what/outcome with file digests, keeps failures, redacts secrets
AL="$D/al"; echo a > "$D/alf"
XONE_ACTIONLOG_DIR="$AL" ops/xone-actionlog.sh run ci --watch "$D/alf" -- sh -c "echo b > '$D/alf'" x --password pw1 ETHSTATS_SECRET=zz9 >/dev/null
rc=0; XONE_ACTIONLOG_DIR="$AL" ops/xone-actionlog.sh run ci -- false || rc=$?; [ $rc = 1 ] || fail "action log lost the exit code"
python3 -c 'import json,sys; r=[json.loads(l) for l in open(sys.argv[1])]; e=[x for x in r if x["phase"]=="end"]; assert len(r)==4 and e[0]["before"]!=e[0]["after"] and e[1]["outcome"]=="failed" and r[0]["by"]' "$AL/ci.log" || fail "action log records"
! grep -q 'pw1\|zz9' "$AL/ci.log" || fail "action log holds a secret"
ok "action log: who/when/outcome and digests recorded, failures kept, secrets redacted"
# runtime check passes a healthy docker unchanged and diagnoses old docker / missing compose first
RT="$D/rt"; mkdir -p "$RT"; printf 'ID=ubuntu\nID_LIKE=debian\n' > "$RT/os"
printf '#!/bin/sh\ncase "$1 $2" in "version --format") echo 24.0.7;; "compose version") echo 2.24.0;; "info "*) exit 0;; esac\n' > "$RT/good"
printf '#!/bin/sh\ncase "$1 $2" in "version --format") echo 19.03.1;; *) exit 1;; esac\n' > "$RT/old"; chmod +x "$RT/good" "$RT/old"
DOCKER="$RT/good" OS_RELEASE="$RT/os" ops/xone-runtime-check.sh | grep -q 'ready; nothing changed' || fail "runtime check healthy"
rc=0; ro=$(DOCKER="$RT/old" OS_RELEASE="$RT/os" ops/xone-runtime-check.sh) || rc=$?
[ $rc = 1 ] && grep -q 'older than 20.10' <<<"$ro" && grep -q 'compose v2' <<<"$ro" && grep -q 'apt-get install -y docker.io' <<<"$ro" || fail "runtime check diagnosis: $ro"
ok "runtime check: healthy host unchanged; old docker and missing compose diagnosed with the distro command"
# follower backup excludes custody files, rehearsal restores into a new dir, truncation stops it first
FB="$D/fb"; mkdir -p "$FB/dd/xone"; echo '{"chain_id":51,"genesis_hash":"0xabc"}' > "$FB/dd/xone-chain.json"
echo c > "$FB/dd/xone/chain.mdbx"; echo k > "$FB/dd/nodekey"; (cd "$FB/dd" && find . -type f -exec sha256sum {} + | sort) > "$FB/before"
ops/xone-follower-backup.sh backup "$FB/dd" "$FB/bk" >/dev/null
! tar -tf "$FB/bk/chain.tar" | grep -q nodekey || fail "follower backup holds the nodekey"
ops/xone-follower-backup.sh rehearse "$FB/bk" "$FB/new" >/dev/null && [ "$(cat "$FB/new/xone/chain.mdbx")" = c ] || fail "follower rehearsal"
cp -r "$FB/bk" "$FB/bk2"; truncate -s -10 "$FB/bk2/chain.tar"
rc=0; ops/xone-follower-backup.sh rehearse "$FB/bk2" "$FB/new2" >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] && [ ! -e "$FB/new2" ] || fail "truncated backup restored"
[ "$( (cd "$FB/dd" && find . -type f -exec sha256sum {} + | sort))" = "$(cat "$FB/before")" ] || fail "follower backup changed the datadir"
mkdir -p "$FB/dd/xone/safety"; rc=0; ops/xone-follower-backup.sh backup "$FB/dd" "$FB/bk3" >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] || fail "signer datadir backed up"
ok "follower backup: custody excluded, rehearsal restores, truncation stops first, original untouched, signer refused"
# adoption records an instance without touching the datadir, rejects conflicting owners
AD="$D/adopt"; mkdir -p "$AD/dd" "$AD/etc" "$AD/sd"; echo '{"chain_id":51,"genesis_hash":"0xabc"}' > "$AD/dd/xone-chain.json"; echo k > "$AD/dd/nodekey"
echo "DATADIR=$AD/dd" > "$AD/etc/apothem.env"; h0=$( (cd "$AD/dd" && sha256sum ./*) )
ae() { XONE_ETC="$AD/etc" SYSTEMD_DIR="$AD/sd" ops/xone-adopt.sh "$@"; }
ae "$AD/dd" --instance apothem >/dev/null && [ ! -e "$AD/etc/instances" ] || fail "adopt plan wrote"
ae "$AD/dd" --instance apothem --apply >/dev/null && grep -q '"chain_id":51' "$AD/etc/instances/apothem.json" || fail "adopt apply"
[ "$( (cd "$AD/dd" && sha256sum ./*) )" = "$h0" ] || fail "adopt touched the datadir"
rc=0; ae "$AD/dd" --instance other --apply >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] || fail "adopt under a second name"
echo "DATADIR=$AD/dd" > "$AD/etc/b.env"; rm -r "$AD/etc/instances"
rc=0; ae "$AD/dd" --instance apothem --apply >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] && [ ! -e "$AD/etc/instances" ] || fail "adopt with two owners"
ok "adopt: instance recorded, datadir untouched, conflicting owners rejected"
# service interface targets only xone@INSTANCE, separates process and readiness, bounded stop, honest errors
SV="$D/svc"; mkdir -p "$SV"; echo METRICS_PORT=1 > "$SV/ap.env"
cat > "$SV/sc" <<SCEOF
#!/bin/sh
echo "\$*" >> "$SV/log"; st=\$(cat "$SV/state" 2>/dev/null || echo inactive)
case "\$1" in is-active) echo \$st; [ \$st = active ];; show) echo 42;;
  start) [ -e "$SV/deny" ] && exit 4; echo active > "$SV/state";; stop) [ -e "$SV/stuck" ] || echo inactive > "$SV/state";; esac
SCEOF
chmod +x "$SV/sc"; se() { SYSTEMCTL="$SV/sc" XONE_ETC="$SV" ops/xone-service.sh "$@"; }
rc=0; se status ap >/dev/null || rc=$?; [ $rc = 3 ] || fail "service status stopped ($rc)"
so=$(se start ap) && grep -q 'ready: no' <<<"$so" || fail "service start/readiness: $so"
rc=0; se status ap >/dev/null || rc=$?; [ $rc = 4 ] || fail "service running-not-ready ($rc)"
touch "$SV/stuck"; rc=0; se stop ap --timeout 1 >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] || fail "service stuck stop reported success"
rm "$SV/stuck"; se stop ap >/dev/null; touch "$SV/deny"; rc=0; se start ap >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] || fail "service denied start reported success"
! grep -v 'xone@ap.service' "$SV/log" | grep -q . || fail "service addressed another unit"
ok "service: process vs readiness, bounded stop, permission errors nonzero, only xone@ap addressed"
# join bundle holds no private key, import verifies digests and genesis (needs a built xone)
JX=""; for b in target/release/xone target/debug/xone; do [ -x "$b" ] && { JX="$PWD/$b"; break; }; done
if [ -n "$JX" ]; then
  JB="$D/jb"; mkdir -p "$JB"; "$JX" network init --out "$JB/net" --masternodes 2 --treasury 0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e >/dev/null
  XONE_BIN="$JX" ops/xone-join-bundle.sh export "$JB/net" "$JB/bundle" >/dev/null
  for k in "$JB"/net/node*/validator.key "$JB"/net/node*/data/nodekey; do ! grep -rqF "$(cat "$k")" "$JB/bundle" || fail "join bundle holds a private key"; done
  gh=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["genesis_hash"])' "$JB/bundle/MANIFEST")
  XONE_BIN="$JX" ops/xone-join-bundle.sh import "$JB/bundle" "$JB/f" --expect-genesis "$gh" >/dev/null && grep -q 'mine = false' "$JB/f/config.toml" || fail "join bundle import"
  # the file-list check must not depend on the locale's collation (en_US sorts MANIFEST after genesis.json)
  if locale -a 2>/dev/null | grep -qix 'en_US.utf-\?8'; then
    LC_ALL=en_US.UTF-8 XONE_BIN="$JX" ops/xone-join-bundle.sh import "$JB/bundle" "$JB/f4" --expect-genesis "$gh" >/dev/null || fail "join bundle import under en_US.UTF-8"
  fi
  cp -r "$JB/bundle" "$JB/b2"; echo " " >> "$JB/b2/genesis.json"
  rc=0; XONE_BIN="$JX" ops/xone-join-bundle.sh import "$JB/b2" "$JB/f2" >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] && [ ! -e "$JB/f2" ] || fail "altered join bundle imported"
  rc=0; XONE_BIN="$JX" ops/xone-join-bundle.sh import "$JB/bundle" "$JB/f3" --expect-genesis 0x00 >/dev/null 2>&1 || rc=$?; [ $rc = 1 ] && [ ! -e "$JB/f3" ] || fail "join bundle wrong genesis imported"
  ok "join bundle: no private keys, altered or mismatched bundles rejected, follower config written"
else
  echo "skip: join bundle test needs a built xone (target/*/xone)"
fi
# instance registry: distinct ports/datadirs, refuses a taken datadir, remove keeps data
IR=$(mktemp -d)
ir() { XONE_ETC=$IR/etc XONE_DATA_ROOT=$IR/data ops/xone-instances.sh "$@"; }
ir add ap1 --network apothem >/dev/null && ir add ap2 --network apothem >/dev/null
[ "$(ir show ap1 | grep -c '^DATADIR=')" = 1 ] && [ "$(ir show ap1 | grep HTTP_PORT)" != "$(ir show ap2 | grep HTTP_PORT)" ] || fail "instances share ports"
rc=0; out=$(ir add ap3 --network apothem --datadir "$IR/data/ap1" 2>&1) || rc=$?
[ "$rc" = 1 ] && grep -q 'belongs to instance ap1' <<<"$out" || fail "taken datadir accepted"
mkdir -p "$IR/data/ap1" && touch "$IR/data/ap1/keep" && ir remove ap1 >/dev/null && [ -f "$IR/data/ap1/keep" ] && [ "$(ir list | wc -l)" = 1 ] || fail "instance remove"
ok "instance registry"
echo "test-packaging: PASS"
