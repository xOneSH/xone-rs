#!/usr/bin/env bash
# xone-ssh-harden.sh (#740): optional SSH hardening for a node host. Not part of the node.
#
#   ops/xone-ssh-harden.sh plan                  # checks and the files it would write
#   ops/xone-ssh-harden.sh apply --user NAME     # write them, validate, reload sshd
#   ops/xone-ssh-harden.sh rollback              # remove only the files this helper wrote
#
# It writes two files, each marked "managed by xone-ssh-harden.sh":
#   /etc/ssh/sshd_config.d/50-xone-hardening.conf  key-only login, no root password login,
#     MaxAuthTries 3, AllowUsers NAME
#   /etc/fail2ban/jail.d/xone-sshd.local           sshd jail, only when fail2ban is installed
# Keeping access: apply refuses unless NAME has a non-empty ~/.ssh/authorized_keys, refuses when
# sshd does not include sshd_config.d, validates with `sshd -t` and removes its file again if the
# check fails. sshd is reloaded (existing sessions stay open); keep this session open and test a
# new login before you log out. Repeated apply rewrites the same content (no change).
# SSH_ETC, F2B_ETC, SSH_HOME and SSHD override paths and the sshd command for tests.
set -euo pipefail

ssh_etc=${SSH_ETC:-/etc/ssh}; f2b=${F2B_ETC:-/etc/fail2ban}; sshd=${SSHD:-sshd}
conf="$ssh_etc/sshd_config.d/50-xone-hardening.conf"; jail="$f2b/jail.d/xone-sshd.local"
mark="# managed by xone-ssh-harden.sh (#740); remove with: ops/xone-ssh-harden.sh rollback"
die() { echo "xone-ssh-harden: $1" >&2; exit "${2:-1}"; }
cmd=${1:-plan}; shift || true; user=""
while [ $# -gt 0 ]; do case "$1" in --user) user=${2:?}; shift ;; *) die "unknown argument $1" 2 ;; esac; shift; done

body() { printf '%s\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\nAllowUsers %s\n' "$mark" "$1"; }
jailbody() { printf '%s\n[sshd]\nenabled = true\nmaxretry = 5\nbantime = 1h\n' "$mark"; }
ours() { [ -f "$1" ] && head -1 "$1" | grep -qF "managed by xone-ssh-harden.sh"; }
reload() { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || echo "reload sshd yourself"; }

check() { # check USER -> refusal reasons
  local u=$1 home ok=0
  [[ "$u" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "--user NAME is required (a login name)" 2
  home=${SSH_HOME:-$(getent passwd "$u" | cut -d: -f6)}; [ -n "$home" ] || die "no user $u"
  [ -s "$home/.ssh/authorized_keys" ] || die "refused: $home/.ssh/authorized_keys is missing or empty; $u would be locked out"
  grep -Eqs '^[[:space:]]*Include[[:space:]].*sshd_config\.d' "$ssh_etc/sshd_config" || die "refused: $ssh_etc/sshd_config has no Include of sshd_config.d"
  [ -e "$conf" ] && ! ours "$conf" && die "refused: $conf exists and is not ours"
  echo "ok: $u has $(grep -c . "$home/.ssh/authorized_keys") authorized key(s); sshd includes sshd_config.d"
}

case "$cmd" in
  plan)
    [ -n "$user" ] && check "$user" || echo "note: pass --user NAME to check that NAME keeps access"
    echo "would write $conf:"; body "${user:-NAME}" | sed 's/^/  /'
    if [ -d "$f2b" ]; then echo "would write $jail:"; jailbody | sed 's/^/  /'; else echo "fail2ban: not installed; no jail written"; fi
    echo "next: ops/xone-ssh-harden.sh apply --user ${user:-NAME}" ;;
  apply)
    check "$user"
    if ours "$conf" && [ "$(cat "$conf")" = "$(body "$user")" ]; then echo "unchanged $conf"
    else
      mkdir -p "$(dirname "$conf")"; [ -e "$conf" ] && cp -p "$conf" "$conf.prev"
      body "$user" > "$conf.tmp"; mv -f "$conf.tmp" "$conf"
      if ! "$sshd" -t 2>/tmp/xone-sshd-t.$$; then
        if [ -e "$conf.prev" ]; then mv -f "$conf.prev" "$conf"; else rm -f "$conf"; fi
        cat /tmp/xone-sshd-t.$$ >&2; rm -f /tmp/xone-sshd-t.$$; die "sshd -t failed; previous state restored, nothing changed"
      fi
      rm -f "$conf.prev"
      rm -f /tmp/xone-sshd-t.$$; echo "wrote $conf"; reload
    fi
    if [ -d "$f2b" ]; then
      if ours "$jail" && [ "$(cat "$jail")" = "$(jailbody)" ]; then echo "unchanged $jail"
      elif [ -e "$jail" ] && ! ours "$jail"; then echo "skip $jail: exists and is not ours"
      else mkdir -p "$(dirname "$jail")"; jailbody > "$jail"; echo "wrote $jail"; systemctl reload fail2ban 2>/dev/null || true; fi
    fi
    echo "keep this session open and test: ssh $user@<host> from another terminal" ;;
  rollback)
    n=0
    for f in "$conf" "$jail"; do
      if ours "$f"; then rm -f "$f"; echo "removed $f"; n=$((n + 1)); elif [ -e "$f" ]; then echo "kept $f: not ours"; fi
    done
    [ $n = 0 ] && echo "nothing to roll back" || { reload; systemctl reload fail2ban 2>/dev/null || true; } ;;
  *) die "use plan, apply or rollback" 2 ;;
esac
