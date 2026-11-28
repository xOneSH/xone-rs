# Clock synchronisation (#643)

XDPoS checks block timestamps against the local clock: a node whose clock runs ahead or behind
rejects valid blocks as "from the future" or seals late and misses its turn as a signer. Check
the clock before the first sync and before enabling `--mine`.

## Check

```
xone doctor            # the "clock" line: ok / warn (offset > 0.1 s) / fail (not synced or > 1 s)
```

`xone doctor` and every non-dev start read the clock state from `timedatectl` and, when
installed, `chronyc tracking` (time source and measured offset). A start with an unsynchronised
or far-off clock prints `xone: warning: clock …` and continues; xone never sets or slews the
clock and its consensus timestamp rules do not change.

## Fix

**If a time service is already running and the doctor says `ok`, change nothing.** Do not
install a second NTP client next to a working one.

Not synchronised and no service (`timedatectl` shows `NTP service: inactive`):

```
# Debian/Ubuntu, opt-in: chrony replaces systemd-timesyncd
sudo apt-get install -y chrony
sudo systemctl enable --now chrony
chronyc tracking        # "System time" is the offset; "Leap status : Normal" when synced
```

or keep the built-in client: `sudo timedatectl set-ntp true`.

In a container, the clock is the host's: fix it on the host, not in the container. On a cloud
VM, point chrony at the provider's NTP source (e.g. `169.254.169.123` on AWS) as the provider
documents.
