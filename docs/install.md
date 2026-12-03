# Installing a vanityhost host

One config file (`config.toml`, see [config-reference.md](config-reference.md)) drives
every phase. Phases run in order, as root, from a checkout of this repository on the host:

    sudo phases/NN-name.sh -c config.toml apply

Every phase is idempotent: a second run reports `0 changed` and restarts nothing. Each
records itself in `/var/lib/vanityhost/state`. `sudo phases/NN-name.sh -c config.toml status`
shows what a phase manages. Before the first phase, run `preflight.sh -c config.toml`
(read-only: a pass/fail table).

Phases 02, 03 and 04 can lock you out, so they apply under a rollback timer: run `apply`,
then **from a new SSH session** run `confirm` within `[firewall].confirm_timeout_s`
(default 120 s). Without the confirm, PID 1 restores the previous state on its own.

| Phase | Does | Needs |
|---|---|---|
| 01-base | hostname, packages, admin user, sshd hardening, sysctl, unattended-upgrades, time sync | an authorized key for `[host].admin_user` |
| 02-uplink | secondary public addresses (confirm) | 01 |
| 03-firewall | nftables `inet edge`, `ip edge_nat`, `bridge isolate` (confirm) | 02 |
| 04-wireguard | `wg0` and its peers (confirm **over the tunnel**) | 03 |
| 05-incus | Incus, storage pool, bridges, default profile | 04 |
| 06-logmon | the logmon container and its rsyslog receiver | 05 |
| 07-roles | canary, honey, ns, www, znc containers; forwards; log forwarding, heartbeats | 06 |
| 08-defcon | defcon in logmon | 07, a pinned defcon binary |
| 09-viewers | viewer scripts, sudoers, the restricted viewer user | 07 (08 for defconlog) |
| 10-selftest | checks that everything above does what it promised | all |

---

## 01-base

**Does:** sets the hostname and `/etc/hosts`; installs the base packages; refuses unless
`[host].admin_user` has an authorized key and the current SSH session is that user; writes
`/etc/ssh/sshd_config.d/10-hardening.conf` (no passwords, no root login, `AllowUsers`)
after `sshd -t`; sysctl; unattended-upgrades; systemd-timesyncd, waiting for sync.

**Check:** `sshd -T | grep -E '^(passwordauthentication|permitrootlogin|allowusers)'`
shows `no`, `no` and the admin user; `timedatectl` says `System clock synchronized: yes`;
a second run reports `0 changed`.

## 02-uplink

**Does:** adds the secondary public addresses (the per-role addresses and the WireGuard
endpoint) to `[uplink].interface` with `ip addr add`, under the rollback timer. The primary
address, the default route and the NIC itself are never touched. `confirm` writes
`/etc/network/interfaces`, whose primary stanza must equal what's running.

**Check:** `ip -4 addr show dev <uplink>` lists the primary and every secondary; from
outside, each public address answers ping; after a reboot they are still there.

## 03-firewall

**Does:** replaces only the tables `inet edge`, `ip edge_nat` and `bridge isolate` in one
`nft -f` (never `flush ruleset`: Incus has its own), under the rollback timer. `confirm`
writes `/etc/nftables.conf` and enables nftables.service (with a drop-in so stopping it
doesn't flush everything).

**Check:** `nft list tables` shows the three tables next to Incus's `inet incus`; a new
SSH session over WireGuard (or break-glass from `[admin].home_ip`) works; the telescope
logs: `journalctl -k -g TELESCOPE -n 5`.

## 04-wireguard

**Does:** creates `[wireguard].private_key_file` once (never printed), brings up `wg0` from
a pending copy under the rollback timer. `confirm` must come from an SSH session **inside
the WireGuard network**; it installs `/etc/wireguard/wg0.conf` and a drop-in without
`ExecReload` (a `wg syncconf` with `wg-quick strip` would drop the PostUp-loaded key), then
hands `wg0` to `wg-quick@wg0`.

**Check:** `wg show wg0` lists the peers with recent handshakes; from a peer, `ssh` to the
host's tunnel address works.

## 05-incus

**Does:** installs `incus-base` (no QEMU), `dnsmasq-base`, apparmor; root subuid/subgid
`1000000:1000000000`; the dir storage pool; `[backnet].bridge` (NAT per config) and
`[honeynet].bridge` (NAT always off), no IPv6; the default profile (autostart, snapshot
schedule, root disk, eth0 on the backnet); masks `incus-user.socket` and `.service`.

**Check:** `incus network list` shows both bridges; `incus profile show default`;
`systemctl is-enabled incus.socket incus-startup.service` → `enabled enabled`.

## 06-logmon

**Does:** creates the `logmon` container on the backnet; rsyslog with the receiver
(`10-receive.conf`: host names from the sender's source address via `srchost.json`, the
honeypot quarantine), logrotate, the local log caps, the container baseline (no
LLMNR/mDNS). `rsyslogd -N1` before any restart.

**Check:** `incus exec logmon -- ss -ltn 'sport = :514'`; a line from the host arrives:
`logger -n <logmon> -P 514 -T test` then `incus exec logmon -- ls /var/log/remote/`.

## 07-roles

**Does:** host and container log forwarding, heartbeats and caps; the **canary** (always:
OpenCanary on the backnet, reachable from the backnet and WireGuard only); **honey**
(OpenCanary on the honeynet, pinned to production's freeze); **ns** (BIND, checked before
`rndc reconfig`); **www** (Debian's Caddy 2.6, `caddy validate` before reload); **znc**
(`znc.conf` from `[secrets].znc_config_file`); the Incus forwards. Monthly:
`sudo phases/07-roles.sh -c config.toml refresh-canary` (security updates for the canary).

**Check:** `incus list` (all containers RUNNING); `https://www.<domain>/` answers with HSTS;
`dig @<ns public address> <domain> SOA` from a secondary; heartbeats from every host in
logmon's `/var/log/remote/<host>/heartbeat.log`.

## 08-defcon

**Does:** installs the defcon binary into logmon (sha256 pinned by
`[defcon].binary_sha256`; build with `tools/build-defcon.sh`), `defcon.toml` (every key
explicit), the capped unit, defcon-heartbeat; a placeholder secrets file only if none
exists. The new config must load (`--replay /dev/null`) before defcon restarts.

**Check:** `incus exec logmon -- systemctl is-active defcon`; `incus exec logmon -- cat
/var/lib/defcon/level` (5 when quiet); `incus exec logmon -- journalctl -u defcon -n 5`
shows `watching /var/log/remote/*/*.log`; `incus exec logmon -- cat
/var/spool/logmon/defcon/heartbeat` is fresh (written every 2 min).

## 09-viewers

**Does:**

1. Installs the read-only viewers in `/usr/local/bin` (root:root 0755), templated from the
   production snapshot, for the enabled roles: `weblog` (www), `scopelog`, `honeylog`
   (honey), `attackcheck`, `defconlog`, `dnscheck` (ns) and dnscheck's timer.
2. Installs `/etc/sudoers.d/viewers` (0440, checked with `visudo -cf` first): the admin user
   (if `[viewers].passwordless_sudo`) and the viewer user may run exactly those viewers as
   root.
3. Creates the **restricted viewer user** (`[viewers].user`, default `viewer`): SSH keys only
   (no password), shell `/bin/sh`, no groups, a home it can't write to. Its
   `~/.ssh/authorized_keys` is root-owned, built from `[viewers].authorized_keys_file` on
   the host, and every key gets `restrict,command="/usr/local/bin/vh-view"`: no shell, no
   pty, no forwarding, and `vh-view` runs only the viewers with validated arguments. See
   [sysop.md](sysop.md#the-viewer-user-and-vh-view).
4. Adds the viewer user to sshd's `AllowUsers` (`sshd -t` first; the previous file comes
   back on failure).

**Before you run it:** put the clusterwatch key(s), one public key per line, without
options, in `[viewers].authorized_keys_file` (default
`/etc/vanityhost/viewer_authorized_keys`). Without the file the user exists but nobody can
log in as it (the phase says so).

**Check:**

    sudo -l -U viewer                       # exactly the six viewers, NOPASSWD
    sshd -T | grep allowusers               # the admin user and viewer
    sudo cat /home/viewer/.ssh/authorized_keys   # each line: restrict,command="/usr/local/bin/vh-view" ...
    systemctl is-active dnscheck.timer

From your workstation, over WireGuard:

    ssh viewer@<host tunnel address> dnscheck     # runs
    ssh viewer@<host tunnel address> id           # "vh-view: not allowed: id"
    clusterwatch --check 10                       # every tab reports lines; exit 0

A second run of the phase reports `0 changed`.

## 10-selftest

**Does:** checks the installed host; changes nothing (it records itself only when every
check passes; results in `/run/vanityhost-selftest.txt`).

- `apply` — the passive checks (`tests/passive`), safe on any host, production included:
  the firewall tables and the rules the 2026-11-29 findings depend on; sshd, WireGuard and the
  viewer user; every container running on the right bridge; the log pipeline end to end (a
  fresh heartbeat from every sender reaches logmon) and the log caps; defcon (the pinned
  binary, its config, its heartbeat); each service answering (www with its headers, ns with
  the installed serial, OpenCanary on the canary and honey, znc).
- `redteam` — the active red-team round (`tests/active`): honeypot egress, a new account, a
  forged log line from the honeypot, lateral movement www → znc, a canary hit, a stale DNS
  secondary. **These raise real alerts** (the canary hit is DEFCON 1): the phase refuses
  unless defcon runs with `--dry-run` (`[defcon].dry_run`, the lab) or you set
  `VH_SELFTEST_PAGES_OK=1` — then expect the pages and acknowledge them. A case whose rule and
  key already have an open incident is folded into it (no new page until the repeat).

**Check:** `sudo phases/10-selftest.sh -c config.toml apply` ends with `N passed, 0 failed`;
`status` shows the last results. In the lab, `lab/test-10-selftest.sh` also scans the public
addresses from outside (only the expected ports open) and runs the red-team round.
