# Runbook

What to do when an alert, page or lockdown event fires. Every alert names its entry here
(`see docs/runbook.md#<event>`, or `Runbook: docs/runbook.md#<rule>` in a defcon page): an
event without an entry is a documentation bug (CLAUDE.md: docs are part of done). The
heading of each entry is its anchor.

**The DEFCON doctrine** (defcon 0.4.1+):

- **DEFCON 1 — confirmed compromise. The response is a full rebuild on a clean server**, not
  a cleanup in place. Discord @everyone + ntfy priority 5, repeated every 5 min until ✅.
- **DEFCON 2 — investigate now.** Discord @you + ntfy priority 4, repeated every 30 min,
  priority 5 after an hour, until ✅.
- **DEFCON 3 — notable.** One Discord summary every 15 min, no ping.
- **DEFCON 4/5 — routine.** Hourly summary files only (the nightly digest).

Acknowledge a page by reacting ✅ to it in Discord: the repeats stop, and the same rule and
key stay quiet for `suppress_hours` unless they get worse. The viewers named below are in
[cheatsheet.md](cheatsheet.md); `defconlog` shows what defcon itself did.

Contents: [DEFCON 1](#defcon-1) · [DEFCON 2](#defcon-2) · [DEFCON 3](#defcon-3) ·
[DEFCON 4 and 5](#defcon-4-and-5) · [Backup puller](#backup-puller) · [Rollback timers](#rollback-timers) ·
[Dead-man switch](#dead-man-switch) · [Viewer user](#viewer-user)

---

# DEFCON 1

## What DEFCON 1 means for you, in every case

1. **Don't clean up and carry on.** Assume the attacker can do anything root can on the
   host, in every container, with every secret those can read.
2. **Preserve evidence before it rotates away:** from crash, copy logmon's
   `/var/log/remote/` and defcon's spool (`rsync` over WireGuard), and take Incus snapshots of
   the affected containers (`incus snapshot create <c> incident-<date>`); export them off the
   box if you can.
3. **Contain:** if the attacker may still be active, cut the public paths (the provider's
   console: take the uplink down, or firewall it) — your access stays over WireGuard or the
   provider console.
4. **Rebuild on a clean server** from the config and off-box backups (vanityhost install,
   [install.md](install.md)); **rotate every secret** the host held: WireGuard keys, the admin
   and viewer SSH keys, ZNC passwords, alert tokens and webhooks, honeycreds. With the
   backup ([sysop.md#restore](sysop.md#restore), "after DEFCON 1"):
   1. pick the newest snapshot from **before** the earliest suspicious event
      (`restic snapshots`, the alert's time);
   2. `vh-backup restore --snapshot ID --to DIR` **without `--secrets`**: the old keys stay
      sealed;
   3. `restic diff <that snapshot> <the newest>` and read what changed in `site/` since;
   4. new keys and credentials (new WireGuard key: every peer gets a new config; new
      Discord, ntfy, ZNC and honey credentials); Caddy gets new certificates by itself;
   5. `restore.sh files`, `install.sh`, `restore.sh apply`, 10-selftest.
5. Move DNS to the new server only when it passes 10-selftest.

(A full written DEFCON 1 runbook is planned: see docs/ROADMAP.md.)

## ssh-login-untrusted

**Fires:** a **successful** SSH login from an address that isn't in defcon's `trusted`
list (home address, WireGuard network, backnet). The firewall only admits SSH from
WireGuard and the break-glass home address, so either the firewall was bypassed or a
trusted path was used from an address defcon doesn't know.
**Check first:** is it you from a new address (a changed home IP, a new WireGuard peer
outside the configured network)? `journalctl -u ssh -g Accepted` on the host shows the
login, user and key fingerprint (on Debian 13 the lines come from `sshd-session`; defcon ≥
0.4.5 reads them, older ones missed every real login). The red-team round (10-selftest
`redteam`) raises this rule on purpose: a login as the viewer user from the host's own public
address. If it is unmistakably you: fix `trusted`
(`[defcon].extra_trusted` / `[admin].home_ip`), re-run 08, ✅. **Otherwise:** DEFCON 1
procedure above.

## canary-hit

**Fires:** anything connected to the **internal canary** (backnet .230: fake SSH, SMB,
MySQL, admin page). Nothing legitimate talks to it; it has no public address. A hit from a
container means something inside is exploring the network; from a WireGuard address, a
peer (or its device) is.
**Do:** the source address in the page says where: a container (srchost name in logmon) or
a WireGuard peer. If it was you testing the canary: ✅ and note it. Otherwise: DEFCON 1
procedure, starting with the source (a container: snapshot it, stop it; a peer: remove its
key from `[wireguard].peers`, re-run 04).

## honey-internal

**Fires:** a **container** touched the public honeypot. Containers have no reason to; the
public honeypot is for the internet.
**Do:** as `canary-hit`: the page names the container's address. DEFCON 1 procedure.

---

# DEFCON 2

## internal-blocked

**Fires:** the bridge isolation table dropped a **unicast** packet between containers
(`FWD-DROP` with a container source): DEFCON 2. Since 0.8.6, for TCP this fires only on
new connection attempts (`SYN` without `ACK`, `SYN`+ECN), malformed `SYN+FIN`/`SYN+RST`,
or TCP NULL scans (missing flags); non-SYN late packets (`ACK`/`PSH`/`FIN`/`RST`, e.g.
after an Incus snapshot freeze) score DEFCON 5 [internal-stale](#internal-stale) and
escalate to DEFCON 3 [internal-stale-burst](#internal-stale-burst) on high volume. UDP,
ICMP, and other non-TCP protocols stay DEFCON 2. Since 0.6.0 also: a container sent the
**host itself** something other than DHCP and DNS (the input chain, SR-09), and any IPv6
link-local source (the bridges have no IPv6, so only a container can send one: SR-18), and
since 0.7.1 any IPv6 source that came in on a container bridge or one of its veth ports, a
ULA or global address a container gave itself included (SR-34; `[defcon].bridges`).
From a WireGuard source (a peer on a host port other than SSH) it is DEFCON 3.
Multicast and broadcast never count (dropped unlogged).
**Means:** a container tried to reach another container (or port) it may not — lateral
movement, or a misconfiguration (a new service talking to another without a rule).
**Do:** Check **SPT, DPT, and TCP flags** in `scopelog` / logmon's `irc/kernel.log`:
- A container freeze, Incus snapshot, or long stall produces non-SYN drops (`SPT=22`, `ACK PSH`,
  no `SYN`) — those are now `internal-stale` (DEFCON 5) on defcon ≥ 0.8.6 (and benign on older
  defcon releases).
- A genuine `SYN` (without `ACK`), malformed `SYN+FIN`/`SYN+RST`, TCP NULL scan, or UDP/ICMP drop
  is a new connection attempt: if it is a known new dependency between roles, that is a design
  change (a rule in `bridge isolate`, phase 03), ✅. Unknown: inspect the source container
  (`incus exec <c> -- ss -tnp`, its processes, its recent package changes). Doctrine: after a few
  weeks with no false positives this becomes DEFCON 1.

## canary-egress

**Fires:** the internal canary tried to connect out (`CANARY-OUT`): anything but logmon:514
and DHCP. It has no legitimate egress at all.
**Do:** `incus exec canary -- ss -tnp` and its processes; check its package changes
(`refresh-canary` runs apt only monthly, on a dynamic address, so that isn't CANARY-OUT;
OpenCanary is disabled while it does, so no `opencanary` line comes from that address).
Unexplained egress = the canary is compromised: stop it (`incus stop canary`), snapshot it
first, then DEFCON 1 thinking for whatever reached it.

## bot-egress

**Fires (DEFCON 2, defcon ≥ 0.8.0):** a bot container (a role whose egress logs `BOT-OUT:`,
the ircbot design) sent a packet its rules drop: a private, link-local or internal address
(`deny_private`), or anything outside its `egress.allow`. Its URL fetcher refuses those
addresses itself (and logs that at DEFCON 4), so a packet reaching the firewall means the
application check was bypassed or the bot runs code it shouldn't.
**Do:** `scopelog` / logmon's `<host>/kernel.log`: the source (which container), destination
and port. 169.254.169.254, a backnet address or the host: an SSRF attempt that got past the
fetcher, so read the bot's own log for the URL that caused it. Unexplained: stop the container
(`incus stop <c>`), snapshot it first, treat as compromised.

## honeypot-egress

**Fires:** the public honeypot sent a new outbound connection (`HONEY-OUT`, a SYN; stale
replies are dropped unlogged since 2026-12-01; DNS and NTP are ignored).
**Do:** `honeylog` and `incus exec honey -- ss -tnp`. OpenCanary itself never connects out;
an outbound SYN means something else runs in the container. Stop the container, snapshot
it, rebuild it (07-roles recreates it from the pinned environment).

## honeypot-to-host

**Fires (defcon ≥ 0.6.0, DEFCON 2):** the honeypot sent the **host** something (`HONEY-IN`,
the input chain): anything but its DHCP. The honeynet has no DNS (`dns.mode=none`, SR-16),
so a DNS query from the honeypot is HONEY-IN too.
**Means:** OpenCanary never talks to the host. A port scan of the host's honeynet address,
SSH, DNS lookups (something in the container trying to resolve a name to phone home): a
compromised honeypot looking for a way out.
**Do:** as [honeypot-egress](#honeypot-egress): `honeylog`, `incus exec honey -- ss -tnup`
and its processes, then stop it (`incus stop honey`), snapshot it, rebuild it (07-roles).

## ssh-fail-untrusted

**Fires:** an SSH authentication attempt from an untrusted address **reached sshd** — the
firewall should only let WireGuard and the break-glass address through.
**Do:** check the firewall: `nft list table inet edge` (is the break-glass rule wider than
`[admin].home_ip`?), `sshd -T | grep -i listen`. If the home address changed, the attempt
may be you; if not, fix the firewall (03) now.

## user-added

**Fires:** `useradd`/`adduser` created an account on the host or in a container that isn't
one vanityhost creates itself, or one of those with the wrong host, UID range, home or shell
(defcon ≥ 0.5.0; the page names the mismatch, or "expected only on <host>"). The accounts
the phases create (`viewer`, `vhbackup` on the host; `defcon`, `spool` in logmon; `znc`) are
listed in defcon.toml's `[[expected_accounts]]`, rendered from the config, and log as
[user-added-expected](#user-added-expected) instead.
**Do:** a package install creates system users (`journalctl -t useradd` around an `apt`
run)? Otherwise: who has root there? An expected name with a login shell, UID 0 or a home
like `/root` is an attacker's disguise, not a phase. Treat as compromise of that host or
container.

## user-modified

**Fires (DEFCON 2):** `usermod` changed an expected account's shell, home or UID to a value
its `[[expected_accounts]]` entry doesn't have, renamed one, or added any account to a
privileged group (`sudo`, `root`, `shadow`, `adm`, `incus`, `incus-admin`, …) other than the
phases' own (`[[expected_groups]]`: the admin user in `sudo`, `defcon` in `adm`). A change to
the expected value (08-defcon setting spool's home) is DEFCON 4. Since 0.6.0 (SR-07) also
for **any other account**: a login shell (not `nologin`/`false`), a home under `/root`, or
UID 0 is DEFCON 2 (`usermod -s /bin/bash nobody` is a classic backdoor); its other changes
(a rename, another UID) DEFCON 4. Since 0.7.1 (the 2026-12-09 verification, SR-06/07): the
non-login shells are matched exactly (`/usr/sbin/nologin`, `/sbin/nologin`, `/bin/false`,
`/usr/bin/false`; `/tmp/nologin` is a login shell); `chsh` is scored like `usermod -s`; a
primary group moved onto a privileged GID (`usermod -g 0|sudo|adm|shadow…`,
`[defcon].privileged_gids`) is DEFCON 2 for any account; `usermod -U` (unlock) is DEFCON 2 on
root or an expected account, 3 on others; a home set to another expected account's home is
DEFCON 2; any other field (expiry, a lock) DEFCON 4 — recorded, never silent.
**Do:** `journalctl -t usermod` and `getent passwd <name>` / `id <name>` where it happened.
Not your change: treat as compromise of that host or container.

## group-modified

**Fires (defcon ≥ 0.6.0):** `gpasswd`, `groupadd`, `groupmod` or `groupdel` changed a group
(SR-06). **DEFCON 2:** an account added to a privileged group (`sudo`, `root`, `shadow`,
`adm`, `incus`, `incus-admin`, …) that isn't in `[[expected_groups]]`, a group renamed to or
from a privileged name or given a privileged GID, a new group on a privileged GID (0 until
0.7.1; since then any of `[defcon].privileged_gids`: `groupadd -o -g 27` aliases sudo), a
privileged group deleted; since 0.7.1 also a privileged group's member list replaced with an
unexpected member (`gpasswd -M`), an administrator set (`gpasswd -A`) or a group password set
(`gpasswd <group>`: anyone with it can `newgrp` into the group).
**DEFCON 4:** anything else (a package's new system group, a member removed).
**Do:** `journalctl -t gpasswd -t groupadd -t groupmod -t groupdel` and `getent group <g>`
where it happened. A privileged membership you didn't make: treat as compromise of that host
or container (`gpasswd -a x sudo` is a root shell's way to persist).

## password-changed

**Fires (defcon ≥ 0.6.0):** `passwd`, `chpasswd` or `usermod -p` changed a password field
(SR-06). **DEFCON 2:** root's, or an expected account's (vanityhost's accounts log in by key
only; their password field is `*`). **DEFCON 3:** any other account; also `usermod -p` on any
account (09-viewers and 11-backup lock their new accounts with `usermod -p '*'` once, at
install: that line is expected then and only then).
**Do:** `journalctl -t passwd -t chpasswd -t usermod` and `getent shadow <user> | cut -d: -f2`
(`*` or `!…` = locked). A password on an account that should have none is a way back in:
lock it (`usermod -p '*' <user>`), find who set it.

## su-session

**Fires (defcon ≥ 0.6.0):** `su` opened a session (SR-06; since 0.7.1 also `su -` / `su -l`,
PAM service `su-l`, which 0.6.0 missed). **DEFCON 2** to root, **DEFCON 3**
to any other user; a failed `su` is DEFCON 3. vanityhost never uses `su` (the phases use
`runuser`, which logs nothing here).
**Do:** `journalctl -t su`: who, to whom, from which session. Not you: who has a shell there?

## sudo-denied

**Fires (defcon ≥ 0.6.0, DEFCON 2):** sudo refused a user who isn't in sudoers, or a command
sudoers doesn't allow them (`user NOT in sudoers`, `command not allowed`) (SR-06). Before 0.6.0
these were silent: only a sudoer's wrong password raised [sudo-fail](#sudo-fail).
**Means:** someone with a shell as that user tried root. The viewer user can't get here
(vh-view runs `sudo -n` only for its listed commands); a web or DNS service account can.
**Do:** `journalctl -t sudo` on that host: the user, the TTY, the command. Then that user's
processes (`ps -u <user> f`) and how they got a shell.

## sudo-unexpected

**Fires (defcon ≥ 0.6.0, DEFCON 2):** a sudo **ran** that `[[expected_sudo]]` doesn't list
(SR-06; [docs/security-review.md §2a](security-review.md)): the admin user may run anything
on the host, each viewer user exactly its viewer commands, nothing in a container. root's own
sudo is never scored. The list is rendered from the config by lib/render.py (01-base's admin
user, 09-viewers' commands); an operator adding a sudoer by hand gets this page until the list
says so.
**Do:** `journalctl -t sudo`: who ran what. A viewer running anything but a viewer, or any
sudo in a container: that account is compromised (the viewer key: see
[vh-view-refused](#vh-view-refused) step 3).

## user-deleted

**Fires:** `userdel` removed an account. **DEFCON 2** for an expected account (vanityhost
never deletes its own); **DEFCON 3** for any other (the red team's own test account, or an
operator's cleanup).
**Do:** `journalctl -t userdel` on that host: your cleanup, or someone covering tracks after
an intrusion? An expected account gone also breaks its job (the viewers, the backup pull,
the digest pull, ZNC): re-run its phase.

## backup-export-failed

**Fires:** the host's nightly export (`vh-backup-export`, 11-backup) logged `FAILED <part>:
<reason>`. The previous export stays in the outbox, so the puller keeps pulling yesterday's
(and its `stale_hours` turns that into [backup-failed](#backup-failed) after 36 h).
**Do:** `journalctl -u vh-backup-export -n 50` on the host names the part. Common causes: a
container not running (`incus list`), the disk full (`df -h /var/backups`), the recipients
file changed (`phases/11-backup.sh -c CONFIG apply` checks it), the service timed out
(`exit 143` after 4 h: a container stalled its stream). A reason from **vh-untar** means a
container sent something the backup refuses ([security.md](security.md#backup-trust-boundary)):
`exceeds the cap` (a site or dump bigger than `[backup].max_stream_mib`: check its size in the
container before raising the cap), or a member name that is absolute, has `..`, a control
character, appears twice, lies outside the path asked for, sits under a symlink, or a symlink
pointing out of the tree: nothing legitimate in a web_root or a role's backup path looks like
that. Treat it as that container compromised (DEFCON 2: [sysop.md](sysop.md), isolate it, look
at the named path inside it) until you know why. Fix, then
`phases/11-backup.sh -c CONFIG export` and expect `vh-backup-export: ok` in the journal. A
part you didn't expect to fail, with nothing changed on your side: someone tampered with
the host; treat as DEFCON 1.

## backup-overdue

**Fires:** no completed pull by `[backup].pull_user` (an SSH session that ran to its
`Disconnected from user`) for `[backup].overdue_hours` (DEFCON 3), and at twice that
(DEFCON 2). Each level fires once until the next pull; defcon logs `backup pulls again`
then. The host can't see whether a pull *stored* anything; that's the puller's own
[backup-failed](#backup-failed).
**Do:** on the puller: `systemctl --user status vh-backup-<name>.timer`,
`vh-backup --config ~/.config/vh-backup/<name>.toml status`, `journalctl --user -u
vh-backup-<name>`. Off or rebooted without lingering: `loginctl enable-linger`. Can't
reach the host: the WireGuard tunnel (`wg show`), then `rsync --list-only` with the pull
key. Run it by hand: `vh-backup --config … run`.

## container-updates-behind

**Fires:** a container's Debian security updates have been pending for `[updates].stale_days`
(DEFCON 3) or `escalate_days` (DEFCON 2); for the canary and honey, which get no automatic
updates, `decoy_stale_days` / `decoy_escalate_days`. The age is counted on the host (from
when `vh-ct-update` first saw them pending), so a container can't fake it. Key: the role.
**Do:** `sudo phases/12-updates.sh -c config.toml status` (pending per role, the last run);
`journalctl -u vh-ct-update -n 50`; `/var/lib/vanityhost/updates/<role>.json`.
www/ns/znc/logmon: a failing run is also [container-update-failed](#container-update-failed);
can the container reach security.debian.org (`[backnet].nat`, `[updates].apt_proxy`)? Then
`sudo phases/12-updates.sh -c config.toml run`. **canary:** `sudo phases/07-roles.sh -c
config.toml refresh-canary`. **honey:** it is attacked by design and never updated in place:
rebuild it clean (`incus delete --force <honey>`, then `sudo phases/07-roles.sh -c
config.toml apply`); its logs are on logmon already.

## container-update-failed

**Fires:** a nightly `vh-ct-update` run failed for a container: `stage=update` (apt-get update),
`stage=upgrade` (unattended-upgrade), `stage=scan` (dpkg-query) or `stage=push` at DEFCON 3;
**`stage=verify` at DEFCON 2**: a service the container exists for is not active after its
upgrade (or www's Caddy left 2.6). The other containers are still updated. Key: the role.
**Do:** `journalctl -u vh-ct-update -n 50`; verify: `incus exec <ct> -- systemctl status
<unit>` and `journalctl -u <unit> -n 50` inside it. If the update broke it, roll back to the
night's snapshot (taken at 00:00, before the 03:30 run): `incus snapshot list <ct>`,
`incus snapshot restore <ct> <snapshot>`, then hold the package until Debian fixes it.
update/upgrade: apt's own message in the journal (a mirror down, a dpkg lock left by a crash:
`incus exec <ct> -- dpkg --configure -a`). `stage=update` on every container at once: the
cluster's update path is gone (`[updates].apt_proxy` down, or the backnet's NAT): a fetch that
fails is a failure since 2026-12-10 (`APT::Update::Error-Mode=any`; before, apt exited 0 and the
run said OK). Fix, then `sudo phases/12-updates.sh -c
config.toml run`.

## host-reboot-pending

**Fires:** `/run/reboot-required` has been on the host for `[updates].host_reboot_days`
(DEFCON 3): a kernel or libc update waits for a reboot. Nothing ever reboots the host by
itself.
**Do:** `cat /run/reboot-required.pkgs`; pick a quiet moment, `sudo reboot`, then `sudo
phases/10-selftest.sh -c config.toml apply --report-only`. The next `vh-ct-update` run clears
the state (`sudo phases/12-updates.sh -c config.toml status`: reboot not required).

## updates-check-overdue

**Fires:** no `vh-updates` line from the host for `updates_overdue_hours` (default 36,
DEFCON 3) and twice that (DEFCON 2): the container update runs aren't happening, or their
lines don't reach logmon. Containers fall behind unseen meanwhile.
**Do:** on the host: `systemctl status vh-ct-update.timer vh-ct-update.service`,
`journalctl -u vh-ct-update -n 30`. Failed or stuck: fix and `sudo phases/12-updates.sh -c
config.toml run`. Running but nothing arrives: the host's forwarding, as in
[log-silence](#log-silence). A timer someone disabled, with nothing changed on your side:
treat as tampering.

## disk-space

**Fires:** the host's disk check (`vh-diskcheck`, 13-disk, every `[disk].interval`) found a
filesystem (`/`, the Incus storage pool's, `[disk].extra_mounts`) at `[disk].warn_pct` used
(DEFCON 3) or `crit_pct` (DEFCON 2). Key: the mountpoint. It **clears itself**: when the
filesystem is `clear_hysteresis_pct` below `warn_pct` again, the host logs `CLEAR`, defcon
closes the incident, posts "recovered" (no ping) and recomputes the level. A CLEAR is
accepted only from the host (`host_name`) right after that run's measurement; anything else
logs `ignored forged CLEAR` and changes nothing.
**Do:** `phases/13-disk.sh -c CONFIG status` on the host (per filesystem, snapshots, the
fill date); `du -xh --max-depth=2 <mount> | sort -h | tail` for what grew. Usual causes: a
container's logs (`incus exec <ct> -- journalctl --disk-usage`), snapshots
(`incus snapshot list <ct>`; dir storage copies whole containers), the backup outbox
(`/var/backups/vanityhost`). Free space, then `phases/13-disk.sh -c CONFIG check`: the
alert clears within one run. Growth you can't explain (a container writing gigabytes it
never did): look at what it writes before deleting anything; data planted by an intruder is
evidence.

## disk-inodes

**Fires:** as [disk-space](#disk-space), for inodes: `[disk].inode_warn_pct` (DEFCON 3),
`inode_crit_pct` (DEFCON 2). Clears itself the same way.
**Do:** many small files: `find <mount> -xdev -type f | cut -d/ -f2-5 | sort | uniq -c |
sort -n | tail` (session files, mail queues, a runaway cache). Delete the cause, then
`phases/13-disk.sh -c CONFIG check`.

## disk-projected

**Fires:** at the current growth of LIVE data (not snapshots), the filesystem fills in fewer
than `[disk].projected_crit_days` days (DEFCON 2). Growth is the `trend_window_days` trend
(at least 24 h of history), or a fast fill: more than `fast_fill_min_mb` in the last hour.
On the storage pool a growing container counts `1 + K` times (each of its K snapshots copies
it). The daily snapshot ramp of the first `snapshot_expiry` days never fires this. Clears
itself when the projection is `projected_clear_days` or more (or growth stops).
**Do:** `phases/13-disk.sh -c CONFIG status` (fill date, live MB/day), then find the writer as
in [disk-space](#disk-space). A fast fill with nothing changed on your side (a log flood, a
upload loop): stop the source first (`incus stop <ct>` if need be), then clean up.

## disk-steady-state

**Fires:** on the storage pool's filesystem, live use plus the steady-state snapshot reserve
(K snapshots per container, K from `[incus].snapshot_expiry` / `snapshot_schedule`) would
reach `[disk].warn_pct` while actual use is still below it (DEFCON 3): the disk is too
small for the retention, and will hit [disk-space](#disk-space) once the snapshots are all
there. The self-test (85-disk) and preflight report the same as a warning. Clears itself
when the projection falls `clear_hysteresis_pct` below `warn_pct`.
**Do:** lower `[incus].snapshot_expiry` (fewer snapshots), shrink the largest containers
(`phases/13-disk.sh -c CONFIG status`: per-role sizes), or a larger disk. Then
`phases/05-incus.sh -c CONFIG apply` (snapshot settings) and `phases/13-disk.sh -c CONFIG apply`.

## disk-container

**Fires:** a role's live rootfs passed its `[disk].container_warn_mb` cap (DEFCON 3), or the
cap × `crit_pct` / `warn_pct` (DEFCON 2). Key: the role. Only roles with a cap; without
caps the sizes are measured and reported (digest) only. Clears itself below the cap ×
(`warn_pct` − `clear_hysteresis_pct`) / `warn_pct`.
**Do:** `incus exec <ct> -- du -xh --max-depth=2 / | sort -h | tail`. Logs: the journald cap
(`/etc/systemd/journald.conf.d/size.conf`). Legitimate growth: raise the cap and re-run
`phases/13-disk.sh -c CONFIG apply`.

## disk-check-overdue

**Fires:** no `vh-disk` line from the host for `disk_overdue_minutes` (DEFCON 3), and three
times that (DEFCON 2). Disk alerting is blind until it reports again; defcon resets when lines
come back. Not configured (`disk_overdue_minutes = 0`) when 13-disk is off.
**Do:** on the host: `systemctl status vh-diskcheck.timer vh-diskcheck.service`,
`journalctl -u vh-diskcheck -n 30`. Failed: fix and `phases/13-disk.sh -c CONFIG check`.
Running but nothing arrives: the host's log forwarding, as in [log-silence](#log-silence).
A timer someone disabled, with nothing changed on your side: treat as tampering.

## file-changed

**Fires** (defcon ≥ 0.7.0, 14-integrity, SR-05): the host's auditd saw a write or an attribute
change (chmod, chown, rename, delete) on a watched file outside any change window: **DEFCON 2**.
The alert names the group and the tree (`key` = `<where>:<group>`, e.g. `www:sudo`), the
path(s) as the writer saw them, the syscall, and `comm`/`exe`/`uid`/`auid`. A `uid` of 1000000
or more on a container's tree ("a container user") is root (or a user) **inside** that
container. Groups: `keys` (authorized_keys, `/root/.ssh`, `/etc/ssh`), `accounts` (passwd,
shadow, group, gshadow), `sudo`, `pam` (`/etc/pam.d`, `/etc/security`, `ld.so.preload`),
`units` (`/etc/systemd/system`), `cron`, `bin` (`/usr/local/bin`, `/usr/local/sbin`),
`rsyslog`, and per tree `fw` (host: nftables, WireGuard), `audit` (host: `/etc/audit`),
`defcon` (logmon: `/etc/defcon`), `zones` (ns: `/var/lib/bind`, `/etc/bind`).
**Do:** was anyone working on the host? A phase or apt run makes this
[file-changed-planned](#file-changed-planned) (DEFCON 4), so a DEFCON 2 means a change nobody
announced. On the host: `sudo ausearch -k vh-<group>:<where> -i --start recent` shows the full
records (process tree via `ppid`, the command line in `proctitle`). Then look at the file
(`incus exec <where> -- cat <path>` for a container; never `cat` a container's file through
its rootfs path as root: a planted link would show you a host file). A new key, a sudoers
drop-in, a cron job, a unit or a binary you didn't put there: that container (or the host)
is compromised: [DEFCON 1](#what-defcon-1-means-for-you-in-every-case). A write you did by
hand: acknowledge, and next time use a phase.

## audit-locked-change

**Fires** (defcon ≥ 0.7.0): the kernel refused a change to the audit rules or settings
because they are locked (`-e 2`, 14-integrity): a `CONFIG_CHANGE ... res=0` record. **DEFCON 2.**
Only root on the host can even try: someone ran `auditctl -D`, `-w`, `-W`, `-e 0`, or stopped
and reconfigured auditd. Nothing changed (that's the lock), but whoever tried is root on the host.
**Do:** `sudo ausearch -m CONFIG_CHANGE -i --start today`: `auid` is the login that did it
(4294967295 = no login: a daemon or a container escape). Not you: the host is compromised:
[DEFCON 1](#what-defcon-1-means-for-you-in-every-case). You, trying to change a rule: rules
change only through a reboot ([sysop.md](sysop.md#changing-the-audit-rules)).

## audit-rule-removed

**Fires** (defcon ≥ 0.7.0): the kernel dropped a watch because its directory was deleted or
replaced (`CONFIG_CHANGE op=remove_rule res=1`). **DEFCON 2**, **4** inside a change window (a
phase rebuilding a container). A container deleted and relaunched loses its watches until the
next reboot: the new rootfs is a new directory.
**Do:** `sudo auditctl -l | grep -c vh-` against `grep -c '^-w' /etc/audit/rules.d/50-vanityhost.rules`
(the self-test's 88-integrity does this). A rebuilt container: plan a reboot
([sysop.md](sysop.md#changing-the-audit-rules)). Nobody rebuilt anything: someone deleted a
watched directory (e.g. `/etc/sudoers.d`, a container's `/root/.ssh`) to blind the watch:
treat it like [file-changed](#file-changed).

## aide-diff

**Fires** (defcon ≥ 0.7.0, 14-integrity): the nightly AIDE run (`vh-aide`, 04:30) found a
file that changed since last night and that no package explains: `CHANGED where=<tree>
path=<path> change=added|changed|removed reason=...`. **DEFCON 2.** Reasons: `not-dpkg` (no
package owns it), `dpkg-mismatch` (a package owns it and `dpkg --verify` disagrees: a modified
binary or conffile), `removed`, `type-l` (a link), `dir-perms` (a watched directory's mode or
owner). Changes whose checksum dpkg verifies (the 03:30 updates) are accepted silently;
phases re-baseline what they change (`aide-accepted`). It pages once: the run re-baselines,
so the next night is quiet (the old database stays as `/var/lib/aide/vh-aide.db.prev`).
**Do:** `sudo journalctl -t vh-aide --since today` for the list, then as
[file-changed](#file-changed): did auditd see it too (`ausearch -k`)? A change in a watched
path that auditd did NOT report means auditd was stopped or blind (check
[auditd-stopped](#auditd-stopped)). `dpkg-mismatch` on a binary in `/usr/bin` or `/usr/sbin`:
treat as a replaced binary, [DEFCON 1](#what-defcon-1-means-for-you-in-every-case).
A change you made by hand: nothing to do (it's the new baseline).

## auditd-stopped

**Fires** (defcon ≥ 0.7.0): auditd ended (`DAEMON_END`, **DEFCON 3**) or aborted
(`DAEMON_ABORT`, **DEFCON 2**). The kernel keeps the locked rules but nothing writes the
records or sends them to logmon: file watches are blind. Expected once per reboot.
**Do:** not a reboot: `systemctl status auditd`, `journalctl -u auditd -n 30`; start it
(`sudo systemctl start auditd`). Debian's unit refuses a manual stop, so someone used
`service auditd stop` or killed it: who (`sudo ausearch -m DAEMON_END -i`)? Then the nightly
AIDE run is your check of what happened while it was down.

## aide-failed

**Fires** (defcon ≥ 0.7.0): `vh-aide` failed: `FAILED stage=init|check|accept|push reason=...`.
**DEFCON 3.** No integrity check tonight (or the digest's copy wasn't pushed).
**Do:** `sudo journalctl -t vh-aide -u vh-aide -n 30`; `sudo phases/14-integrity.sh -c
config.toml check` runs it again and prints why. `no-database`: `sudo /usr/local/sbin/vh-aide
--init` (a new baseline: changes since the last good run are no longer visible: compare with
the backup's copy first if you suspect tampering).

## aide-overdue

**Fires:** no `vh-aide` line from the host for `aide_overdue_hours` (default 26, DEFCON 3)
and twice that (DEFCON 2): the nightly integrity check isn't running, or its lines don't
reach logmon. Not configured (`aide_overdue_hours = 0`) when 14-integrity is off.
**Do:** `systemctl status vh-aide.timer vh-aide.service`; `journalctl -u vh-aide -n 30`.
Stuck: a very large tree (AIDE runs with idle I/O priority). A timer someone disabled, with
nothing changed on your side: treat as tampering.

## service-stopped

**Fires** (defcon ≥ 0.7.0, SR-08): systemd logged `Stopped <unit>` or `<unit>: Failed with
result ...` (rule `service-failed`) for a unit that matters, outside a change window. **DEFCON 2**
for the security plumbing (`rsyslog`, `heartbeat.timer`, `auditd`, `nftables`, `defcon`,
`defcon-heartbeat.timer`, `apparmor`, `vh-aide.timer`, `vh-incus-events`, `vh-wgcheck.timer`,
`systemd-journald`): someone switching off what watches them. **DEFCON 3** for the services
(`ssh`, `caddy`, `named`, `znc`, `opencanary`, `smbd`, `incus`, `wg-quick@*`, the vh-* timers).
Any other unit: DEFCON 5. Inside a phase, update or dpkg window: `service-stopped-planned` (4).
**Do:** on that host (`incus exec <ct> --` for a container): `systemctl status <unit>`,
`journalctl -u <unit> -n 30`. Stopped by hand (yours): start it, acknowledge. Crashed: the
journal says why; [process-crashed](#process-crashed) may have fired too. A security unit
stopped and nobody did it: treat as tampering, check `last`/`ausearch -m USER_CMD` for who.

## incus-change

**Fires** (defcon ≥ 0.7.0, SR-08; `vh-incus-events` on the host logs Incus lifecycle events,
tag `vh-incus`): an instance created, deleted, renamed, restored or reconfigured
(`instance-updated`: e.g. `security.privileged`, a new device or mount), a profile, network,
storage pool or volume, project or ACL changed, the server config changed, or a client
certificate trusted (`certificate-created`: someone gave a remote Incus client full control),
outside a change window: **DEFCON 2**. `incus-instance-state` (an instance started, stopped,
restarted): **DEFCON 3**. In a window: `incus-change-planned` (4). Snapshots, file pushes and
log reads: `incus-event` (5).
**Do:** `sudo incus monitor --type=lifecycle` shows them live; `incus config show <ct>
--expanded` and `incus config trust list` for what changed now. Not you: the host is
compromised (only root and the `incus-admin` group can talk to Incus):
[DEFCON 1](#what-defcon-1-means-for-you-in-every-case).

## wg-peer-unexpected

**Fires** (defcon ≥ 0.7.0, SR-08; `vh-wgcheck` every minute): the host's WireGuard interface
has a peer the config doesn't list (`wg set` changes nothing on disk and logs nothing):
**DEFCON 2**. `wg-peer-changed` (2): a configured peer's allowed IPs differ (e.g. widened to
`0.0.0.0/0`). `wg-peer-missing` (3): a configured peer isn't loaded. Repeated hourly while it lasts.
**Do:** `sudo wg show`; compare with `[wireguard].peers`. An unknown peer: someone with root
added a way in: remove it (`sudo wg set <if> peer <key> remove`), then
[DEFCON 1](#what-defcon-1-means-for-you-in-every-case). Missing: `sudo systemctl restart
wg-quick@<if>` from a session that doesn't depend on that peer.

## clock-set

**Fires** (defcon ≥ 0.7.0, SR-08; audit syscall rules on `clock_settime(CLOCK_REALTIME)` and
`settimeofday`): the host's clock was set by something other than the time daemon, outside a
change window: **DEFCON 2**. Only root on the host can (containers lack `CAP_SYS_TIME`). A
step by `systemd-timesyncd`/`chronyd`, or inside a window: `clock-set-expected` (4).
**Do:** `sudo ausearch -k vh-time:host -i` (who, `auid`). Log timestamps around the event are
unreliable (an intruder moving the clock to hide in the past). Not you: treat as tampering.

## process-crashed

**Fires** (defcon ≥ 0.7.0, SR-08): the kernel logged a segfault, general protection fault or
invalid-opcode trap (host and containers share the kernel): **DEFCON 3**, key the program
name. `crash-burst` (**DEFCON 2**): the same program crashed 3 times in 10 minutes, which is
what an exploit being tuned against a daemon looks like.
**Do:** `journalctl -k -g segfault --since -1h`: which program, in which container (the PID's
cgroup: `cat /proc/<pid>/cgroup` while it lives, else the time against each container's
journal). One crash of a desktop-ish tool: a bug. A network daemon (caddy, named, znc,
sshd-session) crashing repeatedly: assume an exploit attempt, check the logs of the
connections just before.

## backup-pull-failed

**Fires** (defcon ≥ 0.7.0, SR-11): the pull user's forced command (`vh-backup-serve`) logged
rrsync's non-zero exit status: a pull started and failed (network, a full disk on the puller,
an aborted transfer). **DEFCON 3.** It no longer counts as a pull: `backup-overdue` keeps
counting until a pull ends with rrsync's exit 0.
**Do:** the puller's own log (`vh-backup` on the puller); retry. Repeated: as
[backup-overdue](#backup-overdue).

## fix-rollback

**Fires** (defcon ≥ 0.7.0): a production fix set's rollback timer put a file back
(`vh-fix: ROLLBACK <path> restored from <backup> (no --confirm)`, from the host only). The fix
set (`~/cluster_docs/fixes/2026-12-04-security` parts 4 and 5: sshd, nftables) armed it before
reloading, and nobody ran `--confirm` within the window (5 min for sshd, 3 for nftables): the
change is undone, the old file is live again. **DEFCON 3.** Expected if the operator lost the
new SSH session on purpose; otherwise the change locked something out.
**Do:** on irc `journalctl -t vh-fix`, `diff` the backup named in the line against the fix
set's `files/` copy; find out why the new SSH login or the check failed before re-running the
part. (defcon 0.6.0 reports the same line as `unknown-log-program`.)

## host-silence

**Fires:** no log line or heartbeat from a host or container for its allowed silence
(`[defcon.expect_hosts]`, 15 min by default).
**Do:** `incus list` (is it running?), `incus exec <c> -- systemctl status rsyslog
heartbeat.timer`, the forwarding queue (`/var/spool/rsyslog`). A stopped container:
`incus start`. Running but silent: rsyslog or its forwarding is broken — or someone
stopped it.

## log-silence

**Fires:** defcon received **no log line at all** for `silence_minutes` (15).
**Do:** logmon's rsyslog: `incus exec logmon -- systemctl status rsyslog`, its listener
(`ss -ltn 'sport = :514'`), disk space in logmon. Everything going quiet at once is either
logmon's receiver or the network between the bridges. Once `logmon`'s rsyslog is back up,
senders retry every `resume_interval_s` (default 2 s, capped at `resume_interval_max_s` = 30 s)
and flush their disk-assisted queue (`queue_max_disk = "100m"`).

## dns-primary-down

**Fires:** dnscheck can't get an answer from the hidden primary (ns).
**Do:** `incus exec ns -- systemctl status named`, `named-checkconf`; the secondaries keep
serving the old zone until the SOA expire, so there is time, but no change reaches them.

## test

**Fires:** a test alert injected with `defcon --test LEVEL`. ✅ it.

## counted

A `defcon: counted DEFCON <level> <rule> key <key> (xN, incident open | suppressed until …)` line in defcon's journal is not an alert: the same rule and key fired again while its incident is still open or suppressed, so nobody was paged, and N is the running total (logged at the first repeat, then at most once a minute per key); act on the rule's own entry above, and expect a higher N while the cause persists.

---

# DEFCON 3

## internal-stale-burst

**Fires (DEFCON 3, defcon ≥ 0.8.6):** ≥ `internal_stale_per_ip_5m` (default `100`) non-SYN TCP
`FWD-DROP` packets from a single container or internal source within 5 minutes.
**Means:** Either a stealth TCP `ACK`/`FIN`/`RST` scan from a compromised container, or a large
number of stuck/dropped TCP sessions after a prolonged freeze or network disruption.
**Do:** Inspect `scopelog` / `irc/kernel.log` for the source IP, `SPT`/`DPT` distribution, and TCP
flags. A handful of server ports (`SPT=22`) sending to a few known workstation ephemeral ports right
after a snapshot or container pause is benign session teardown; fanning across many destination IPs
or sequential destination ports (`DPT=1..1024`) is an internal scan — treat as container compromise.

## telescope-surge

The telescope log limiter is saturated (≥ 1000 hits/min): heavy scanning or a flood at the
public addresses. Watch `scopelog`; check the uplink isn't saturated (`attackcheck`).
Nothing reaches a service from the telescope; act only if bandwidth suffers (provider).

## dns-flood

300+ blocked port-53 packets to ns in a minute: reflection or flood traffic; the firewall
admits DNS only from the secondaries and is dropping it. Act only if bandwidth suffers.

## dns-refused-burst

200+ REFUSED or rate-limited answers from BIND in a minute: queries are **reaching** BIND,
so the port-53 firewall rule (only the secondaries) isn't working. Check `nft list table
inet edge` for the `dns_secondaries` rule (03).

## dns-secondary-stale

A secondary still serves an old serial long after a new one (`stale_minutes`). It missed
the NOTIFY or the transfer: `dnscheck` for details; check `also-notify`/`allow-transfer` and
the secondary's status page; a manual NOTIFY: `incus exec ns -- rndc notify <zone>`.

## dns-xfer-fail

A zone transfer or NOTIFY failed (named's log via dnscheck). Same checks as
`dns-secondary-stale`.

## unknown-log-program

**Fires (defcon ≥ 0.6.0, DEFCON 3):** a program logs into logmon that no defcon rule handles
and `[defcon].ignore_programs` doesn't list (SR-15, the rename guard; keyed `host:program`,
so each pair raises once per `suppress_hours`). The self-test (50-defcon) fails on the same
condition over the last 24 h. Since 0.7.1 (SR-33) an ignore entry can be `host:program`
(ignored from that host only), and only logmon's
own `defcon` lines are dropped (`[defcon].self_name`): a program calling itself `defcon`
anywhere else is unknown-log-program. A trusted program name from the wrong sender is
[log-forgery](#log-forgery) (defcon ≥ 0.8.2), not this: `defcon --config
/etc/defcon/defcon.toml --programs` on logmon lists the handled programs and, as `bound PROG
SENDERS` lines (`-` = nobody), which senders may use each bound name.
**Means:** a daemon renamed by an upgrade (Debian 13's `sshd` → `sshd-session` made defcon
blind to logins until 0.4.5), or a new service. Either way defcon reads nothing from it now.
**Do:** `incus exec logmon -- tail /var/log/remote/<host>/<program>.log`. A renamed daemon
whose old name a rule handles: a defcon fix (match the new name too), with real lines from
the lab. Chatter with no security meaning: add it to `[defcon].ignore_programs` with a
one-line reason (config.example.toml shows the form), re-run 08-defcon. Never ignore a
program that logs authentication, accounts, sudo/su, or a decoy.

## log-forgery

**Fires (defcon ≥ 0.8.2, DEFCON 2; keyed `sender:program`):** a container logged under a name
that belongs to someone else. Either
- a **trusted program name from the wrong sender** (0.8.1's source binding): `kernel` and the
  host's own programs (vh-updates, vh-disk, vh-aide, audispd, dnscheck, vh-view, ...) from
  anything but the host; `opencanary` from anything but honey and the canary, `named` but ns,
  `caddy-access` but www, `znc` but znc, `honey-untrusted` but honey (`[program_sources]` in
  defcon.toml, rendered from the config's container names). The line raises none of that
  program's rules, and `ignore_programs` never hides it; or
- a line logmon **quarantined** from the honeypot (`<honey>/untrusted.log`, program
  `honey-untrusted`, text `[claimed-program] message`): honey may only send OpenCanary lines.

**Means:** logmon names every line by its sender's address, so the sender is certain: it is
writing lines under another service's name, to raise a false alert or bury a real one. A
sender of `unknown` is an address logmon doesn't know at all. The self-test (50-defcon) also
FAILs while such a file is less than 24 h old.
**Do:** `incus exec logmon -- tail /var/log/remote/<sender>/<program>.log` (or `untrusted.log`).
A red-team or lab test that forged it on purpose: nothing (the lab's red team does, F1 and F3).
Otherwise treat the sender as compromised: [honey-internal](#honey-internal)'s steps for that
container (snapshot for evidence, then rebuild from a clean image).

## sudo-fail

A sudo password failure by a sudoer on a host or container. You (a typo)? Otherwise someone
with a shell is trying root: find the session (`journalctl -t sudo`). A user who isn't a
sudoer gets [sudo-denied](#sudo-denied) (DEFCON 2) instead.

## znc-auth-fail

Failed logins to ZNC (reachable over WireGuard only). A client with an old password, or
a WireGuard peer guessing. Check the source address. ZNC logs nothing about failed logins on
its own: 07-roles loads its `adminlog` module with target syslog (SR-03), which writes
`[<user>] failed to login from <address>`. No such lines at all while clients connect: check
`LoadModule = adminlog` in the container's znc.conf and `moddata/adminlog/.registry`.

## multi-vector

One address both probed the web server and hit the honeypot: a targeted scanner rather
than background noise. Note it; block it at the provider if it persists.

## web-probe-burst

15+ exploit probes from one address in 10 min (WordPress, `.env`, path traversal …). The
site is static, so these fail; watch `weblog -w` for anything returning 200.

## web-5xx-burst

20+ server errors in 5 min: the site may be broken. `weblog -w`, `incus exec www --
journalctl -u caddy -n 50`, disk space, the web root.

## web-4xx-burst

60+ client errors from one address in 5 min: a scanner or fuzzer. Usually nothing to do.

## honey-brute

25+ login attempts on the honeypot from one address in 10 min: a brute-forcer found it.
Nothing to do; it's what the honeypot is for.

---

# DEFCON 4 and 5

Not paged; in the hourly summaries and the nightly digest. Look only if a trend is odd.

## internal-stale
Non-SYN TCP `FWD-DROP` packet (`ACK`/`PSH`/`FIN`/`RST` without `SYN`, or clean `ACK SYN`) from a
container or internal source (DEFCON 5, defcon ≥ 0.8.6): typically a late packet on an already-closed
session after an Incus snapshot freeze or container pause. Counted in summaries/digest only; high
volume escalates to [internal-stale-burst](#internal-stale-burst) (DEFCON 3).

## scanner
200+ telescope hits from one address in 10 min (DEFCON 4).

## ssh-fail-trusted
An SSH failure from a trusted address (DEFCON 4): usually a wrong key or user.

## dns-axfr-denied
A zone transfer refused for an address that isn't a secondary (DEFCON 4).

## dns-secondary-unreachable
A published secondary didn't answer dnscheck's SOA query (DEFCON 4); it becomes
`dns-secondary-stale` if it stays behind.

## web-probe
One exploit probe (DEFCON 4).

## web-5xx
One server error (DEFCON 4).

## honey-login
A login attempt on the honeypot (DEFCON 4). Passwords are never forwarded.

## honey-touch
A connection to the honeypot without a login (DEFCON 4).

## telescope
One probe to a public address with no service (DEFCON 5).

## fwd-drop
A dropped forwarded packet from outside (DEFCON 5).

## ssh-login
A successful SSH login from a trusted address (DEFCON 5).

## dns-axfr-ok
A zone transfer to a secondary (DEFCON 5).

## web-4xx
A client error, e.g. a 404 (DEFCON 5).

## web-crawler
A request from a well-behaved crawler (`crawlers` in defcon.toml) (DEFCON 5).

## web-ok
An ordinary successful request (DEFCON 5).

## backup-export-ok
The nightly export finished (DEFCON 5): bytes, files, parts and the manifest's sha256.

## pin-stale

**Fires (DEFCON 3, defcon ≥ 0.8.0):** `vh-ct-update` found a pinned artefact outside apt (a
role manifest's `[[artefacts]]` or `[[nesting.images]]` entry: a binary, tarball, constraints
file or image digest) whose `pinned_date` is older than `[updates].pin_stale_days` (default
180; 0 turns the check off). Apt keeps Debian packages current; nothing keeps a pin current
except someone reviewing it.
**Do:** check the upstream project for security releases since the pinned version. A newer
release: build or fetch it, verify it, update the version, sha256 (or digest) and `pinned_date`
in the manifest (or config.toml), run the role's lab test, then the phase. Nothing new and
still sound: set `pinned_date` to today (the review is the point) and say so in the commit.

## pin-ok

DEFCON 5 (defcon ≥ 0.8.0): a pin's age is under `[updates].pin_stale_days`. Recorded; the
digest shows every pin's age.

## container-updates-ok

DEFCON 5: a container's nightly update run went through (`APPLIED`, `OK`; the decoys'
`SKIPPED`: counted, not updated; the host's `OK` without a long-pending reboot). Hourly
summary only.

## file-changed-planned

**Fires** (DEFCON 4, defcon ≥ 0.7.0): as [file-changed](#file-changed), but inside a change
window: between a `vh-phase` START and END from the host (every phase that changes things,
`vh-ct-update`, every dpkg run on the host; 5 s before to 10 s after). Recorded for the
digest, pages nobody. A container can't open a window (only the host's lines count), but
root on the host can: that's root already.

## aide-accepted

**Fires** (DEFCON 4): a phase re-baselined AIDE after changing watched files on purpose
(`BASELINE reason=phase:<phase> accepted=N`, one `ACCEPTED ... reason=phase:<phase>` line per
path). If a phase accepted paths it shouldn't have changed, a change made between last
night's run and the phase was swallowed: compare `journalctl -t vh-aide` with what the phase
printed.

## aide-ok

DEFCON 5: the nightly AIDE run's summary (`OK entries=N accepted=A paged=P`) and the
`ACCEPTED ... reason=dpkg-verified` lines. Nothing to do.

## change-window

DEFCON 5: a `vh-phase` START or END from the host (see [file-changed-planned](#file-changed-planned)).

## backup-session

DEFCON 5 (0.7.0): the backup pull user's SSH session ended. Since SR-11 not a pull by itself;
[backup-pull](#backup-pull) comes from `vh-backup-serve`'s OK line.

## service-stopped-planned · incus-change-planned · clock-set-expected · incus-event · wg-ok

DEFCON 4/5 (0.7.0, SR-08): the same events as [service-stopped](#service-stopped),
[incus-change](#incus-change) and [clock-set](#clock-set) inside a change window (a phase,
`vh-ct-update`, a dpkg run on the host) or by the time daemon; routine Incus events; the
hourly "WireGuard peers as configured". Recorded for the digest.

## user-added-expected

DEFCON 4: a phase created one of vanityhost's own accounts with exactly the host, name, UID
range, home and shell in `[[expected_accounts]]` (an install, a rebuild, 09/11 re-run).
**DEFCON 3** (in the summary) when the same account is created again within
`suppress_hours`: was it deleted in between ([user-deleted](#user-deleted))? If neither you
nor a phase did that, treat it as [user-added](#user-added).

## backup-pull
A pull by `[backup].pull_user` completed (DEFCON 5): since 0.7.0 (SR-11) `vh-backup-serve`'s `OK ... rc=0` line, i.e. rrsync itself exited 0; it resets [backup-overdue](#backup-overdue).

## honey-test
A trusted address touched the honeypot (DEFCON 5): you testing it.

---

# Backup puller

`vh-backup` on the puller (the home box or the workstation) posts these to its own
`webhook_file` / `ntfy_file`: only the puller knows whether a backup was stored. Each post
ends `Runbook: docs/runbook.md#<entry>`. `vh-backup --config … status` shows the last good
run, the last error and the last check.

## backup-failed

**Fires:** a puller run failed: the pull (tunnel, key, host), the pull cap (`over the pull
cap`: the export is far bigger than the last one), the manifest check (`differs from the
manifest`: a torn or tampered pull), `not age ciphertext` (a plaintext secret: never
stored), a stale export (`h old`: the host's export isn't running, see
[backup-export-failed](#backup-export-failed)), restic (backup, copy, forget) or the
periodic `restic check`. Nothing is half-stored: a failed run makes no snapshot.
**Do:** read the reason in the post. Tunnel or key: as in [backup-overdue](#backup-overdue).
Pull cap: look at the host's outbox (`ls -la /var/backups/vanityhost/current`, the
manifest's `bytes`); a legitimately grown site: raise `max_pull_factor` or run once with a
higher cap. Manifest mismatch or plaintext secrets with nothing changed on your side:
treat the host as compromised (DEFCON 1). `restic check` failed: the repository is
damaged; `restic check --read-data` to see how much, and restore from the second copy
(`copy_to`) if needed. A `require_copy` customer whose copy failed: fix the bucket's
credentials (`copy_env_file`) the same day.

## backup-anomaly

**Fires:** the new export's site content shrank or changed drastically against the
previous one: more than `anomaly_files_pct` (50) % of the site's files removed or replaced,
or its size down more than `anomaly_size_pct` (50) %. **The snapshot was stored anyway**,
tagged `anomaly`: it is evidence.
**Do:** was it you (a redesign, a cleanup)? Then nothing; the next export is compared with
this one. If not: a defacement or a wipe. `restic snapshots --tag anomaly`, then
`restic diff <previous> <anomaly snapshot>` shows what changed. Treat as compromise of www
(DEFCON 1 if confirmed); restore `site/` from the previous snapshot
([sysop.md#restore](sysop.md#restore)) after the rebuild. Don't `forget` the anomaly
snapshot.

---

# Rollback timers

Phases 02, 03 and 04 apply under a PID-1 rollback timer; without a `confirm` from a new SSH
session (04: over the tunnel) within `[firewall].confirm_timeout_s`, the previous state
comes back by itself and logs a line (auth.warning, forwarded to logmon) naming one of these.

## rollback-uplink

`02-uplink not confirmed within Ns: previous addresses on <if> restored`. The secondary
addresses are as they were before the apply; `/etc/network/interfaces` was never written.
**Do:** if you meant to keep the change, `apply` again and `confirm` from a new SSH session
in time. If you couldn't reach the host to confirm: that's what the timer is for — find why
(the new addresses broke your route?) before retrying.

## rollback-firewall

`03-firewall not confirmed within Ns: previous tables restored`. The three vanityhost tables
are back as they were; `/etc/nftables.conf` was never written.
**Do:** as above. If the new ruleset locked you out, the restore is what let you back in:
check the rendered `nftables.conf` (admin paths: WireGuard SSH, break-glass) before the next
apply.

## rollback-wireguard

`04-wireguard not confirmed within Ns: previous wg0 restored`. wg0 is as it was (unit,
manual or absent); `/etc/wireguard/wg0.conf` was never written.
**Do:** the confirm must come **over the tunnel** — from a new SSH session whose source is
inside the WireGuard network. If you couldn't connect over the new tunnel, check the peer
keys and the endpoint before retrying.

## rollback-failed

`NN-name rollback FAILED (<dir>/rollback.sh)` at auth.crit: the timer fired but the
restore itself failed. The host may be in the half-applied state.
**Do:** get in by any path that works (WireGuard, break-glass, the provider console), run
`sh /var/lib/vanityhost/<phase>/rollback.sh` by hand and read its errors; `nft list
ruleset` / `ip addr` / `wg show` to see the actual state; then fix and re-apply.

---

# Dead-man switch

`logmon-deadman` on crash pulls logmon's heartbeat every few minutes and pages (ntfy +
Discord) when the alerting itself is in trouble — then **defcon's pages may not reach you**.
Each problem in the page names one of these.

## deadman-unreachable

crash can't fetch logmon's heartbeat for several runs: the server, WireGuard (crash's side or
the host's), or logmon is down. **Do:** `wg show` on crash; `ping` the host's tunnel address;
the provider's console. Until it's back, nothing alerts you.

## deadman-stale

The heartbeat file is older than 15 min: logmon's `defcon-heartbeat.timer` stopped, or logmon
is stuck. **Do:** `incus exec logmon -- systemctl status defcon-heartbeat.timer`; logmon's
load and disk.

## deadman-defcon

defcon isn't running in logmon. **Do:** `incus exec logmon -- systemctl status defcon`,
`journalctl -u defcon -n 50` (a config it rejected? the secrets file?); restart it; nothing
pages while it's down.

## deadman-silence

No log line has reached logmon for 20 min: rsyslog or the forwarding stopped. See
[log-silence](#log-silence).

## deadman-disk

The host's root filesystem (every container lives on it) is filling up. **Do:**
`incus exec logmon -- du -sh /var/log/remote/*` (a log flood?), `incus info --resources`,
container snapshots (`incus snapshot list`); logrotate caps should keep this from happening —
find what escaped them.

## deadman-recovered

The heartbeat, defcon and log flow are OK again. Check what happened while the alerting was
down: the hourly summaries and `defconlog`.

---

# Viewer user

## vh-view-refused

**Event:** `vh-view: refused for <user> from <address>: <request> (see docs/runbook.md#vh-view-refused)`
in the host's auth log (`journalctl -t vh-view`, auth.warning), forwarded to logmon. The
viewer user (09-viewers) asked for something other than one of the six viewers with their
own arguments.

**Severity** (defcon ≥ 0.6.0, rule `vh-view-refused`, SR-01): **DEFCON 4** for a request
from a trusted address that is one of the six viewers with arguments it accepts (so a viewer
this host doesn't have: `weblog [-w] [-n N]`, `scopelog|honeylog|defconlog [-n N]`,
`attackcheck [N]`, `dnscheck`); **DEFCON 2** for anything else (since 0.7.1 an allowlist:
`incus`, `systemctl`, `ps`, `scopelog -w`, an empty request, odd characters) or any request
from an untrusted address. Before 0.6.0 nothing scored it. Since SR-21 the viewer user is admitted only from the WireGuard network (`AllowUsers viewer@<wg net>`), so a request comes from a peer address: DEFCON 2 there means probing, or a peer address outside defcon's `trusted` (a customer's peer, P2). It means one of:

1. **A client mismatch** (most common): a clusterwatch version that sends a command or flag
   this host's vh-view doesn't know, or a typo in a manual `ssh viewer@… <command>`.
2. **A viewer that isn't installed here**: e.g. `honeylog` on a host without the honey role.
3. **Someone with a viewer key probing the account**: shell syntax (`;`, `|`, `$`, paths),
   `id`, `bash`, an empty command (an interactive login attempt).

**Do:**

1. `sudo journalctl -t vh-view --since -1h` — what was asked, from which address.
2. If it's from your own workstation and a plain viewer request: update clusterwatch or the
   host (both sides from the same repository version) and move on.
3. If the address isn't yours, or the requests look like probing: the viewer key is
   compromised. Remove it from `[viewers].authorized_keys_file`, run
   `sudo phases/09-viewers.sh -c config.toml apply`, rotate the key on the workstation, and
   check the auth log for successful `viewer` logins from that address
   (`sudo journalctl -u ssh -g 'Accepted .* for viewer'`). A key that was used from an
   unknown address is an incident: treat the workstation it came from as suspect.

The account can't do more than this: no shell, no pty, no forwarding, root-owned files, and
sudo only for the six read-only viewers ([sysop.md](sysop.md#the-viewer-user-and-vh-view)).

---

## ircbot-fetch-refused

**Fires:** DEFCON 4 on a single `FETCH-REFUSED` from `ircbot-fetch`; DEFCON 3 (`ircbot-fetch-refused-burst`) at ≥ 5 refused fetches within 10 minutes.

**Means:** A URL shared in IRC pointed to a private/loopback/link-local/metadata IP, used a disallowed scheme or non-80/443 port, or redirected/rebound to a private address. The SSRF guard refused the request before connecting; zero packets were sent internally.

**Do:**
1. `incus exec logmon -- tail -n 30 /var/log/remote/ircbot-fetch/ircbot-fetch.log` — inspect the `reason=` and `host=` fields.
2. Confirm zero `BOT-OUT:` lines in `scopelog` (a matching `BOT-OUT:` means Layer-3 firewall caught something that bypassed the app guard — treat as DEFCON 2 `bot-egress`).
3. If an IRC user is actively probing (`ircbot-fetch-refused-burst`), add their nick to `[ircbot].bot_ignore_nicks` or `!bot ignore add <nick>`.

## ircbot-reconnect-storm

**Fires (DEFCON 3):** ≥ 5 `ZNC-DISCONNECT` or `ZNC-CONNECT-FAIL` lines from `ircbot` within 10 minutes.

**Means:** `ircbot` is failing to stay connected to `znc` (TLS leaf-cert SHA-256 mismatch after a ZNC cert rotation, bad password in `/etc/ircbot/auth.toml`, or `znc` down).

**Do:**
1. `incus exec logmon -- tail -n 30 /var/log/remote/ircbot/ircbot.log` — check `reason=`.
2. Verify `znc.service` is active and compare `znc.pem` leaf SHA-256 against `znc_cert_sha256` in `[secrets].ircbot_auth_file`.

## ircbot-op-denied

**Fires (DEFCON 3):** `OP-DENIED` from `ircbot`.

**Means:** An unauthenticated user or an account not listed in `[ircbot].bot_operator_accounts` invoked `!bot ...`.

**Do:** `incus exec logmon -- grep OP-DENIED /var/log/remote/ircbot/ircbot.log | tail -n 20` — confirm expected operator accounts are identified to NickServ (`@account` tag) and ignore routine user probing.

## ircbot-activity

**Fires (DEFCON 5):** Hourly `STATS` from `ircbot` and `FETCH-OK` from `ircbot-fetch` (normal activity counters for `vh-digest`).

# Tarpit

*(Last updated: 2026-12-12T22:53:00-05:00.)*

## tarpit-activity

**Event:** `tarssh` `--log-format kv` lines (`START`, `CLOSE`, `STATS`, `SANDBOX`; `ACCEPT` is dropped locally by `40-tarpit-journal.conf`) from the
`tarpit` container on `honeynet`, forwarded to `logmon` via `imjournal` after per-unit `LogRateLimitBurst=100/10s`.

**Severity:** **DEFCON 5** (normal; never pages and never batches). A tarpit is expected to
attract unsolicited SSH scanners continuously; its output is summarized once a day by
`vh-digest` (clients trapped, longest trapped time, and top source prefix/ASN if present).
A `tarssh` line from any sender other than the `tarpit` container is rejected as a forgery
(`log-forgery`, **DEFCON 2**, `defcon >= 0.8.7`).

**Do:** nothing. Check the morning digest or `incus exec logmon -- tail -n 50 /var/log/remote/tarpit/*.log`
only out of curiosity.

## tarpit-flood

**Event:** `tarssh` reaches `max_clients` (default `1024`) under a sustained scanner wave
(`ACCEPT ... n=1024/1024`), or the host's conntrack table or `logmon` log volume rises
sharply from tarpit connections.

**Severity:** **DEFCON 5** (no page from tarpit traffic itself; if log volume threatens disk
space, `13-disk` alerts independently).

**Do:**

1. Confirm the container is bounded and healthy:
   `incus info tarpit` and `incus exec tarpit -- systemctl status tarpit.service`.
   `tarssh` refuses connections above `max_clients` and stays inside its `128MiB` / `1 CPU` /
   `64 processes` container limits, so a flood cannot starve other roles.
2. Check host conntrack usage (`sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max`),
   journald rate-limit suppression (`incus exec tarpit -- journalctl -u systemd-journald | grep Suppressed`),
   and `logmon` disk (`incus exec logmon -- du -sh /var/log/remote/tarpit`). `zz-tarpit-no-syslog-bypass.conf`
   + `40-tarpit-journal.conf` ensure `LogRateLimitBurst=100/10s` caps `logmon` intake directly while
   `heartbeat`, `auth`, and `systemd` alerts stay unthrottled.
3. If a single scanner prefix is saturating `max_clients` or log volume, either leave it
   capped (the default `max_clients = 1024` is safe) or lower `roles.tarpit.max_clients` in
   `config.toml` and re-apply `phases/07-roles.sh`. Never disable `honeynet` isolation.

## tarpit-crash-loop

**Event:** `tarpit.service` fails or enters a restart loop (`tarpit.service: Failed with result ...`
from `systemd` in `tarpit`, hitting `StartLimitBurst=5` in `120s`).

**Severity:** **DEFCON 3** (notable, batched — never a page; the tarpit is non-critical,
and a crash loop is worth investigating at leisure).

**Do:**

1. Inspect the container journal:
   `incus exec tarpit -- journalctl -u tarpit.service -n 50 --no-pager`.
2. Common causes:
   - Missing or malformed `/etc/tarpit/ports.json` (re-run `tools/tarpit-ports` or
     `phases/07-roles.sh`).
   - Binary hash mismatch or missing `/usr/local/bin/tarssh` (`sha256sum` against the pin in
     `roles/tarpit/manifest.toml`).
   - Sandbox refusal (`--linux-sandbox strict` Landlock/seccomp): verify the host kernel
     supports Landlock ABI >= 1 and that `tarpit.service` has
     `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `AmbientCapabilities=CAP_NET_BIND_SERVICE`.
3. Confirm no egress escape occurred (`scopelog` / `HONEY-OUT:` / `HONEY-IN:`). If `HONEY-OUT`
   or `HONEY-IN` fired alongside the crash, treat the container as compromised and rebuild it
   (`kind = "decoy"`, stateless).

## nonewprivileges-selftest

*(Added 2026-12-13T01:12-05:00 — Decision 59, Option B.)*

**Event:** `tests/passive/30-containers.sh` fails the Option B global `NoNewPrivileges=yes`
proof check (missing `/etc/systemd/system/service.d/zzzz-nnp.conf`, a failed systemd service unit,
a running service whose `/proc/<pid>/status` reports `NoNewPrivs: 0`, an unreadable `/proc` entry,
or `vh-tarpit-spool.service` missing `PrivateNetwork=yes`).

**Severity:** Self-test **FAIL** (deployment/upgrade blocker; not a live `defcon` alert).

**Do:**

1. Verify the global drop-in is present and intact inside the failing container:
   `incus exec <ct> -- cat /etc/systemd/system/service.d/zzzz-nnp.conf` (must contain
   `NoNewPrivileges=yes`). If missing or modified, re-run `phases/06-logmon.sh` (for `logmon`) or
   `phases/07-roles.sh` (for role containers).
2. Check whether the service simply started before `zzzz-nnp.conf` was installed (or before
   `systemctl daemon-reload`):
   `incus exec <ct> -- systemctl show -p NoNewPrivileges -p MainPID <unit>` and
   `incus exec <ct> -- grep ^NoNewPrivs: /proc/<pid>/status`.
   If `NoNewPrivileges=yes` in systemd but `NoNewPrivs: 0` in `/proc`, restart the unit (or
   `incus restart <ct>` for early-boot services).
3. Check for a competing drop-in sorting lexically after `zzzz-nnp.conf` (e.g. a new image
   generator file in `/run/systemd/system/service.d/` or `/etc/systemd/system/service.d/`):
   `incus exec <ct> -- systemd-analyze cat-config systemd/system/service.d`.
4. If a newly added service legitimately failed to start because it requires a setuid/file-cap
   helper under `NoNewPrivileges=yes`, **do not** silently add it to an allowlist: investigate why
   the service needs privilege elevation, check whether a capability can be granted via systemd
   (`AmbientCapabilities=`) instead, and record an explicit operator decision in `docs/DECISIONS.md`
   before changing the empty allowlist.
5. For `vh-tarpit-spool.service` on `logmon`, verify
   `/etc/systemd/system/vh-tarpit-spool.service.d/zzzz-sandbox.conf` exists (`NoNewPrivileges=yes`
   and `PrivateNetwork=yes`) and re-run `phases/08-defcon.sh` + `systemctl daemon-reload`.

## honey-log-throttled

*(Added 2026-12-13T01:32-05:00 — `defcon >= 0.8.8`.)*

**Event:** `honey`'s `rsyslog` rate-limiter (`40-opencanary.conf`) exceeded 600 OpenCanary lines
in one minute and emitted `RATE-LIMIT status=engaged` (immediately on line 601) and/or
`RATE-LIMIT status=summary suppressed=N` (at minute rollover or next heartbeat).

**Severity:** **DEFCON 3** (notable, batched — alerts the operator that a flood is suppressing
forwarded honeypot events rather than dropping them silently).

**Do:**

1. Inspect the full local rolling log on `honey` (`honeylog -n 100` or
   `incus exec honey -- tail -n 100 /var/log/opencanary.log`), which is locally capped by
   `RotatingFileHandler` (4 × 50 MiB) and retains events dropped from forwarding.
2. Confirm no egress escape or lateral movement occurred (`scopelog` for `HONEY-OUT:` /
   `HONEY-IN:` / `FWD-DROP:`; these come from the host kernel independently of `honey`'s
   rate-limiter) and check `logmon` disk (`incus exec logmon -- du -sh /var/log/remote/honey`).
3. If an external scanner is flooding a single decoy port, this is bounded by design (`<= 600`
   lines/min and `<= 2 MiB/min` to `logmon`); no action is required unless `honey`'s container
   limits or host bandwidth are affected.

## web-log-throttled

*(Added 2026-12-13T01:32-05:00 — `defcon >= 0.8.8`.)*

**Event:** `www`'s `rsyslog` rate-limiter (`40-caddy.conf`) exceeded 1,200 Caddy access-log lines
in one minute and emitted `RATE-LIMIT status=engaged` (immediately on line 1,201) and/or
`RATE-LIMIT status=summary suppressed=N` (at minute rollover or next heartbeat).

**Severity:** **DEFCON 3** (notable, batched — alerts the operator to a web traffic spike or HTTP
flood that is being bounded before `logmon`).

**Do:**

1. Check `attackcheck` and `weblog -n 100` (which read `/var/log/caddy/access.log` directly on
   `www`, locally capped by Caddy's `roll_size 50MiB roll_keep 10`) to distinguish a legitimate
   traffic spike from an HTTP/404 flood or vulnerability scanner.
2. Confirm `logmon` disk and `defcon` health (`incus exec logmon -- du -sh /var/log/remote/www`
   and `defconlog -N -n 30`). Forwarding is bounded to `<= 1,200` lines/min and `<= 4 MiB/min`.
3. Check for correlated `web-probe-burst`, `web-4xx-burst`, or `web-5xx-burst` alerts; if the
   site is returning 5xx under load, inspect `incus exec www -- journalctl -u caddy.service -n 50`.



