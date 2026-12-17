# Installing a vanityhost host

## Run install.sh

On a fresh Debian 13 server, as the admin user (`[host].admin_user`, with your SSH key in its
`authorized_keys`), from a checkout of this repository:

    sudo ./install.sh -c config.toml

**Make the config first**, on your workstation or the host: copy `config.example.toml`,
fill in your facts (domain, uplink, admin user and `home_ip`, `[admin].routed_networks`,
WireGuard peers and their public keys, DNS secondaries, roles, alerts, secrets paths), then

    tools/new-config -i my-input.toml -o config.toml

It draws, once, the names, ranges, addresses, ports, decoys and web fingerprint, so this
install looks like no other ([config-reference.md](config-reference.md#generated-configs-toolsnew-config)),
and prints what you set on your side: each WireGuard peer's address, the endpoint and port,
the hidden primary's address for your DNS secondaries. Keep `config.toml`; never regenerate
it for the same host (new-config refuses to overwrite it).

**Before the first run, put in place** (the installer never invents these):

- the host config (`config.toml` from new-config; every key in
  [config-reference.md](config-reference.md) and `config.example.toml`);
- `[secrets].znc_config_file` if the znc role is on, `[secrets].honey_creds_file` if you want
  your own honeycreds (otherwise one is generated), `[viewers].authorized_keys_file` with your
  clusterwatch key; `[defcon].pull_authorized_keys_file` with the public key of your digest
  ([digest.md](digest.md); optional, without it there's no pull access);
- the defcon binary at `[defcon].binary_file`, with its sha256 in `[defcon].binary_sha256`
  (`tools/build-defcon.sh` on your workstation builds it and writes the pin).

**What it does:** validates the config (`lib/config.py check` must have no FAIL rows, and the
whole config must render) before anything runs; on a fresh host runs `preflight.sh` (read-only;
a FAIL stops it); then runs every `phases/[0-9][0-9]-*.sh` script in numeric order (`01-base`
through `14-integrity`, each idempotent), except `10-selftest`, which install.sh runs **last**
(after `14-integrity`, also with `--from NN`), so its checks cover the whole install
(`80-backup`, `82-updates`, `85-disk`, `88-integrity` included). It keeps its number: the state
files of installed hosts, the docs and the fix sets name it.
Everything is logged to `/var/log/vanityhost-install.log`.

**The three confirms (`02-uplink`, `03-firewall`, `04-wireguard`).** Each of these phases can
lock you out, so `apply` arms a PID-1 rollback timer (`[firewall].confirm_timeout_s`, default
`120 s`) and `install.sh` **stops** (exit `3`). It never confirms on a timer or a keypress; the
proof is a new SSH login while the applying session stays open:

1. **On the host (Session 1 — keep this open):** run `sudo ./install.sh -c config.toml` (or
   `sudo phases/NN-name.sh -c config.toml apply`). When it exits `3`, **do not close Session 1** —
   it is your way back and `install.sh` checks that its `sshd` PID is still alive.
2. **On your workstation (Session 2 — new SSH login):** within `120 s`, open a **new** SSH
   session over the path the phase just switched to:
   - for `02-uplink` and `03-firewall`: SSH to the host as usual;
   - for `04-wireguard`: bring up your WireGuard tunnel on the workstation and SSH to the
     host's **WireGuard tunnel address** (`[wireguard].address`, e.g. `10.20.0.1`).
3. **On the host (inside Session 2):** confirm using the exact command printed by `install.sh`:

       cd /path/to/vanityhost && sudo ./install.sh -c /path/to/config.toml

   (Or, when running a single phase by hand: `sudo phases/NN-name.sh -c /path/to/config.toml confirm`.)
   Confirmation succeeds only if Session 2 is a new login (and for `04`, arrived inside
   `[wireguard].address`) **and** Session 1 is still open. `install.sh` then continues with
   the remaining phases.
4. **If Session 2 cannot connect:** do nothing. Wait out `[firewall].confirm_timeout_s`; the
   PID-1 rollback timer restores the previous state and logs a rollback event
   ([runbook.md#rollback-uplink](runbook.md#rollback-uplink),
   [rollback-firewall](runbook.md#rollback-firewall),
   [rollback-wireguard](runbook.md#rollback-wireguard)). Fix the cause and re-run.

A fresh install therefore takes four runs (stopping after `02`, `03`, and `04`). On an
installed host a re-run changes nothing and stops nowhere — use it after editing `config.toml`.

**Options:** `--from NN` starts at phase NN, `--only NN` runs one phase, `--no-preflight`
skips preflight on a fresh host. Exit: 0 done (10-selftest passed), 1 a phase failed or a
confirm was refused, 2 usage, 3 stopped for a confirm.

**Afterwards:** `sudo phases/10-selftest.sh -c config.toml apply --report-only` is the health
check any time ([sysop.md](sysop.md)). For the daily digest on your workstation, see
[digest.md](digest.md).

---

## The phases (reference)

install.sh runs these; each can also be run on its own:

    sudo phases/NN-name.sh -c config.toml apply      # (02/03/04: then `confirm` from a new session)
    sudo phases/NN-name.sh -c config.toml status

Every phase is idempotent and records itself in `/var/lib/vanityhost/state`.

| Phase | Does | Needs |
|---|---|---|
| 01-base | hostname, packages, admin user, sshd hardening, sysctl, unattended-upgrades, time sync | an authorized key for `[host].admin_user` |
| 02-uplink | secondary public addresses (confirm) | 01 |
| 03-firewall | nftables `inet edge`, `ip edge_nat`, `bridge isolate` (confirm) | 02 |
| 04-wireguard | `wg0` and its peers (confirm **over the tunnel**) | 03 |
| 05-incus | Incus, storage pool, `backnet` (`stop-dns-rebind`), `honeynet` (no DNS, no NAT), per-role private bridges (`vhp<label>`, no NAT, `stop-dns-rebind`), default profile | 04 |
| 06-logmon | the logmon container and its rsyslog receiver (`srchost.json`, quarantine) | 05 |
| 07-roles | canary, honey, ns, www, znc containers plus any enabled manifest roles (`roles/*/manifest.toml`); Incus forwards; `zzzz-sandbox.conf` drop-ins; log forwarding, heartbeats | 06 |
| 08-defcon | defcon in logmon (pinned binary, `[program_sources]` sender bindings, spool pull user) | 07, a pinned defcon binary |
| 09-viewers | viewer scripts, sudoers, the restricted viewer user (`vh-view`) | 07 (08 for defconlog) |
| 10-selftest | passive checks (`10-firewall` … `65-roles` … `88-integrity`) and optional `redteam`; install.sh runs it last | all (11–14 too) |
| 11-backup | the nightly sealed export and its read-only pull user (`[backup].enabled`) | 09, age recipients, the puller's key |
| 12-updates | Debian-security updates in www/ns/znc/logmon and enabled manifest roles (`apt_strategy = "auto"`, logmon last), canary/honey counted from the host, non-apt pin age checks (`PIN-STALE`/`PIN-OK`); never reboots (`[updates].enabled`, on by default) | 08; `[updates].apt_proxy` or `[backnet].nat` |
| 13-disk | disk alerting: `vh-diskcheck` every 15 min (bytes, inodes, fill date from live growth, per-container sizes; `[disk].enabled`, on by default) | 08 |
| 14-integrity | file integrity: host auditd watches on the host's and every container's sensitive files, locked until reboot (`-e 2`); AIDE nightly at 04:30 (`[integrity].enabled`, on by default; nothing in the containers) | 08; LAST (it locks the audit rules) |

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

**Does:** host and container log forwarding, heartbeats and caps; the built-in roles —
**canary** (always: OpenCanary on the backnet, reachable from backnet and WireGuard only),
**honey** (OpenCanary on the honeynet, hash-locked venv), **ns** (BIND, checked before
`rndc reconfig`), **www** (Debian's Caddy 2.6, `caddy validate` before reload), **znc**
(`znc.conf` from `[secrets].znc_config_file`) — plus every enabled **manifest role** under
`roles/<name>/manifest.toml` (single-container or multi-container `[[containers]]`); Incus
forwards. Monthly: `sudo phases/07-roles.sh -c config.toml refresh-canary` (security updates
for the canary).

### Enabling a manifest role

Manifest roles (`roles/<name>/manifest.toml`) are disabled by default. To enable one:

1. Add `[roles.<name>]` with `enabled = true` and its declared `role_keys` (e.g.
   `backnet_ip`, and any private-bridge keys for multi-container roles) plus its `[<section>]`
   keys and `[secrets]` paths to `config.toml`.
2. Place any pinned host binaries/secrets at the configured paths and set their SHA-256 pins.
3. Validate before applying:

       python3 -I lib/roles.py check <name>
       python3 -I -B lib/config.py check config.toml
       python3 -I -B lib/render.py config.toml build/preview

4. Apply with `sudo ./install.sh -c config.toml` (confirming `03-firewall` for the new role's
   egress/isolation rules).

**Egress and updates:** Manifest roles default to **default-deny egress** (`egress.mode = "none"`).
`restricted` allows only explicitly listed destinations (`role:<name>`, `container:<suffix>`,
or `cidr:<cidr>`); `internet` requires a written `reason`, enforces `deny_private = true`,
and gets per-address uplink-only SNAT (`ip edge_nat`) — private bridges never NAT. Debian
security updates come through `12-updates` (`[updates].apt_proxy` or `[backnet].nat`), so
roles with `egress.mode = "none"` or `"restricted"` still receive `apt_strategy = "auto"`
updates without opening role egress.

**`NoNewPrivileges` drop-in:** The Debian Incus image's LXC systemd generator writes
`zzz-lxc-service.conf`, which turns `NoNewPrivileges=no` on every service. For every manifest
role container with `sandbox.systemd_profile = "strict"`, `lib/render.py` automatically
installs `/etc/systemd/system/<unit>.d/zzzz-sandbox.conf` (sorting after `zzz-lxc-service.conf`)
to restore `NoNewPrivileges=yes`, and `65-roles` verifies `NoNewPrivs: 1` live in `/proc/<pid>/status`.

For writing a new role, see [role-developer-guide.md](role-developer-guide.md).

**Check:** `incus list` (all containers RUNNING); `https://www.<domain>/` answers with HSTS;
`dig @<ns public address> <domain> SOA` from a secondary; heartbeats from every host in
logmon's `/var/log/remote/<host>/heartbeat.log`; `65-roles` in `10-selftest`.

## 08-defcon

**Does:** installs the defcon binary into logmon (sha256 pinned by
`[defcon].binary_sha256`; build with `tools/build-defcon.sh`), `defcon.toml` (every key
explicit), the capped unit, defcon-heartbeat; a placeholder secrets file only if none
exists. The new config must load (`--replay /dev/null`) before defcon restarts. With
`[defcon].pull_authorized_keys_file`: openssh-server and rsync in logmon, the pull user
`[defcon].pull_user` whose keys may only `rrsync -ro` `out_dir`, and an sshd drop-in admitting
only that user by key (`sshd -t` first), reachable over WireGuard only — for the digest
([digest.md](digest.md)).

**Check:** `incus exec logmon -- systemctl is-active defcon`; `incus exec logmon -- cat
/var/lib/defcon/level` (5 when quiet); `incus exec logmon -- journalctl -u defcon -n 5`
shows `watching /var/log/remote/*/*.log`; `incus exec logmon -- cat
/var/spool/logmon/defcon/heartbeat` is fresh (written every 2 min). Pull access, from your
workstation over the tunnel: `rsync -e 'ssh -i KEY' spool@<logmon backnet_ip>:./ /tmp/x/`
copies the spool; `ssh -i KEY spool@<logmon backnet_ip> id` is refused.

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

**Before you run it:** put the YaLt viewer key(s), one public key per line, without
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
    yalt --check 10                               # every tab reports lines; exit 0

A second run of the phase reports `0 changed`.

## 10-selftest

**Does:** checks the installed host; changes nothing (it records itself only when every
check passes; results in `/run/vanityhost-selftest.txt`).

- `apply` — the passive checks (`tests/passive`), safe on any host, production included:
  the firewall tables and the rules the 2026-11-29 findings depend on; sshd, WireGuard and the
  viewer user; every container running on the right bridge; the log pipeline end to end (a
  fresh heartbeat from every sender reaches logmon) and the log caps; defcon (the pinned
  binary, its config, `[program_sources]` sender bindings, its heartbeat); each built-in
  service answering (www with its headers, ns with the installed serial, OpenCanary on the
  canary and honey, znc); **`65-roles`** (default Incus profile never nests, no non-decoy
  container listens on a database port beyond loopback, per-container limits/accounts/ports/
  verify & mask units/live `NoNewPrivs=1` for strict manifest roles, plus each enabled role's
  `passive.sh`); `70-fingerprint` (neutrality checks); with `[backup].enabled`, once
  11-backup has run, `80-backup` (timer, fresh, matching its manifest, secrets only as
  ciphertext, the pull user's forced command); once 12-updates has run, `82-updates` (timer,
  check in the last 36 h, masked apt timers, security-only drop-ins); once 13-disk has run,
  `85-disk` (timer, fresh, `/` and pool covered, nothing critical, steady-state warning);
  and once 14-integrity has run, `88-integrity` (auditd rules locked `-e 2`, AIDE db & timer).
- `redteam` — the active red-team round (`tests/active`): honeypot egress, a new account, a
  forged log line from the honeypot, lateral movement www → znc, a canary hit, a **real SSH
  login from an untrusted address** (the host's public address, as the viewer user with a
  throwaway key forced to `/bin/true`, removed again: `ssh-login-untrusted`, DEFCON 1), a
  **real backup pull** (with `[backup].enabled`: `backup-pull`), a stale DNS secondary. **These raise real alerts** (the canary hit is DEFCON 1): the phase refuses
  unless defcon runs with `--dry-run` (`[defcon].dry_run`, the lab) or you set
  `VH_SELFTEST_PAGES_OK=1` — then expect the pages and acknowledge them. A case whose rule and
  key already have an open incident is folded into it (no new page until the repeat).

**Check:** `sudo phases/10-selftest.sh -c config.toml apply` ends with `N passed, 0 failed`;
`status` shows the last results. In the lab, `lab/test-10-selftest.sh` also scans the public
addresses from outside (only the expected ports open) and runs the red-team round.

## 11-backup

The off-box backup ([design/backup.md](design/backup.md)). **The host only exports**; a
puller you run elsewhere (default: an always-on box at your home, over WireGuard) pulls the
export read-only and keeps the history in restic. No key that decrypts or writes a backup is
ever on the host: secrets are sealed with age to **public** recipients, and the restic
password lives only on the puller. `[backup].enabled = false` (the default): the phase
stops and disables the export timer and changes nothing else. Required for P1 customers.

**Does:**

1. Installs `age`, `rsync` (for `rrsync`) and `python3`; with a YubiKey recipient also
   `libpcsclite1` and the pinned `age-plugin-yubikey` (`[backup].yubikey_plugin_file`,
   checked against `yubikey_plugin_sha256`, installed as `/usr/local/bin/age-plugin-yubikey`).
   The plugin is needed to *encrypt* to a YubiKey recipient; the YubiKey itself never comes
   near the host.
2. Checks `[backup].recipients_file`: one age recipient per line; refuses anything that looks
   like a secret key (`AGE-SECRET-KEY-`, `AGE-PLUGIN-`); warns below two recipients; a test
   encryption to all of them must work.
3. Creates the pull user `[backup].pull_user` (`vhbackup`; system user, no password,
   root-owned home). Its `authorized_keys` is built from `[backup].pull_authorized_keys_file`
   with `restrict,command="/usr/local/sbin/vh-backup-serve <outbox_dir>"` (`rrsync -ro`, then one
   `vh-backup-pull` line with rrsync's exit status, SR-11): it can read the outbox and
   nothing else. sshd's `AllowUsers` gains it (`sshd -t` first). defcon raises `user-added`
   (DEFCON 2) once when the user is created: expected, ✅ it.
4. Installs `/usr/local/sbin/vh-backup-export`, `/etc/vanityhost/backup.env` (paths only),
   a copy of the config it ran with (`/etc/vanityhost/backup/config.toml`), and
   `vh-backup-export.timer` (`[backup].schedule`, default 02:30, randomised by 15 min).
5. Runs the first export if there is none.

**The export** (`/var/backups/vanityhost/current`, `root:vhbackup 0750`, replaced
atomically each night, one export, no history on the host): `manifest.json` (every file's
size and sha256, versions), `config/` (the config copy, the WireGuard conf, the
authorized-keys and recipients files), `site/` + `site-meta.tsv` + `site-links.tsv` (web_root,
read live from www, with every path's owner and mode; symlinks are listed, never created on the
host, and recreated in www on restore), `dns/` (the installed zone), `defcon/` (summaries,
heartbeat, level), and four sealed files: `secrets-host.age` (WireGuard private key, ZNC and
honey secrets), `secrets-www.age` (Caddy's data: ACME account, certificates, CA),
`secrets-znc.age` (ZNC's live znc.conf and znc.pem), `secrets-logmon.age` (the alerts
file). It logs `vh-backup-export: ok …` or `FAILED <part>: …` to syslog local6, forwarded
to logmon: defcon alerts [backup-export-failed](runbook.md#backup-export-failed), and
[backup-overdue](runbook.md#backup-overdue) when no pull completes for
`[backup].overdue_hours`.

### Before you run it: the two keys

Two recipients, so that **losing either one loses nothing**:

- **The YubiKey** (a YubiKey 5, PIV): your everyday restore identity. On your workstation
  (`apt install age pcscd`, the pinned plugin: `tools/install-backup.sh --yubikey` builds
  it), with the YubiKey plugged in:

      age-plugin-yubikey --generate --slot 1 --name vanityhost --pin-policy once --touch-policy always
      age-plugin-yubikey --list          # the recipient: age1yubikey1…
      age-plugin-yubikey --identity --slot 1 > ~/.config/vh-backup/yubikey-identity.txt

  The identity file is a stub that points at the key on the YubiKey (useless without the
  device and its PIN); keep it on the puller and the workstation, never on the host.
  Change the PIV PIN, PUK and management key from their defaults (`ykman piv access …`)
  before you rely on it.
- **The paper key**: the recovery identity, kept offline. On an offline machine (or a live
  USB), never on the host:

      age-keygen -o paper.agekey          # prints "Public key: age1…"
      lp paper.agekey                     # or copy the three lines by hand; qrencode -t ANSI < paper.agekey for a QR
      shred -u paper.agekey

  Print it twice; keep the copies in two places (a safe, a deposit box). The page holds the
  `AGE-SECRET-KEY-1…` line: whoever has it reads every backed-up secret. To use it, type it
  into a file only you can read (`umask 077`), restore, `shred -u` the file.

Put both **public** recipients in `[backup].recipients_file` on the host
(`/etc/vanityhost/backup_recipients`, one per line, `#` comments allowed), and the puller's
public SSH key (`ssh-keygen -t ed25519 -f ~/.ssh/vhbackup_ed25519 -N ''` on the puller) in
`[backup].pull_authorized_keys_file`. For a YubiKey recipient, also build the pinned plugin
for the host's architecture and place it at `[backup].yubikey_plugin_file`. The pin is
**age-plugin-yubikey 0.5.1**, the newest release at least 14 days old, built from its
crates.io source because that release ships no Linux binaries; the crate's checksum is
pinned in `tools/install-backup.sh`. On a Debian machine of the host's architecture (the
puller, if it matches): `tools/install-backup.sh --yubikey` builds it into
`~/.local/bin/age-plugin-yubikey`; copy that file to the host and set
`yubikey_plugin_sha256` to its `sha256sum` (a build is pinned by its own sha256).

**Check:** `sudo phases/11-backup.sh -c config.toml status`;
`journalctl -t vh-backup-export -n 2` shows `ok …`; `ls -la /var/backups/vanityhost/current`;
from the puller: `rsync -e 'ssh -i ~/.ssh/vhbackup_ed25519' --list-only vhbackup@<host tunnel address>:./`
lists the export, and `ssh -i ~/.ssh/vhbackup_ed25519 vhbackup@<host tunnel address> id` is
refused by rrsync. A second run reports `0 changed`.

## 12-updates

Security updates inside the containers ([design/container-updates.md](design/container-updates.md)).
One host timer (`vh-ct-update.timer`, daily at `[updates].schedule`, default 03:30: after the
00:00 snapshots, so the night's snapshot is a clean rollback point) runs Debian's
`unattended-upgrades` in www, ns, znc and **logmon last** (its own rsyslog/defcon restarts
can't drop the lines about the others), Debian-security origins only; needrestart restarts
the services that map an upgraded library. The canary and honey never get egress: their
pending security updates are counted from the host against the host's Debian-Security
index and alerted after 35/60 days (remedy: `refresh-canary`, a clean rebuild of honey).
Nothing is ever rebooted; a pending host reboot is reported and alerted after 14 days.
defcon: container-updates-behind, container-update-failed, host-reboot-pending,
updates-check-overdue ([runbook.md#container-updates-behind](runbook.md#container-updates-behind)).

**Does:**

1. www, ns, znc, logmon, and every enabled manifest role container with `updates.apt_strategy`
   in `("auto", "manual-refresh")`: installs `unattended-upgrades` and `needrestart`;
   `/etc/apt/apt.conf.d/52security-only` (clears Debian's default origins, Debian-Security
   only, `Automatic-Reboot "false"`, `APT::Update::Error-Mode "any"`, `.deb`s cleaned;
   proxy set when `[updates].apt_proxy` is configured) and `/etc/needrestart/conf.d/50-auto.conf`.
   Neutral files (no giveaway comments).
2. Every container: `apt-daily.timer` and `apt-daily-upgrade.timer` masked (honey, canary, and
   manifest roles too).
3. The host: `/usr/local/sbin/vh-ct-update`, `/etc/vanityhost/ct-update.json`,
   `vh-ct-update.service` and `.timer` (enabled). Also checks `pinned_date` ages for every
   non-apt artefact and nested OCI image (`vh-ct-update --pins-only` → `PIN-STALE` / `PIN-OK`,
   [runbook.md#pin-stale](runbook.md#pin-stale)). State: `/var/lib/vanityhost/updates/`.
4. On the first run, `vh-ct-update --scan-only` (counts, upgrades nothing), so
   `updates.json` is in logmon's out_dir (the digest's updates section) from day one.

**Check:** `sudo phases/12-updates.sh -c config.toml status`; `journalctl -t vh-updates -n 10`;
the self-test's `82-updates`. A second run reports `0 changed`.

## 13-disk

Disk alerting ([design/disk-alerting.md](design/disk-alerting.md)). `vh-diskcheck` runs on
the host every `[disk].interval` (default 15 min): df of `/`, the Incus storage pool's
filesystem and `[disk].extra_mounts`; du of every container's live rootfs and snapshots
(hourly, nice 19, ionice idle); the fill date from LIVE growth, so the snapshot ramp of the
first `snapshot_expiry` days never alarms. It logs to local6 (tag `vh-disk`, forwarded to
logmon) and defcon raises disk-space, disk-inodes, disk-projected, disk-steady-state,
disk-container and disk-check-overdue ([runbook.md#disk-space](runbook.md#disk-space)); a disk
alert clears itself when the host reports recovery. Runs after 08-defcon (it pushes its
summary into logmon). `[disk].enabled = false`: the phase stops and disables the timer.

**Does:**

1. Installs `/usr/local/sbin/vh-diskcheck`, `/etc/vanityhost/disk.json` (its settings, rendered
   from `[disk]` and `[incus]`: thresholds, the pool directory, the role → container map,
   K = snapshot_expiry / snapshot period), `vh-diskcheck.service` and `.timer` (enabled).
2. On the first run, one check now: it must write `/var/lib/vanityhost/disk.json` and push it
   into logmon's `[defcon].out_dir` (vh-digest's disk section). State:
   `/var/lib/vanityhost/disk-{history.jsonl,state.json,du-cache.json}`.
3. Nothing in the containers; the defcon side (`host_name`, `disk_overdue_minutes`) is in
   defcon.toml (08-defcon).

**Check:** `sudo phases/13-disk.sh -c config.toml status` (timer, last run, per filesystem: %
used, inodes, fill date, active alerts); `sudo phases/13-disk.sh -c config.toml check` runs one
check and prints its lines; `journalctl -t vh-disk -n 10`; the self-test's `85-disk` (and its
steady-state warning: the disk too small for the snapshot retention). A second run reports
`0 changed`.

## 14-integrity

File integrity ([security-review.md §2b](security-review.md#2b-sr-05-design-file-watches-auditd-and-a-nightly-aide-backstop), SR-05;
[sysop.md](sysop.md#file-integrity-auditd-and-aide-14-integrity)). Host only: a write from
inside an unprivileged container is a host audit record (the lab proof is in §2b), so the
containers get no package. Run it last: it locks the audit rules until the next reboot.

**Does:**

1. Installs `auditd`, `audispd-plugins`, `aide` on the host.
2. audispd's syslog plugin on (program `audispd`, facility authpriv: forwarded to logmon) and
   `/etc/rsyslog.d/40-audit.conf`, which passes only the record types defcon reads (SYSCALL,
   PATH, PROCTITLE, CONFIG_CHANGE, DAEMON_*, ANOM_*); the rest stays in `/var/log/audit`.
3. `/etc/apt/apt.conf.d/50vh-phase`: every dpkg run on the host logs a `vh-phase` window.
   Every phase that changes something logs one too (lib.sh), and re-baselines AIDE at its end
   (`vh-aide --accept <phase>`); `vh-ct-update` logs one around the container upgrades.
4. `/usr/local/sbin/vh-aide`, `/etc/aide/vh-aide.conf` (0600), `/etc/vanityhost/aide.json`,
   `vh-aide.service` (Nice 19, idle I/O) and `.timer` (`[integrity].aide_time`, default
   04:30: after the 03:30 updates, before the 06:30 digest); the first database
   (`/var/lib/aide/vh-aide.db`, 0600 in a 0700 directory) if there is none.
5. LAST: `/etc/audit/rules.d/50-vanityhost.rules` (rendered: one `-w PATH -p wa -k
   vh-<group>:<where>` per watched path and tree; a path whose parent directory doesn't exist
   is skipped with a note), Debian's `audit.rules` removed (its `-D` would run after ours),
   `augenrules --load`, which ends with `-e 2`. Already locked and different: the new file
   waits for the next reboot ([sysop.md](sysop.md#changing-the-audit-rules)).

**Check:** `sudo phases/14-integrity.sh -c config.toml status`; `sudo phases/14-integrity.sh
-c config.toml check` runs AIDE now and prints the verdicts; the self-test's `88-integrity`
(after 14 has run); `lab/test-integrity.sh` in the lab. A second run reports `0 changed`.

## The backup puller (vh-backup)

`vh-backup` (`components/backup`) pulls the export over WireGuard, checks it against its
manifest, stores it in a restic repository, copies it to a second repository, applies
retention and checks the data now and then. It runs as your own user from a systemd user
timer, one config per cluster (`~/.config/vh-backup/<name>.toml`). For P1 customers, your
puller pulls theirs (one config each).

**Where:** an always-on box at home (the default: an arm64 board such as an Orange Pi,
headless, Debian or Armbian), or your workstation. It needs WireGuard to the host (a
`[[wireguard.peers]]` entry with `ssh_to_host`), `rsync bzip2 curl python3`, and disk for
the repository.

1. **Install** (as yourself, no sudo):

       /path/to/vanityhost/tools/install-backup.sh --name <name> [--yubikey]

   It downloads the **pinned restic 0.19.1** for this machine's architecture (x86_64 or
   aarch64) and refuses it unless both the download's and the binary's sha256 match the
   pins (`components/backup/config.example.toml`, `[restic_sha256]`); `vh-backup` checks
   the binary's sha256 again on every run. `--yubikey` builds age-plugin-yubikey 0.5.1
   from crates.io (`cargo install --locked`; it refuses unless the registry's checksum
   for the crate is the pinned one; needs `cargo pkg-config libpcsclite-dev`). Restores
   with the YubiKey need it and `pcscd`.
2. **Headless box:** `sudo loginctl enable-linger $USER` once, or the user timer only runs
   while you're logged in.
3. **The repository password** (never in the config). Generate one
   (`openssl rand -base64 32`), keep a copy with the paper key (without it the repository
   is unreadable), then one of:
   - desktop: `secret-tool store --label 'vh-backup <name>' vh-backup <name>` and
     `password_command = "secret-tool lookup vh-backup <name>"` (needs a desktop keyring);
   - **headless** (the home box): a file only you can read:
     `(umask 077; cat > ~/.config/vh-backup/<name>.pass)` and
     `password_file = "~/.config/vh-backup/<name>.pass"` (vh-backup refuses it unless it is
     yours and 0600/0400);
   - or systemd-creds (encrypted to the machine's TPM or host key):
     `systemd-creds --user encrypt --name=vh-backup - ~/.config/vh-backup/<name>.cred`, then
     `password_command = "systemd-creds --user decrypt --name=vh-backup ~/.config/vh-backup/<name>.cred -"`.
4. **The second copy** (`copy_to`; **required for P1 customers**: `require_copy = true`,
   optional for your own cluster): an S3-compatible bucket with **versioning and object
   lock**, retention at least the monthly keep (12 months). Backblaze B2 is the default:
   create a bucket with object lock enabled, an application key limited to it, then
   `copy_to = "s3:https://s3.<region>.backblazeb2.com/<bucket>/<name>"` and
   `AWS_ACCESS_KEY_ID=…` / `AWS_SECRET_ACCESS_KEY=…` in `copy_env_file` (0600). Any
   S3-compatible endpoint works. The copy has its own password (`copy_password_file` or
   `copy_password_command`).
5. **The host's key:** `ssh-keyscan -t ed25519 <host tunnel address> >
   ~/.config/vh-backup/<name>.known_hosts` over the tunnel, compare its fingerprint with
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host, set `known_hosts`.
6. **Alerts:** `webhook_file` (a Discord webhook URL) and/or `ntfy_file` (an ntfy topic
   URL), files 0600. [backup-failed](runbook.md#backup-failed) and
   [backup-anomaly](runbook.md#backup-anomaly) go there.
7. **First run:** `vh-backup --config ~/.config/vh-backup/<name>.toml init`, then `… run`
   (`ok: snapshot …`), then `systemctl --user daemon-reload && systemctl --user enable --now
   vh-backup-<name>.timer` (04:00 UTC, after the host's export).
8. **Prove a restore** before you rely on it: `vh-backup --config … restore --to /tmp/r
   --secrets ~/.config/vh-backup/yubikey-identity.txt` (touch the YubiKey), check the files,
   `shred` `/tmp/r/secrets`. Do it once with the paper key too.

The digest can show the last backup: `backup_state_file` in its config, when it runs on the
same machine ([digest.md](digest.md)).
