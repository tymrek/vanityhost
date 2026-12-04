# Security review plan (pre-go-live)

Status: **approved, in progress** (merged 2026-12-04; baseline commit `045be6d`, `defcon 0.5.0`;
line numbers refer to that baseline). Operator priorities (2026-12-03): the Highs SR-01/02/03/05/06
and SR-16/17/18/19 first; SR-14 is merged with SR-16; SR-19 is High.
Applies as a release gate before moving production onto a vanityhost install and before the
P1 pilot customer goes live.

**Why this review exists:** `defcon < 0.4.5` missed every real SSH login on Debian 13
because OpenSSH 10 logs sessions as `sshd-session` (and `sshd-auth`), while `defcon`
matched only `sshd`. The earlier red-team tests passed because they forged `logger -t sshd`
lines — testing what we *assumed* the system logged, not what Debian 13 actually writes.
This plan audits the whole stack systematically so no other silent blind spot survives into
production.

Placeholders in this document: `example.com`, `198.51.100.216/29`. Every cell below is
verified against the repository at `045be6d` or explicitly marked **`verify in lab`**.

---

## 1. Event coverage matrix

Forwarding baseline from `config.example.toml` and `templates/common/etc/rsyslog.d/50-forward.conf`:
- **Host & all non-`logmon` containers:** forward facilities `auth`, `authpriv`, `kern`,
  `local5`, `local6`, and programs `znc`, `sshd` via TCP:514 to `logmon`.
- **`logmon` itself (`lib/render.py` `common("logmon", forward=False)`):** does **not**
  forward its own local syslog into `/var/log/remote/logmon/` (see **SR-02**).
- **`honey` quarantine (`10-receive.conf`):** anything from `honey` with `$programname`
  other than `opencanary` or `heartbeat` goes to `honey/untrusted.log` (ignored by
  `defcon`, by design).

| # | Event class | Scope | Source program (Debian 13) | Facility | Forwarded by | File on `logmon` | `defcon` rule | Level | Runbook anchor | Real-event lab test (never forged) |
|---|---|---|---|---|---|---|---|---|---|---|
| 1a | SSH login & failure (incl. `AllowUsers` refusal) | Host | `sshd-session`, `sshd-auth`, `sshd` (verified in `rules.rs:289`; `verify in lab` exact refusal program) | `auth` / `authpriv` (`verify in lab`) | `50-forward.conf` (`auth`/`authpriv`; note `programs` only has `sshd`, see **SR-04**) | `<host>/sshd-session.log` (`verify in lab`) | `ssh-login`, `ssh-login-untrusted`, `ssh-fail-trusted`, `ssh-fail-untrusted` | 5 / 1 / 4 / 2 | `#ssh-login-untrusted`, `#ssh-fail-untrusted` | Real `ssh` login from untrusted IP (`redteam.sh` S1); real bad-key & refused-user (`root`) `ssh` attempts from trusted and untrusted IPs |
| 1b | SSH login & failure on `logmon:22` (`spool` pull user) | `logmon` | `sshd-session`, `sshd-auth`, `sshd` (`verify in lab`) | `auth` / `authpriv` (`verify in lab`) | **NOT FORWARDED** (`logmon` has no `50-forward.conf`; **SR-02**) | **NONE** (local `/var/log/auth.log` only) | **NONE** (blind; **SR-02**) | — | — | Real `ssh` login and bad-key failure to `logmon:22` over WireGuard; assert arrival in `logmon` remote logs and `defcon` once fixed |
| 2a | `sudo` password failure | Host, containers | `sudo` (`verify in lab` exact format on Debian 13) | `authpriv` (`verify in lab`) | `50-forward.conf` (`authpriv`) | `<host>/sudo.log` | `sudo-fail` (`rules.rs:290-294`, matches `"incorrect password attempt"`) | 3 | `#sudo-fail` | Real `sudo -S true <<< wrongpass` as non-root user on host and in a container |
| 2b | `sudo` successful escalation, `su`, `passwd`/`chpasswd` | Host, containers | `sudo`, `su`, `passwd`, `chpasswd` (`verify in lab`) | `authpriv` / `auth` (`verify in lab`) | `50-forward.conf` (`auth`/`authpriv`; not `logmon`) | `<host>/{sudo,su,passwd,chpasswd}.log` (`verify in lab`) | **NONE** (**SR-06**) | — | — | Real `su`, `passwd`, and unexpected `sudo` command execution in lab; check log arrival and new rule once added |
| 3a | Account creation (`useradd` / `adduser`) | Host, containers (except `logmon`, **SR-02**) | `useradd` (`shadow` 4.17; `adduser` invokes `useradd`; `verify in lab`) | `authpriv` (`verify in lab`) | `50-forward.conf` (`authpriv`) | `<host>/useradd.log` | `user-added` / `user-added-expected` (`rules.rs:167-207`) | 2 / 4 (3 on repeat) | `#user-added`, `#user-added-expected` | Real `useradd` of unexpected user (`redteam.sh` T2), expected user on right/wrong host, expected user with wrong shell/UID/home (`test-defcon-050.sh`) |
| 3b | Account modification (`usermod`) | Host, containers (except `logmon`) | `usermod` (`verify in lab`) | `authpriv` (`verify in lab`) | `50-forward.conf` (`authpriv`) | `<host>/usermod.log` | `user-modified` (`rules.rs:214-258`: expected accounts + privileged groups only; **SR-07** misses non-expected accounts' shell/home/UID) | 2 / 4 | `#user-modified` | Real `usermod -s /bin/bash` on expected account and on `nobody`/`caddy`; real `usermod -aG sudo` |
| 3c | Group membership via `gpasswd` / `adduser <u\> <g\>` / `groupmod` | Host, containers | `gpasswd`, `groupmod`, `usermod` (`verify in lab`) | `authpriv` (`verify in lab`) | `50-forward.conf` (`authpriv`) | `<host>/gpasswd.log` (`verify in lab`) | **NONE** (**SR-06** bypasses `usermod`) | — | — | Real `gpasswd -a <user> sudo` and `adduser <user> sudo` on host and container |
| 3d | Account deletion (`userdel` / `deluser`) | Host, containers (except `logmon`) | `userdel` (`verify in lab`) | `authpriv` (`verify in lab`) | `50-forward.conf` (`authpriv`) | `<host>/userdel.log` | `user-deleted` (`rules.rs:262-271`) | 2 (expected) / 3 (other) | `#user-deleted` | Real `userdel` of temporary user and disposable expected user (`test-defcon-050.sh`) |
| 4 | SSH `authorized_keys` changes | Host (`admin`, `viewer`, `vhbackup`), `logmon` (`spool`) | None today (needs `auditd`/AIDE) | — | **NOT LOGGED** (**SR-05**) | **NONE** | **NONE** (**SR-05**; passive drift checked only when `10-selftest` runs) | — | — | Append a key to `authorized_keys`; verify whether any real-time alert fires (currently none; planned AIDE/auditd) |
| 5a | Firewall drops: uplink `inet edge input` | Host | `kernel` (`TELESCOPE: `) | `kern` | `50-forward.conf` (`kern`) | `<host>/kernel.log` | `telescope`, `scanner`, `telescope-surge` (`rules.rs:331-339`) | 5 / 4 / 3 | `#telescope`, `#scanner`, `#telescope-surge` | Real TCP SYN probe from crash (`198.51.100.217`) to closed port on `.218` / `.219` |
| 5b | Firewall drops: `inet edge input` from `incusbr0`, `honeynet`, `wg0` → host | Host | **NONE** (`nftables.conf:30` logs `iifname $PUBIF` only; only `$CANARY` logs `CANARY-OUT`) | — | **NOT LOGGED** (**SR-09**, **SR-14**) | **NONE** | **NONE** (**SR-09**, **SR-14**) | — | — | Real TCP connect from `www` to `[backnet].host_ip:22` and from `honey` to `[honeynet].host_ip:22`; confirm drop + log once fixed |
| 5c | Firewall drops: `inet edge forward` & `bridge isolate` | Host | `kernel` (`FWD-DROP: `) | `kern` | `50-forward.conf` (`kern`) | `<host>/kernel.log` | `internal-blocked` (container unicast = 2, WG = 3), `fwd-drop` (5), `dns-flood` (3) (`rules.rs:348-363`) | 2 / 3 / 5 | `#internal-blocked`, `#dns-flood` | Real `www` → `znc` TCP connect (`redteam.sh` F2); real WG → `ns:22` probe; real external port-53 flood to `ns` |
| 5d | Firewall drops: `HONEY-OUT` & `CANARY-OUT` | Host | `kernel` (`HONEY-OUT: `, `CANARY-OUT: `) | `kern` | `50-forward.conf` (`kern`) | `<host>/kernel.log` | `honeypot-egress` (2), `canary-egress` (2) (`rules.rs:340-347`) | 2 | `#honeypot-egress`, `#canary-egress` | Real outbound TCP connect from `honey` (`redteam.sh` T1) and from `canary` to `1.1.1.1:443` |
| 6 | WireGuard peer / handshake / interface changes | Host | `systemd`, `wg-quick`, `kernel` (`verify in lab`: `wg set` logs nothing by default!) | `daemon` / `kern` (`verify in lab`) | `daemon` **NOT FORWARDED** (**SR-08**) | **NONE** | **NONE** (**SR-08**; `10-selftest` `20-access` checks peer count passively) | — | — | Real `wg set wg0 peer ...` on lab host; verify whether kernel/syslog emits anything (expected: silent without auditd/periodic check) |
| 7 | Systemd unit & timer changes (`daemon-reload`, enable/disable, edits) | Host, containers | `systemd` (`verify in lab`) | `daemon` (`verify in lab`) | **NOT FORWARDED** (`daemon` not in `50-forward.conf`; **SR-08**) | **NONE** | **NONE** (**SR-08**) | — | — | Real `systemctl stop` / drop-in edit of a unit in lab; check whether anything reaches `logmon` |
| 8 | Package installs & removals | Host, containers | `dpkg`, `apt`, `unattended-upgrade` (`verify in lab`) | Local `/var/log/dpkg.log`, `/var/log/apt/history.log` (not syslog) | **NOT FORWARDED** (**SR-08**; `12-updates` design covers scheduled updates only) | **NONE** | **NONE** (**SR-08**; AIDE/apt-source check planned on `ROADMAP.md`) | — | — | Real `apt-get install` / `remove` of a harmless package in lab; verify zero alert today |
| 9 | Incus container lifecycle & config changes (`incus exec`, `config set`, `launch`, `delete`) | Host | `incusd` (`verify in lab`) | `daemon` (`verify in lab`) | **NOT FORWARDED** (**SR-08**) | **NONE** | **NONE** (**SR-08**; stopped container caught within 15 min by `host-silence`) | — | — | Real `incus config set` / `incus launch` on lab host; check journal and `logmon` |
| 10 | Cron jobs (`crontab`, `/etc/cron.*`) | Host, containers | `CRON`, `crontab` (`verify in lab`) | `cron` (`verify in lab`) | **NOT FORWARDED** (`cron` not in `50-forward.conf`; **SR-08**) | **NONE** | **NONE** (**SR-08**) | — | — | Real `crontab -e` / drop file in `/etc/cron.d/` in lab; verify zero alert today |
| 11 | Kernel: OOM killer, segfaults, module loads, AppArmor denials | Host | `kernel` (`verify in lab`) | `kern` | `50-forward.conf` (`kern`) | `<host>/kernel.log` | **NONE** (`rules.rs:326-364` ignores every `kernel` line except the 4 firewall prefixes; **SR-08**) | — | — | Real harmless module load (`modprobe dummy`) and test process segfault in lab; verify arrival in `<host>/kernel.log` and no rule |
| 12 | Internal canary hits (SSH, HTTP, MySQL, SMB `full_audit`) | `canary` | `opencanary` (via `imfile` `40-opencanary.conf`, Tag `opencanary`; `30-samba-audit.conf` feeds Samba `local7` → `/var/log/samba-audit.log` → OpenCanary) | `local6` | `50-forward.conf` (`local6`) | `canary/opencanary.log` | `canary-hit` (`rules.rs:489-499`) | 1 | `#canary-hit` | Real HTTP POST (`redteam.sh` C1), real SSH connect, real MySQL connect, and real SMB share read (`smbclient`) from `www` to `canary` |
| 13 | Public honeypot hits & container touching honeypot | `honey` | `opencanary` (via `imfile` `40-opencanary.conf`, Tag `opencanary`) | `local6` | `50-forward.conf` (`local6`) | `honey/opencanary.log` | `honey-internal` (1), `honey-brute` (3), `multi-vector` (3), `honey-login`/`honey-touch` (4), `honey-test` (5) (`rules.rs:500-526`) | 1 / 3 / 4 / 5 | `#honey-internal`, `#honey-brute`, `#multi-vector` | Real FTP/HTTP login from external lab address; real TCP connect from `www` to `honey` public IP (`honey-internal`) |
| 14 | Changes to sensitive files (`/etc/{passwd,shadow,sudoers*,ssh}`, `nftables`, `defcon`) | Host, containers | None today (requires AIDE / `auditd`) | — | **NOT LOGGED** (**SR-05**) | **NONE** | **NONE** (**SR-05**; planned on `ROADMAP.md`) | — | — | Edit `/etc/nftables.conf` or `/etc/sudoers.d/test` in lab; confirm currently detected only on next `10-selftest` run |
| 15a | Backup export & backup pull (`11-backup`) | Host | `vh-backup-export` (export), `sshd-session` (`Disconnected from user <pu>`) | `local6` (verify `vh-backup-export` facility in lab), `auth`/`authpriv` | `50-forward.conf` | `<host>/vh-backup-export.log`, `<host>/sshd-session.log` | `backup-export-failed` (2), `backup-export-ok` (5), `backup-pull` (5), `backup-overdue` (3/2) (`rules.rs:308-315,368-377`, `main.rs:201-224`) | 2 / 3 / 5 | `#backup-export-failed`, `#backup-overdue` | Real `11-backup export` (ok + forced failure) and real `rsync` pull (`redteam.sh` S2, `lab/test-backup.sh`) |
| 15b | Digest pull (`spool` in `logmon`) | `logmon` | `sshd-session` + `rrsync` (`verify in lab`) | `auth`/`authpriv` | **NOT FORWARDED** (**SR-02**) | **NONE** | **NONE** (**SR-02**) | — | — | Real `rsync` pull and refused `ssh spool@<logmon> id` over lab tunnel (`lab/test-digest.sh`) |
| 15c | Viewer user (`vh-view`) accepted & refused requests | Host | `vh-view` (`templates/host/usr/local/bin/vh-view:13`), `sshd-session` | `auth` (`auth.warning`) | `50-forward.conf` (`auth`) | `<host>/vh-view.log` | **NONE** (`rules.rs` has no `"vh-view"` arm; **SR-01**) | — | `#vh-view-refused` (exists in runbook, never raised by `defcon`) | Real `ssh viewer@<host> id` over lab tunnel; verify arrival in `<host>/vh-view.log` and rule once fixed |
| 16 | `defcon` itself stopping, crashing, or being reconfigured | `logmon` | `systemd` (inside `logmon`), `defcon-heartbeat` (`heartbeat` file) | `daemon` (local) / file | **NOT FORWARDED** (**SR-10**; watched only by external `logmon-deadman` and `clusterwatch`) | **NONE** | **NONE** (self-monitoring impossible when stopped; **SR-10**) | — | `#deadman-defcon`, `#deadman-stale` | Stop `defcon.service` in lab; verify `defcon-heartbeat` flips `defcon=inactive` within 2 min and document dead-man gap |
| 17 | Clock / time changes | Host | `systemd-timesyncd` / `systemd` (`verify in lab`) | `daemon` (`verify in lab`) | **NOT FORWARDED** (**SR-08**) | **NONE** | **NONE** (**SR-08**) | — | — | Real `timedatectl` / clock step on lab VM; verify journald vs `logmon` |
| 18 | Log silence, host silence & overdue checks | Host, containers, `logmon` | `heartbeat` (`logger -p local6.info -t heartbeat`), `vh-disk` (`local6`), internal timers in `defcon` | `local6` | `50-forward.conf` (`local6`) | `<host>/heartbeat.log`, `<host>/vh-disk.log` | `host-silence` (2), `log-silence` (2), `disk-check-overdue` (3/2), `backup-overdue` (3/2) (`main.rs:136-173`) | 2 / 3 | `#host-silence`, `#log-silence`, `#disk-check-overdue`, `#backup-overdue` | Real `systemctl stop heartbeat.timer` on one container (F3) and `systemctl stop rsyslog` on `logmon` (wait for timeout in fast lab config) |
| 19a | Web traffic & exploit probes (`www`) | `www` | `caddy-access` (`40-caddy.conf` `imfile`, Tag `caddy-access`) | `local6` | `50-forward.conf` (`local6`) | `www/caddy-access.log` | `web-probe` (4), `web-probe-burst` (3), `web-4xx`/`5xx` (5/4), `web-4xx-burst`/`5xx-burst` (3), `multi-vector` (3), `web-crawler`/`web-ok` (5) (`rules.rs:436-473`) | 3 / 4 / 5 | `#web-probe-burst`, `#web-5xx-burst`, `#web-4xx-burst`, `#multi-vector` | Real HTTPS requests (`curl`) for `/`, `/.env` (15×), 404s, and 5xx from crash |
| 19b | DNS security, transfers & secondary sync (`ns`, host) | `ns`, host | `named` (`local5`), `dnscheck` (`local6`) | `local5`, `local6` | `50-forward.conf` (`local5`, `local6`) | `ns/named.log`, `<host>/dnscheck.log` | `dns-refused-burst` (3), `dns-axfr-denied` (4), `dns-axfr-ok` (5), `dns-primary-down` (2), `dns-secondary-stale` (3), `dns-xfer-fail` (3), `dns-secondary-unreachable` (4) (`rules.rs:403-434`) | 2 / 3 / 4 / 5 | `#dns-primary-down`, `#dns-secondary-stale`, `#dns-xfer-fail`, `#dns-refused-burst` | Real `dig AXFR` from non-secondary (from host backnet), real `systemctl stop named` + `dnscheck --syslog`, real stale lab secondary (not forged `logger`, **SR-13**) |
| 19c | ZNC auth failures (`znc`) | `znc` | `znc` (**`verify in lab`**: `znc.service` runs `--foreground` without explicit syslog; **SR-03**) | `daemon` (`verify in lab`) | `50-forward.conf` (`programs = ["znc", ...]`, only if rsyslog reads journald; **SR-03**) | `znc/znc.log` (**`verify in lab`**) | `znc-auth-fail` (`rules.rs:300-306`) | 3 | `#znc-auth-fail` | Real bad-password TLS IRC login to `znc:6697` over lab WireGuard; verify whether a line actually reaches `znc/znc.log` and matches `rules.rs:302` |
| 19d | Disk space, inodes, projected fill & steady state (`13-disk`) | Host | `vh-disk` (`vh-diskcheck`, `local6`) | `local6` | `50-forward.conf` (`local6`) | `<host>/vh-disk.log` | `disk-space` (3/2), `disk-inodes` (3/2), `disk-projected` (2), `disk-steady-state` (3), `disk-container` (3/2) + `CLEAR` (`rules.rs:112-158`) | 2 / 3 | `#disk-space`, `#disk-inodes`, `#disk-projected`, `#disk-steady-state`, `#disk-container` | Real loopback mount fill + cleanup + forged container `CLEAR` (`lab/test-defcon-050.sh`) |

### 1.1 Lab verification (2026-12-04, `lab/test-coverage.sh`)

`lab/test-coverage.sh` (crash: setup and the events that must come from outside) and
`tests/coverage/coverage.sh` (run on the lab host by `phases/10-selftest.sh coverage`, which
refuses unless defcon runs `--dry-run` and `VH_COVERAGE_LAB=1`) make every row's event happen
for real and follow it: the source's journal (program and facility), the file on logmon,
then `defcon --replay` of exactly those lines. A covered row FAILs unless every stage
holds; a GAP row must still prove the event happened (journal, or a control), and FAILs if
defcon turns out to cover it (so this doc can't go stale silently). 50 rows, every one as
expected, on HEAD `6af8c13` + the harness, defcon 0.5.1, snapshot `10-selftest`.

**The `verify in lab` cells, observed on Debian 13:**

- **1a/1b SSH:** every login, bad key and refused user (root: `PermitRootLogin no`, not in
  `AllowUsers`) is `sshd-session`, facility **auth** → `<host>/sshd-session.log`. Same
  program inside logmon, where it stays local (SR-02).
- **2a sudo:** a wrong password by a **sudoer** logs `N incorrect password attempt` →
  `sudo-fail` 3. A wrong password by a user **not in sudoers** logs `pam_unix(sudo:auth):
  authentication failure`, `auth could not identify password` and `user NOT in sudoers`,
  never "incorrect password attempt": **no rule** (new; added to SR-06). Facility authpriv.
- **2b:** `sudo` (authpriv) → `sudo.log`; `su` (auth and authpriv) → `su.log`; `passwd -l`
  (authpriv) → `passwd.log` (and `chpasswd.log`); `chpasswd` (authpriv) → `chpasswd.log`.
  All on logmon, no rule (SR-06).
- **3a-3d:** `useradd`, `usermod`, `userdel`, `gpasswd`, `groupadd`, `groupmod`, `groupdel`: all
  authpriv, each its own file (`gpasswd.log`, `groupmod.log`, …). `gpasswd` and the group
  tools have no rule (SR-06); `usermod -s /bin/bash nobody` has none (SR-07).
- **6 WireGuard:** `wg set … peer` logs **nothing at all**, not even to the journal.
- **7 systemd:** `systemctl stop/start` logs as `systemd`, facility daemon: journal only.
- **8 dpkg:** nothing in the journal (`/var/log/dpkg.log` only).
- **9 incus:** `incus config set` logs nothing to the journal.
- **10 cron:** cron isn't installed in the containers; a file in `/etc/cron.d` logs nothing.
- **11 kernel:** a real segfault reaches `<host>/kernel.log` (kern); no rule.
- **15c vh-view:** `vh-view`, facility auth → `<host>/vh-view.log`; no rule (SR-01).
- **16 defcon stopped:** `systemd` (daemon) in logmon's journal only; `defcon-heartbeat`
  reports `defcon=inactive` within 70 s (for crash's dead-man; nothing in the repo alerts:
  SR-10).
- **17 clock:** `date -s` logged nothing.
- **19c ZNC:** a real TLS login with a wrong password logs **nothing anywhere** (no line in
  the container's journal, none on logmon): `znc-auth-fail` can never fire. SR-03 confirmed
  blind (fix: ZNC's `adminlog` module, target syslog).
- **SR-16:** from honey, `getent ahostsv4 deb.debian.org` **resolves** through the host's
  dnsmasq: the honeynet has a working DNS path to the internet.
- **New, SR-31:** a probe of the **apex name** (`https://example.com/.env`, the redirect block)
  is never logged; the site name over https and over http (the site block logs its own
  redirect) are. Requests by bare IP were not tested.
- Lab limits: crash is trusted and the DNS secondary in the lab, so an outside FTP login on
  the honeypot is `honey-test` 5 (an untrusted source gives `honey-login` 4) and an outside
  query to ns:53 is allowed (row not run). Backup (needs 11-backup), a stale secondary
  (SR-13) and disk are covered by `lab/test-backup.sh`, the red team and
  `lab/test-defcon-050.sh`.

| Row | Real event | Expected | Emitted (program(facility)) | On logmon | defcon (replay) | Result |
|---|---|---|---|---|---|---|
| 1a-login | host: a real SSH login from an untrusted address | ssh-login-untrusted:1 | sshd-session(auth) | <host>/sshd-session.log | ssh-login-untrusted:1 | covered |
| 1a-badkey | host: a real SSH attempt with a key that isn't authorized | ssh-fail-untrusted:2 | sshd-session(auth) | <host>/sshd-session.log | ssh-fail-untrusted:2 | covered |
| 1a-root | host: a real SSH attempt as root (PermitRootLogin no, not in AllowUsers) | ssh-fail-untrusted:2 | sshd-session(auth) | <host>/sshd-session.log | ssh-fail-untrusted:2 | covered |
| 1b-logmon | logmon: a real SSH login and pull as spool (the digest pull user) | GAP:SR-02 | sshd-session(auth) | none | none | GAP SR-02 confirmed: not on logmon |
| 1b-logmon-fail | logmon: a real SSH attempt as spool with a key that isn't authorized | GAP:SR-02 | sshd-session(auth) | none | none | GAP SR-02 confirmed: not on logmon |
| 3a-useradd-host | host: a real useradd of an unexpected user | user-added:2 | useradd(authpriv) | <host>/useradd.log | user-added:2 | covered |
| 3a-useradd-ct | www: a real useradd of an unexpected user | user-added:2 | useradd(authpriv) | www/useradd.log | user-added:2 | covered |
| 2a-sudo-nonsudoer | host: a real sudo with a wrong password by a user NOT in sudoers | GAP:SR-06 | sudo(authpriv) | <host>/sudo.log | none | GAP SR-06 confirmed: no rule |
| 2a-sudo-fail | host: a real sudo with a wrong password by a sudoer | sudo-fail:3 | sudo(authpriv) | <host>/sudo.log | sudo-fail:3 | covered |
| 2b-sudo-ok | host: a real sudo by root (successful escalation) | GAP:SR-06 | sudo(authpriv) | <host>/sudo.log | none | GAP SR-06 confirmed: no rule |
| 2b-su | host: a real su | GAP:SR-06 | su(auth) su(authpriv) | <host>/su.log | none | GAP SR-06 confirmed: no rule |
| 2b-chpasswd | host: a real chpasswd | GAP:SR-06 | chpasswd(authpriv) | none | none | GAP SR-06 confirmed: not on logmon |
| 2b-passwd | host: a real passwd -l | GAP:SR-06 | passwd(authpriv) | <host>/passwd.log | none | GAP SR-06 confirmed: no rule |
| 3b-usermod-other | www: a real usermod -s /bin/bash nobody (not an expected account) | GAP:SR-07 | usermod(authpriv) | www/usermod.log | none | GAP SR-07 confirmed: no rule |
| 3b-usermod-sudo | www: a real usermod -aG sudo | user-modified:2 | usermod(authpriv) | www/usermod.log | user-modified:2 | covered |
| 3c-gpasswd | www: a real gpasswd -a USER adm | GAP:SR-06 | gpasswd(authpriv) | www/gpasswd.log | none | GAP SR-06 confirmed: no rule |
| 3c-groupmod | www: a real groupadd + groupmod -n | GAP:SR-06 | groupadd(authpriv) groupmod(authpriv) groupdel(authpriv) | www/groupadd.log www/groupdel.log www/groupmod.log | none | GAP SR-06 confirmed: no rule |
| 3d-userdel | www: a real userdel | user-deleted:3 | userdel(authpriv) | www/userdel.log | user-deleted:3 | covered |
| 4-authkeys | host: a key appended to an authorized_keys file | GAP:SR-05 | none | none | none | GAP SR-05 confirmed: not on logmon |
| 14-sensitive | host: a file dropped into /etc/sudoers.d | GAP:SR-05 | none | none | none | GAP SR-05 confirmed: not on logmon |
| 5b-ct-host | www -> the host's backnet address :22 (dropped by input) | GAP:SR-09 | none | none | none | GAP SR-09 confirmed: not on logmon |
| 5b-honey-host | honey -> the host's honeynet address :22 (dropped by input) | GAP:SR-14 | none | none | none | GAP SR-14 confirmed: not on logmon |
| 5c-lateral | www -> znc :22 (bridge isolate) | internal-blocked:2 | kernel(kern) | <host>/kernel.log | internal-blocked:2 | covered |
| 5d-honey-out | honey -> 1.1.1.1:443 | honeypot-egress:2 | kernel(kern) | <host>/kernel.log | honeypot-egress:2 | covered |
| 5d-canary-out | canary -> 1.1.1.1:443 | canary-egress:2 | kernel(kern) | <host>/kernel.log | canary-egress:2 | covered |
| 16-honey-dns | honey: a recursive DNS lookup through the host's dnsmasq | VERIFY:SR-16 | none | none | none | VERIFIED: RESOLVES (151.101.130.132): honeynet DNS egress works; none |
| 6-wg | host: a real wg set: a peer added and removed | GAP:SR-08 |  | none | none | GAP SR-08 confirmed: not on logmon |
| 7-systemd | www: a real systemctl stop/start of a timer | GAP:SR-08 | systemd(daemon) | none | none | GAP SR-08 confirmed: not on logmon |
| 8-dpkg | www: a real dpkg -i and -r of a package | GAP:SR-08 | none | none | none | GAP SR-08 confirmed: not on logmon |
| 9-incus | host: a real incus config set/unset on www | GAP:SR-08 | none | none | none | GAP SR-08 confirmed: not on logmon |
| 10-cron | www: a file dropped into /etc/cron.d | GAP:SR-08 | none | none | none | GAP SR-08 confirmed: not on logmon |
| 11-segfault | host: a real segfault (python3 dereferencing NULL) | GAP:SR-08 | kernel(kern) | <host>/kernel.log | none | GAP SR-08 confirmed: no rule |
| 17-clock | host: a real clock set (to the same second) | GAP:SR-08 | none | none | none | GAP SR-08 confirmed: not on logmon |
| 12-canary-http | www -> canary http POST (a login) | canary-hit:1 | none | canary/opencanary.log | canary-hit:1 | covered |
| 12-canary-ssh | www -> canary ssh (a client version string) | canary-hit:1 | none | canary/opencanary.log | canary-hit:1 | covered |
| 13-honey-internal | www -> honey's public address: FTP USER | honey-internal:1 | none | honey/opencanary.log | honey-internal:1 | covered |
| 15a-backup | backup export and pull | - | - | - | - | NOT RUN: covered by lab/test-backup.sh and redteam S2 (needs 11-backup) |
| 15c-vhview | host: a real refused viewer request (ssh viewer nosuch...) | GAP:SR-01 | vh-view(auth) | <host>/vh-view.log | none | GAP SR-01 confirmed: no rule |
| 16-defcon-stop | logmon: defcon stopped for 70 s | GAP:SR-10 | systemd(daemon) | none | none | GAP SR-10 confirmed: not on logmon (defcon-heartbeat reported inactive: yes) |
| 18-heartbeat | www: heartbeat lines arriving (the silence timeouts: defcon unit tests) | VERIFY:SR-08 | systemd(daemon) | www/heartbeat.log | none | VERIFIED: none |
| 19b-axfr | host -> ns: a real AXFR from a non-secondary | dns-axfr-denied:4 | none | ns/named.log | dns-axfr-denied:4 | covered |
| 19c-znc | host -> znc:6697: a real login with a wrong password (TLS) | VERIFY:SR-03 | none | none | none | VERIFIED: none |
| 19b-stale | dnscheck: a stale secondary | - | - | - | - | NOT RUN: needs a stale lab secondary (SR-13) |
| 19d-disk | disk alerts | - | - | - | - | NOT RUN: covered by lab/test-defcon-050.sh case 3 (real loopback fill) |
| 5a-telescope | outside -> the host's public address, a closed port | telescope:5 | - | <host>/kernel.log | telescope:5 | covered |
| 19a-webprobe | outside -> www (the site name): GET /.env | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
| 19a-apex | outside -> the apex name (redirect block): GET /.env | GAP:SR-31 | - | none | none | GAP SR-31 confirmed: not on logmon |
| 19a-http | outside -> www over http :80 (the site block logs its redirect) | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
| 13-honey-login | outside -> honey: an FTP login (crash is trusted in the lab: honey-test; an untrusted source gives honey-login 4) | honey-test:5 | - | honey/opencanary.log | honey-test:5 | covered |
| 19b-ns53 | outside -> ns :53 from a non-secondary | - | - | - | - | NOT RUN: crash is the lab's DNS secondary: its queries are allowed by design |

---

## 2. Rename guard design (`unknown-log-program`)

The `sshd` → `sshd-session` miss happened because `defcon`'s catch-all `_ => {}` in
`components/defcon/src/rules.rs:318` silently dropped any log line whose `$programname` it
did not recognise. A Debian upgrade that renames *any* daemon (e.g. `sudo` → `sudo-rs`,
`named` → `named-worker`, `useradd` → `shadow-useradd`) would fail silently the same way.

### Mechanism: inside `defcon` + passive `10-selftest` check + `vh-digest` summary

1. **Known-program set in `defcon` (`components/defcon/src/rules.rs`):**
   Keep a single constant `HANDLED_PROGRAMS` matching every `l.prog` arm in `process()`
   (verified by a unit test so adding/removing an arm cannot drift from the list):
   `kernel`, `sshd`, `sshd-session`, `sshd-auth`, `sudo`, `useradd`, `adduser`, `usermod`,
   `userdel`, `deluser`, `named`, `znc`, `dnscheck`, `vh-backup-export`, `vh-disk`,
   `caddy-access`, `opencanary` (plus `defcon`, excluded by `own()`, and `vh-view` /
   `gpasswd` once their rules land; `vh-updates` landed in 0.5.1).
2. **Explicit ignore list (`[defcon].ignore_programs`):**
   - Lives in `config.example.toml` (`[defcon].ignore_programs`) and is rendered explicitly
     into `/etc/defcon/defcon.toml` by `lib/render.py` (no built-in ignore list in `defcon`,
     consistent with `no_builtin_trusted` and `expected_accounts`).
   - Maintained in the repository like `ACCEPTED` hunks in `tools/golden-diff.py`: every
     entry requires a one-line comment explaining what writes it and why it carries no
     security signal.
   - Minimal initial candidates (finalised only after observing a clean Debian 13 lab run):
     - `heartbeat` (consumed by `seen` per-host liveness in `main.rs:119-125`, no rule)
     - `honey-untrusted` (honeypot quarantine sink from `10-receive.conf`, intentionally
       ignored by `defcon`)
     - Other Debian 13 `auth`/`authpriv`/`kern` chatter (`systemd-logind`, `runuser`,
       `CRON`, `rsyslogd`, `sshd` PAM helpers) added **only** after verifying real lab
       samples and confirming they do not hide security events (never ignore `su`,
       `passwd`, `gpasswd`, `vh-view`, or unknown binaries).
3. **Alerting in `defcon`:**
   - When `rules.rs:process()` hits `_ => {}` for a `l.prog` that is neither in
     `HANDLED_PROGRAMS` nor in `cfg.ignore_programs`:
     - Emit **DEFCON 3 `unknown-log-program`** with key `"{host}:{prog}"` and text
       `"unrecognised program '{prog}' logging from {host} (sample: {msg}): daemon renamed
       after an upgrade, or new service logging?"` (anchor
       `docs/runbook.md#unknown-log-program`).
     - Batched in the 15-minute Discord summary and suppressed for `suppress_hours` (6 h)
       per `(host, prog)` so a noisy new daemon never floods, while a rename like `sshd` →
       `sshd-session` surfaces within 15 minutes of the first login!
4. **Passive check in `10-selftest` (`tests/passive/50-defcon.sh`):**
   - Enumerate every `*.log` filename under `[logging].remote_dir/*/` on `logmon` (ignoring
     rotated `.gz`/`.1` suffixes and non-empty check with sentinel per
     `docs/developer.md#tests-never-pass-by-not-looking`), derive `<prog>` from the file
     basename, and **FAIL** if any program present in logs from the last 24 h is neither in
     `defcon`'s handled list nor in `defcon.toml`'s `ignore_programs`.
5. **Visibility in `vh-digest`:**
   - Because `unknown-log-program` is DEFCON 3, it automatically enters `defcon-YYYY-MM-DD.jsonl`
     and `defcon3_or_worse`. Also add a dedicated summary line in `numbers_block` when
     present (`unknown programs: <count> (<host>:<prog>, ...)` — passing only the count,
     never program names, into `llm_payload()`).

---

## 3. Threat walk-through per component

For each component, we trace six attacker phases — **Initial access (IA)**, **Privilege
escalation (PE)**, **Persistence (P)**, **Lateral movement (LM)**, **Exfiltration (EX)**,
and **Covering tracks (CT)** — naming the existing detection or recording a gap (`SR-NN`).

### 3.1 Host (`irc`)

- **IA:** Public ports are all dropped by `inet edge input` except WireGuard UDP and
  optional break-glass SSH from `[admin].home_ip`. Untrusted SSH login → DEFCON 1
  `ssh-login-untrusted`; failed SSH → DEFCON 2 `ssh-fail-untrusted`. Break-glass from
  compromised home IP logs DEFCON 5 `ssh-login` (accepted risk of break-glass).
- **PE:** `sudo` password failure → DEFCON 3 `sudo-fail`. Successful `sudo`, `su`,
  `sudoers.d` edit, or kernel exploit → **uncaught** (**SR-05**, **SR-06**, **SR-08**).
- **P:** `useradd`/`usermod` (expected accounts / privileged groups) → DEFCON 2
  `user-added`/`user-modified`. Adding an SSH key to `authorized_keys`, editing `/etc/passwd`
  directly, adding a systemd unit/timer, adding a cron job, or using `gpasswd` →
  **uncaught** (**SR-05**, **SR-06**, **SR-08**).
- **LM:** Root on host already owns every container (Incus `dir` storage + `incus exec`).
  Touching `canary` → DEFCON 1 `canary-hit`. Modifying container configs via `incus` →
  **uncaught** (**SR-08**).
- **EX:** Host has unrestricted outbound internet access (needed for apt/Discord/ntfy).
  Exfiltration from host to arbitrary external IP → **uncaught** (inherent once host root
  is lost; DEFCON 1 doctrine = rebuild clean).
- **CT:** Stopping `rsyslog` → DEFCON 2 `host-silence` (15 min) / `log-silence`. Stopping
  `defcon` inside `logmon` → caught only by external `logmon-deadman` (**SR-10**). Editing
  `defcon.toml` or `/etc/nftables.conf` → **uncaught** until next `10-selftest` (**SR-05**).

### 3.2 `www` (Caddy)

- **IA:** Public `80/tcp`, `443/tcp+udp` via Incus forward (`[roles.www]`). Static file
  server only (no PHP/CGI in v0.1). Exploit probes → DEFCON 4 `web-probe` / DEFCON 3
  `web-probe-burst`; 5xx errors → `web-5xx-burst`. Compromise requires a Caddy/Debian RCE.
- **PE:** Container is unprivileged (`root:1000000:1000000000` idmap + AppArmor). Container
  root cannot escape to host root without a kernel/Incus vulnerability. Inside-container
  `sudo`/`su` → **SR-06**; AppArmor denials in host `kernel.log` → **SR-08**.
- **P:** Adding a user in `www` → DEFCON 2 `user-added`. Modifying web root files, Caddy
  unit, cron, or replacing binaries → **uncaught** until AIDE/backup anomaly (**SR-05**,
  **SR-08**; note `docs/design/backup.md` addition A catches >50% site file changes nightly).
- **LM:** Probing other backnet containers (`ns`, `znc`, `logmon:22`) → blocked by
  `bridge isolate` (`FWD-DROP`) → DEFCON 2 `internal-blocked`. Probing `canary` → DEFCON 1
  `canary-hit`. Probing `honey` public IP → DEFCON 1 `honey-internal`. Probing **host**
  (`[backnet].host_ip:22`) → blocked by `inet edge input`, **dropped silently (uncaught,
  SR-09)**.
- **EX:** `www` has outbound internet egress when `[backnet].nat = true` (for ACME and
  apt). Exfiltration of `/srv/www` (already public) or Caddy ACME key over 443 →
  **uncaught** (no egress IDS on backnet).
- **CT:** Stopping `rsyslog` or `heartbeat.timer` in `www` → DEFCON 2 `host-silence`
  (15 min). Forging another host's syslog name → defeated by `srchost.json` source-IP
  naming on `logmon`.

### 3.3 `ns` (BIND hidden primary)

- **IA:** Port `53/tcp+udp` firewalled in `inet edge forward` to `@dns_secondaries` only
  (`transfer_from + notify_to`). Non-secondary port-53 flood → `dns-flood` (DEFCON 3);
  anything reaching BIND → `dns-refused-burst` (DEFCON 3) / `dns-axfr-denied` (DEFCON 4).
- **PE / P:** Same unprivileged container boundary and file/unit/cron gaps as `www`
  (**SR-05**, **SR-08**). Modifying the zone file directly pushes bad DNS to secondaries
  (caught by `dnscheck` only if transfers fail or serial stalls — **content changes are
  not integrity-checked**; **SR-05**).
- **LM:** Blocked by `bridge isolate` (`internal-blocked`, DEFCON 2) and caught by `canary`
  (DEFCON 1) / `honey` (DEFCON 1); host probe `[backnet].host_ip` silently dropped
  (**SR-09**).
- **EX / CT:** Outbound NAT allowed (needed for NOTIFYs, SNATed to `[roles.ns].public_ip`).
  Stopping `named` → DEFCON 2 `dns-primary-down` (within 15 min via `dnscheck.timer`);
  stopping `rsyslog` → DEFCON 2 `host-silence`.

### 3.4 `logmon` (rsyslog + `defcon` + `spool` sshd)

- **IA:** Reachable from containers ONLY on `514/tcp` (`bridge isolate` + `inet edge`),
  and from WireGuard ONLY on `22/tcp` (`[wireguard.forward].logmon_ssh`, forced `rrsync
  -ro` for `spool`).
- **PE / P / LM / CT — CRITICAL BLIND SPOT (SR-02):** Because `logmon` has no
  `50-forward.conf`, **every** auth event inside `logmon` (`sshd-session` on `logmon:22`,
  `useradd`/`usermod`/`userdel`, `sudo`) stays in local `/var/log/auth.log` and is **never
  seen by `defcon`** (**SR-02**). Furthermore, stopping `defcon` or editing `defcon.toml`
  inside `logmon` generates no host-side alert — only external `logmon-deadman` catches
  `defcon` down (**SR-10**). Lateral probes from `logmon` to `www`/`ns`/`znc` are caught
  by `bridge isolate` (`internal-blocked`, DEFCON 2) and `canary` (DEFCON 1); probes to
  host `[backnet].host_ip` are dropped silently (**SR-09**).
- **EX:** `logmon` has outbound internet egress (needed for Discord + ntfy API calls).
  Root in `logmon` can read `[secrets].alerts_file` (Discord bot token, ntfy URL) and all
  centralised logs.

### 3.5 `znc` (IRC bouncer)

- **IA:** Reachable only over WireGuard (`[wireguard.forward].znc`, port 6697). Failed ZNC
  logins should fire DEFCON 3 `znc-auth-fail`, **unverified on Debian 13** (**SR-03**:
  must verify whether `znc --foreground` actually forwards auth failures to `znc/znc.log`).
- **PE / P / LM / EX / CT:** Unprivileged container with `NoNewPrivileges=yes`,
  `ProtectSystem=strict`, `PrivateTmp=yes` in `znc.service`. Same backnet isolation
  (`internal-blocked` / `canary-hit` / **SR-09** host-probe drop), outbound NAT (needed
  for upstream IRC servers), and file/package/cron gaps (**SR-05**, **SR-08**).

### 3.6 `honey` (public OpenCanary on `honeynet`)

- **IA:** Intentionally exposed on `[roles.honey].public_ip` TCP decoy ports. Hits log
  `honey-touch` / `honey-login` / `honey-brute` / `multi-vector`.
- **PE / P:** Unprivileged container on `[honeynet].bridge` (`ipv4.nat = false`). No
  egress except `logmon:514/tcp` (`HONEY-OUT` → DEFCON 2 `honeypot-egress`). OpenCanary
  runs in a pinned Python 3.13 venv; `pip` cache removed (`07-roles`). Note latent gap:
  `apt-daily*.timer` is not masked in `honey` yet (**SR-12**).
- **LM:** `inet edge forward` drops and logs any connection to internet or backnet except
  `logmon:514/tcp` (`HONEY-OUT`, DEFCON 2). **Gap (SR-14):** `inet edge input` drops
  traffic from `honeynet` to the **host** (`[honeynet].host_ip:22`, etc.) **silently**
  without logging `HONEY-OUT`!
- **EX / CT:** No internet egress (cannot exfiltrate except via DNS/NTP if `53`/`123`
  tunneling is attempted — note `[defcon].honey_out_ignore_ports = [53, 123]` ignores
  `HONEY-OUT` on 53/123, though `inet edge forward` still **drops** 53/123 to the internet
  while `input` admits `53/udp+tcp` to the host's dnsmasq; verify DNS tunneling exposure in
  the lab!). Forging logs for another host → quarantined in `honey/untrusted.log`
  (`redteam.sh` F1). Stopping `rsyslog` → DEFCON 2 `host-silence`.

### 3.7 `canary` (internal OpenCanary + Samba on backnet)

- **IA:** No public address, no public forward. Reachable only from backnet and WireGuard;
  **any** hit on SSH/HTTP/MySQL/SMB triggers **DEFCON 1 `canary-hit`**.
- **PE / P / LM / EX / CT:** Unprivileged container; `inet edge` blocks all egress except
  DHCP :67 and bridged `logmon:514` (`CANARY-OUT` → DEFCON 2 `canary-egress`, including in
  `input` chain!). `apt-daily*.timer` and `nmbd` masked. Stopping `rsyslog` → DEFCON 2
  `host-silence`.

### 3.8 Backup pull path (`11-backup`, `vh-backup` puller, `age`, `restic`)

- **IA:** `vhbackup` on host admitted over WireGuard SSH only (`AllowUsers`), key forced
  to `restrict,command="/usr/bin/rrsync -ro /var/backups/vanityhost"`, root-owned `.ssh`.
  Compromised puller key can only read the current outbox (where `secrets.age` is
  ciphertext to offline YubiKey + paper recipients).
- **PE / P / EX / CT:** Host holds **zero** decryption or repository write keys (verified
  by `lab/test-backup.sh` case 2). Export failure → DEFCON 2 `backup-export-failed`;
  missing pull → DEFCON 3/2 `backup-overdue`; puller failure → puller webhook/ntfy.
  **Gaps to check:** `backup-pull` fires on SSH disconnect even if `rrsync` failed
  (**SR-11** — relies on puller alert); tampering with `/etc/vanityhost/backup/recipients`
  on a compromised host could substitute an attacker's `age` key (mitigated by `manifest.json`
  and puller-side anomaly checks, though recipient-fingerprint pinning on the puller should
  be verified during review).

### 3.9 WireGuard (`wg0`)

- **IA:** UDP `[wireguard].listen_port` on `[wireguard].endpoint_ip`. Curve25519
  pre-authenticated; silently drops unauthenticated packets.
- **PE / P / LM:** Any valid peer key currently shares `[wireguard.forward]` (`ssh_to_host`,
  `znc`, `logmon_ssh`, `ping`, plus `canary`). Per-peer firewall scoping is not built yet
  (P2 on `ROADMAP.md`). A peer probing `canary` → **DEFCON 1 `canary-hit`**; probing
  blocked container ports → DEFCON 3 `internal-blocked`; probing host ports other than 22 →
  **dropped silently (SR-09)**.
- **CT:** `wg set` peer injection on a compromised host leaves no syslog trail (**SR-08**;
  caught passively by `10-selftest` `20-access` peer count check).

### 3.10 Operator's workstation (`crash` / always-on puller)

- **IA / Impact:** Holds admin WireGuard private key, admin SSH key (or agent), `viewer`
  and `spool` keys, `vh-backup` pull key, and restic repo password (NOT the offline `age`
  identity, which is on YubiKey/paper). Note `docs/ROADMAP.md` M0: workstation OS is
  currently Ubuntu 23.10 (EOL, no security updates — high operational risk!).
- **LM to server:** Compromised workstation connecting over WireGuard is in `defcon`'s
  `trusted` list (`ssh-login` = DEFCON 5). Only hitting `canary` (DEFCON 1), hitting
  blocked backnet ports (DEFCON 3), failing `vh-view` (**SR-01**), or triggering backup
  anomaly alerts can reveal misuse.

### 3.11 Operator's phone

- **IA / Impact:** Holds a WireGuard peer key (`phone`) and Discord/ntfy apps (can react ✅
  to silence DEFCON 1/2 pages!). Because `[wireguard.forward]` is interface-wide today, the
  phone tunnel can reach `host:22`, `logmon:22`, `znc:6697`, and `canary` (it only lacks
  the admin SSH private key unless stored on the phone).
- **Mitigations / checks:** Never store admin SSH keys or `age` identities on the phone;
  enable device lock + Discord 2FA; if lost, remove the `phone` `[[wireguard.peers]]` block
  and re-apply `04-wireguard` immediately.

---

## 4. Hardening and exposure checks to run

All active scans run against the **lab VM** (via `lab/route-guard.sh`) first, and against
production **only** with explicit per-message operator approval (`CLAUDE.md`).

1. **External scans of every public address** (`[uplink].block`, e.g. `.218`–`.222`):
   - Full TCP SYN scan (`nmap -sS -p- -Pn`) and key UDP scan (`nmap -sU -p 53,123,161,51820`)
     from outside the host:
     - `host_ip` (`.218`): 0 open ports from any non-`home_ip` source (all dropped + logged
       `TELESCOPE`).
     - `www` (`.219`): only `[roles.www].tcp_ports` (`80`, `443`) and `udp_ports` (`443`).
     - `ns` (`.221`): `53/tcp+udp` filtered/dropped from non-secondaries; open from
       `transfer_from` + `notify_to` only; `version.bind` hidden (`hide_version = true`).
     - `wg` (`.222`): `listen_port/udp` open|filtered (silent to probes); all TCP dropped.
     - `honey` (`.220`): only enabled `[honey.services]` TCP ports; `nmap -O` matches Linux
       profile (`lab/test-new-config.sh`).
2. **TLS and HTTP header audit:**
   - Run `testssl.sh` (or `sslscan`) against `https://www.example.com`, `https://example.com`,
     and `znc:6697` over WireGuard: verify TLS 1.2/1.3 only, modern cipher suites, valid
     chain, CAA alignment, HSTS + `[site.headers]` present on both `200` and `404`
     (decision 28), `-Server` stripped when configured, and `Content-Security-Policy:
     script-src 'none'` on `*.svg`.
3. **Debian hardening audit — Lynis vs. CIS benchmark:**
   - **Recommendation: Lynis** (`lynis audit system --quick` on the lab host and inside
     `www`, `ns`, `logmon`, `znc`), rather than OpenSCAP CIS benchmarks (CIS OVAL profiles
     lag Debian 13 trixie and generate high false-positive noise on containerised single-NIC
     hosts).
   - **How to triage Lynis findings:** every Warning and Suggestion is placed into one of
     three buckets before go-live:
     - **Fix:** genuine hardening gap (e.g. missing sysctl, file permission, sshd option).
     - **Accept with rationale:** documented exception (e.g. no local MTA, `dir` Incus
       storage, WireGuard-only SSH, no desktop/USB hardening on headless server).
     - **Defer:** tracked on `ROADMAP.md` with target milestone (e.g. AIDE, `auditd`).
4. **nftables ruleset review method:**
   - Inspect both rendered `/etc/nftables.conf` + `/etc/nftables-isolate.nft` AND the live
     `nft list ruleset` (capturing Incus's `inet incus` table alongside vanityhost's `inet
     edge`, `ip edge_nat`, and `bridge isolate`).
   - Verify: default `policy drop` on `inet edge` `input`/`forward`; no `flush ruleset`;
     hook priority ordering vs. `inet incus` (confirm `inet incus` cannot bypass `inet
     edge` drop rules); `ct state invalid drop` before accepts; IPv6 posture (`inet edge`
     covers IPv6, bridges set `ipv6.address=none`, `named` `listen-on-v6 none`); `ns`
     NOTIFY SNAT rule; and remediation of **SR-09** and **SR-14** (`input` chain logging
     for `incusbr0` and `honeynet`).
5. **Dependency audits:**
   - **Rust:** `cargo audit` (and lockfile review) in `components/defcon` and
     `components/clusterwatch`.
   - **Python (OpenCanary freeze):** `pip-audit -r roles/honey/constraints.txt` (triage
     every CVE: remember `honey`/`canary` have zero egress and run unprivileged, but
     pre-auth RCEs in Twisted/OpenCanary/Samba require a freeze bump tested in the lab).
   - **Debian & pinned binaries:** check Debian 13 security status (`apt list --upgradable`
     / `debsecan`), and verify sha256 pins for `defcon`, `restic`, and `age-plugin-yubikey`.
6. **Secrets scan of repo and full git history:**
   - `python3 -I tools/check-private.py commits --all` (with real `private.toml`).
   - `gitleaks detect --source . --verbose` across all commits/branches/tags for private
     keys, tokens, Discord webhooks, ntfy URLs, ZNC hashes, or `AGE-SECRET-KEY-`.
   - Confirm `python3 -I tools/test-golden-diff-mask.py` passes.
7. **Review of sudoers, forced commands, and SSH configs:**
   - `/etc/sudoers.d/viewers`: verify `NOPASSWD` lists exact `/usr/local/bin/<viewer>`
     paths only, root-owned `0755`, no wildcards, no `SETENV`.
   - `/usr/local/bin/vh-view` and all 6 viewer scripts: audit argument regexes, quoting
     (especially `exec sudo "$0" "$@"` and numeric parsing in `scopelog`/`honeylog`/
     `defconlog` where `[ "$1" = "-n" ]` ignores extra positional args after `$2` — verify
     `vh-view` blocks them and check direct admin invocation too).
   - `rrsync -ro` for `spool` (`08-defcon`) and `vhbackup` (`11-backup`): verify `restrict`
     in `authorized_keys`, root-owned home + `.ssh`, locked shadow password (`*`/`!`),
     `AllowUsers`, and check whether `AllowTcpForwarding no` / `PermitTunnel no` /
     `AllowAgentForwarding no` should also be set in `10-hardening.conf` (with an
     exception for `admin_user` only if needed).

---

## 5. Review process, roles, severity scale and definition of "done"

### Who does what

| Role | Owns | Deliverable |
|---|---|---|
| **neon** | This review plan + static checks (matrix baseline, template/rules audit, `cargo audit` / `pip-audit` / `gitleaks` / `check-private` / sudoers & `vh-view` static review) | `docs/security-review.md` (this doc) + static audit findings table |
| **Claude Code** | Builds and runs **`lab/test-coverage.sh`** in the lab VM — triggering every event class in §1 **for real** (never forged `logger` lines), resolving every `verify in lab` cell, running Lynis + `nmap` + `testssl.sh` against the lab VM, and implementing fixes for Critical/High findings + rename guard | Passing `lab/test-coverage.sh` + fixes + updated matrix with observed Debian 13 values |
| **Fresh agent session (no prior context)** | Independent final pass reading only the repository, live lab outputs (`nft list ruleset`, rendered configs, `logmon` logs, `test-coverage.sh` output), and this plan to catch shared assumptions or missed paths | Final sign-off note + any residual findings |

### Recording findings and severity scale

Every finding gets an ID (`SR-NN`), severity, component, exact evidence (`file:line` or
lab output), status (`OPEN` · `FIXED` · `ACCEPTED` · `DEFERRED`), fix commit, and
re-test reference.

| Severity | Definition | Go-live rule |
|---|---|---|
| **Critical** | Direct compromise path, secret leak, container/firewall isolation escape, or DEFCON 1 blind spot | **Must be FIXED and re-tested** before go-live |
| **High** | DEFCON 2 blind spot, bypass of an existing security control, or unintended public exposure | **Must be FIXED and re-tested** before go-live |
| **Medium** | Defense-in-depth gap, unlogged internal probing, missing non-critical audit trail, or latent false-alarm bug | **FIX + re-test**, OR explicit operator **ACCEPT / DEFER** with compensating control and `ROADMAP.md` target |
| **Low** | Hardening polish, minor drift, or low-impact residual risk | Fix or accept with rationale |

### What "done" means (pre-go-live gate)

The security review is complete and go-live is unblocked only when **all** of the
following hold:

1. Every `verify in lab` cell in §1 is replaced with observed Debian 13 lab output.
2. **`lab/test-coverage.sh`** runs cleanly in the lab VM with **zero forged lines** and
   **every case failing on zero checks** (`docs/developer.md#tests-never-pass-by-not-looking`).
3. Every **Critical** and **High** finding is `FIXED` and proven by a real-event
   regression test in `lab/test-coverage.sh` (or `10-selftest`).
4. Every **Medium** finding is either `FIXED` + re-tested or explicitly `ACCEPTED` /
   `DEFERRED` by the operator.
5. The **rename guard** (§2) is implemented in `defcon`, checked by `10-selftest`, and
   verified in the lab (synthetic renamed daemon triggers `unknown-log-program`).
6. External scans, TLS audit, Lynis triage, `cargo audit`, `pip-audit`, and full-history
   `check-private` + secrets scan are complete and recorded.
7. The **fresh independent agent session** completes its pass with zero new unresolved
   Critical or High findings.

---

## 6. Findings so far (static audit of `045be6d`)

Every item below was verified directly in the repository while building §1 and §3.

| ID | Severity | Component | Finding | Evidence | Production impact (irc) | Status |
|---|---|---|---|---|---|---|
| **SR-01** | **High** | `defcon`, `09-viewers` | **`vh-view` refused viewer requests have no `defcon` rule.** `vh-view` logs `auth.warning` tag `vh-view` (forwarded to `<host>/vh-view.log`), and `docs/runbook.md#vh-view-refused` exists, but `rules.rs` has no `"vh-view"` match arm — probing a stolen `viewer` key raises zero events (not even DEFCON 4/3). | `templates/host/usr/local/bin/vh-view:13`, `components/defcon/src/rules.rs:285-319` | No: irc has no vh-view (comes with the migration's 09-viewers). | OPEN |
| **SR-02** | **High** | `logmon`, `06-logmon`, `08-defcon` | **All local auth/account events inside `logmon` (including `logmon:22` `spool` SSH logins and failures) are invisible to `defcon`.** `logmon` has no `50-forward.conf`, and `10-receive.conf` only routes TCP:514 into `ruleset="remote"`. `expected_accounts` for `defcon`/`spool` on `logmon` and SSH alerting on `logmon:22` never receive real `logmon` lines. | `lib/render.py:609`, `templates/logmon/etc/rsyslog.d/10-receive.conf:28`, `phases/08-defcon.sh:78-105` | Yes: irc's logmon has no forwarding of its own events. | OPEN |
| **SR-03** | **High** | `znc`, `defcon` | **`znc` auth-failure forwarding is unverified on Debian 13 and at high risk of an `sshd-session`-style blind spot.** `znc.service` runs `znc --foreground` (stdout → journald `daemon`), not explicit syslog; verify in lab whether failed ZNC logins actually reach `znc/znc.log` with `programname == "znc"` and match `rules.rs:302`. | `templates/znc/etc/systemd/system/znc.service:8`, `components/defcon/src/rules.rs:300-306` | Yes: the same `znc --foreground` unit on irc. | OPEN: **confirmed blind in the lab** (§1.1 row 19c: a wrong-password login logs nothing anywhere) |
| **SR-04** | **Medium** | `logging`, `config.example.toml` | **`[logging.forward].programs` lists `"sshd"` without `"sshd-session"` or `"sshd-auth"`.** Currently works only because `auth`/`authpriv` facilities catch them; narrowing facilities or an OpenSSH helper logging elsewhere would silently drop SSH logs. | `config.example.toml:262-263` | Yes: irc's 50-forward.conf lists `sshd` only (works through auth/authpriv). | OPEN |
| **SR-05** | **High** | Host, all containers | **No real-time or scheduled file-integrity monitoring for `authorized_keys`, `/etc/{passwd,shadow,sudoers*,ssh}`, `/etc/nftables*`, `/etc/defcon/*`, or zone files.** Direct file edits bypass `useradd`/`usermod` completely. (Planned: AIDE + `auditd` on `ROADMAP.md`.) | `docs/ROADMAP.md` (DEFCON doctrine), `phases/` | Yes. | OPEN (planned) |
| **SR-06** | **High** | `defcon` (`rules.rs`) | **`gpasswd`, `groupmod`, `su`, `passwd`, `chpasswd`, and unexpected `sudo` commands have no `defcon` rules.** `gpasswd -a <user> sudo` (or `adduser <user> sudo`) logs as `gpasswd`, completely bypassing `rules.rs:246` (`usermod` only); setting a password on a key-only account via `passwd`/`chpasswd` is completely silent. Lab (§1.1): a wrong `sudo` password by a user **not in sudoers** never logs "incorrect password attempt" (only `authentication failure` / `user NOT in sudoers`), so `sudo-fail` misses it too. | `components/defcon/src/rules.rs:246-258,290-298` | Yes (irc runs defcon 0.4.0). | OPEN |
| **SR-07** | **Medium** | `defcon` (`rules.rs`) | **`usermod` shell/home/UID monitoring ignores every non-expected account.** `rules.rs:230` returns early unless the modified user is in `expected_accounts`; `usermod -s /bin/bash nobody` or `usermod -s /bin/bash caddy` or `usermod -o -u 0 nobody` emits nothing. | `components/defcon/src/rules.rs:226-244` | Yes, wider: 0.4.0 has no usermod rule at all. | OPEN |
| **SR-08** | **Medium** | `logging`, `defcon` | **No forwarding or rules for `systemd`, `incusd`, `cron`, `dpkg`/`apt`, `wg`, `systemd-timesyncd`, or non-firewall `kernel` events (OOM, segfaults, module loads, AppArmor denials).** `daemon`/`cron` facilities are not forwarded, and `rules.rs:326-364` ignores all `kernel` lines except the four firewall prefixes. | `config.example.toml:262`, `components/defcon/src/rules.rs:326-364` | Yes. | OPEN |
| **SR-09** | **Medium** | `03-firewall` (`nftables.conf`) | **`inet edge input` drops probes from `incusbr0` and `wg0` to the host silently.** Only `iifname $PUBIF` is logged (`TELESCOPE`) and `$CANARY` (`CANARY-OUT`). A compromised container probing `[backnet].host_ip:22` or a WireGuard peer probing non-22 host ports generates zero log lines. | `templates/host/etc/nftables.conf:16-31`, `lib/render.py:236-238` | Yes: irc's input chain logs `$PUBIF` only. | OPEN |
| **SR-10** | **Medium** | `logmon`, `08-defcon` | **No host-side or in-repo dead-man check if `defcon.service` stops.** Relies solely on external workstation `logmon-deadman` (not in this repo; blind when workstation is off/asleep). | `templates/logmon/usr/local/bin/defcon-heartbeat`, `docs/runbook.md#dead-man-switch` | Yes: the dead-man runs on crash only. | OPEN |
| **SR-11** | **Low** | `defcon`, `11-backup` | **`backup-pull` matches SSH `Disconnected from user <pu>` regardless of `rrsync` exit status.** A failed `rrsync` over a clean SSH disconnect still resets `backup-overdue` (mitigated by puller-side `vh-backup` failure alerts; verify puller alerting end-to-end). | `components/defcon/src/rules.rs:368-377` | No: no backup on irc yet. | OPEN |
| **SR-12** | **Medium** | `07-roles` (`honey`) | **`apt-daily.timer` and `apt-daily-upgrade.timer` are not masked in `honey`** (unlike `canary`), risking spurious `HONEY-OUT` DEFCON 2 pages from Debian's default timers. (Scheduled to be fixed in `phases/12-updates.sh`.) | `phases/07-roles.sh:275-336` vs `409-412` | Check in the next fix set (irc's honey timers not in the snapshot). | **FIXED** (efcf418: 12-updates masks both timers in every container; lab-verified in all 6) |
| **SR-13** | **Low** | `tests/active/redteam.sh` | **Case `D1` still injects a forged `logger -t dnscheck "STALE ..."` line** instead of running real `dnscheck --syslog` against a stale lab secondary. | `tests/active/redteam.sh:168` | No (lab test only). | OPEN |
| **SR-14** | **Medium** | `03-firewall` (`honeynet`) | **`inet edge input` drops `honeynet` → host probes silently (no `HONEY-OUT` log).** `input_honeynet` allows DNS/DHCP (53/67) to the host and drops everything else silently because `HONEY-OUT` logging exists only in `chain forward`, not `chain input`. Also verify DNS tunneling risk on `honeynet` → host:53. | `templates/host/etc/nftables.conf:16-31`, `lib/render.py:242-251` | Yes: irc accepts honeynet :53/:67, logs nothing else. | OPEN |
| **SR-15** | **Medium** | `defcon` (all rules) | **No rename guard (`unknown-log-program`).** `_ => {}` in `rules.rs:318` silently discards any unrecognised `$programname`, leaving the system vulnerable to future daemon renames like `sshd` → `sshd-session`. | `components/defcon/src/rules.rs:318` | Yes (0.4.0). | OPEN |
| **SR-31** | **Medium** | `www` (Caddyfile) | **Requests to the apex name are never logged.** The apex block is a bare `redir` with no `log`, so `/.env` probes against `example.com` (rather than the site name) reach Caddy and leave no line; `web-probe` can't see them. The site name over https and http is logged (lab, §1.1). Requests by bare IP / unknown Host not tested yet. | `templates/www/etc/caddy/Caddyfile` (`@@{apex_block}`), `lib/render.py:509`; lab row 19a-apex | Yes: irc's apex block has no `log` either. | OPEN |
