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


### 1.2 After the step-2b fixes (2026-12-04, rerun)

The same harness on the fixed tree (defcon 0.6.0 pre-release build, every changed phase
applied to snapshot `10-selftest`): **51 rows, every one as expected**, plus containment
checks that aren't log rows, all PASS: spool reads the summaries but not the alerts file
(SR-17); canary and honey reach nothing over IPv6, canary → logmon:514 over link-local is
dropped and paged while IPv4 connects (SR-18); a symlink planted in www's and honey's log
path resolves inside the container, never to the host's file (SR-19); an attacker's ESC
sequence in an FTP user name reaches honeylog without the ESC (SR-20). Same tree: passive
self-test 118 passed / 0 failed (new: no DNS on the honeynet, the rename guard over 29
programs, spool's group), red team 18 passed, a full `install.sh` re-run idempotent.
Remaining GAP rows: SR-05 (4, 14: design §2b, waiting for review), SR-08 (6-11, 17), SR-10.

| Row | Real event | Expected | Emitted (program(facility)) | On logmon | defcon (replay) | Result |
|---|---|---|---|---|---|---|
| 1a-login | host: a real SSH login from an untrusted address | ssh-login-untrusted:1 | sshd-session(auth) | <host>/sshd-session.log | ssh-login-untrusted:1 | covered |
| 1a-badkey | host: a real SSH attempt with a key that isn't authorized | ssh-fail-untrusted:2 | sshd-session(auth) | <host>/sshd-session.log | ssh-fail-untrusted:2 | covered |
| 1a-root | host: a real SSH attempt as root (PermitRootLogin no, not in AllowUsers) | ssh-fail-untrusted:2 | sshd-session(auth) | <host>/sshd-session.log | ssh-fail-untrusted:2 | covered |
| 1b-logmon | logmon: a real SSH login and pull as spool (from the host's backnet address: trusted) | ssh-login:5 | sshd-session(auth) | logmon/sshd-session.log | ssh-login:5 | covered |
| 1b-logmon-fail | logmon: a real SSH attempt as spool with a key that isn't authorized | ssh-fail-trusted:4 | sshd-session(auth) | logmon/sshd-session.log | ssh-fail-trusted:4 | covered |
| 3a-useradd-host | host: a real useradd of an unexpected user | user-added:2 | useradd(authpriv) | <host>/useradd.log | user-added:2 | covered |
| 3a-useradd-ct | www: a real useradd of an unexpected user | user-added:2 | useradd(authpriv) | www/useradd.log | user-added:2 | covered |
| 2a-sudo-nonsudoer | host: a real sudo with a wrong password by a user NOT in sudoers | sudo-denied:2 | sudo(authpriv) | <host>/sudo.log | sudo-denied:2 | covered |
| 2a-sudo-fail | host: a real sudo with a wrong password by a sudoer | sudo-fail:3 | sudo(authpriv) | <host>/sudo.log | sudo-fail:3 | covered |
| 2b-sudo-ok | host: a real sudo by root | NONE:root's own sudo is not scored (§2a) | sudo(authpriv) | <host>/sudo.log | none | no rule, by design (root's own sudo is not scored (§2a)) |
| 2b-su | host: a real su | su-session:3 | su(auth) su(authpriv) | <host>/su.log | su-session:3 | covered |
| 2b-chpasswd | host: a real chpasswd | password-changed:3 | chpasswd(authpriv) | <host>/chpasswd.log | password-changed:3 | covered |
| 2b-passwd | host: a real passwd -l | password-changed:3 | passwd(authpriv) | <host>/passwd.log | password-changed:3 | covered |
| 3b-usermod-other | www: a real usermod -s /bin/bash nobody (not an expected account) | user-modified:2 | usermod(authpriv) | www/usermod.log | user-modified:2 | covered |
| 3b-usermod-sudo | www: a real usermod -aG sudo | user-modified:2 | usermod(authpriv) | www/usermod.log | user-modified:2 | covered |
| 3c-gpasswd | www: a real gpasswd -a USER adm | group-modified:2 | gpasswd(authpriv) | www/gpasswd.log | group-modified:2 | covered |
| 3c-groupmod | www: a real groupadd + groupmod -n | group-modified:4 | groupadd(authpriv) groupmod(authpriv) groupdel(authpriv) | www/groupadd.log www/groupdel.log www/groupmod.log | group-modified:4 | covered |
| 3d-userdel | www: a real userdel | user-deleted:3 | userdel(authpriv) | www/userdel.log | user-deleted:3 | covered |
| 4-authkeys | host: a key appended to an authorized_keys file | GAP:SR-05 | none | none | none | GAP SR-05 confirmed: not on logmon |
| 14-sensitive | host: a file dropped into /etc/sudoers.d | GAP:SR-05 | none | none | none | GAP SR-05 confirmed: not on logmon |
| 5b-ct-host | www -> the host's backnet address :22 (dropped by input) | internal-blocked:2 | none | <host>/kernel.log | internal-blocked:2 | covered |
| 5b-honey-host | honey -> the host's honeynet address :22 (dropped by input) | honeypot-to-host:2 | none | <host>/kernel.log | honeypot-to-host:2 | covered |
| 5c-lateral | www -> znc :22 (bridge isolate) | internal-blocked:2 | kernel(kern) | <host>/kernel.log | internal-blocked:2 | covered |
| 5d-honey-out | honey -> 1.1.1.1:443 | honeypot-egress:2 | kernel(kern) | <host>/kernel.log | honeypot-egress:2 | covered |
| 5d-canary-out | canary -> 1.1.1.1:443 | canary-egress:2 | kernel(kern) | <host>/kernel.log | canary-egress:2 | covered |
| 16-honey-dns | honey: a DNS lookup (getent) through the host | honeypot-to-host:2 | kernel(kern) | <host>/kernel.log | honeypot-to-host:2 | covered |
| 18-v6-canary | canary -> logmon :514 over IPv6 link-local (allowed over IPv4) | internal-blocked:2 | kernel(kern) | <host>/kernel.log | internal-blocked:2 | covered |
| 6-wg | host: a real wg set: a peer added and removed | GAP:SR-08 | none | none | none | GAP SR-08 confirmed: not on logmon |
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
| 15c-vhview | host: a real refused viewer request (ssh viewer nosuch...) | vh-view-refused:2 | vh-view(auth) | <host>/vh-view.log | vh-view-refused:2 | covered |
| 16-defcon-stop | logmon: defcon stopped for 70 s | GAP:SR-10 | systemd(daemon) | none | none | GAP SR-10 confirmed: not on logmon (defcon-heartbeat reported inactive: not found in the heartbeat file) |
| 18-heartbeat | www: heartbeat lines arriving (the silence timeouts: defcon unit tests) | VERIFY:SR-08 | systemd(daemon) | www/heartbeat.log | none | VERIFIED: none |
| 19b-axfr | host -> ns: a real AXFR from a non-secondary | dns-axfr-denied:4 | none | ns/named.log | dns-axfr-denied:4 | covered |
| 19c-znc | host -> znc:6697: a real login with a wrong password (TLS) | znc-auth-fail:3 | none | znc/znc.log | znc-auth-fail:3 | covered |
| 19b-stale | dnscheck: a stale secondary | - | - | - | - | NOT RUN: needs a stale lab secondary (SR-13) |
| 19d-disk | disk alerts | - | - | - | - | NOT RUN: covered by lab/test-defcon-050.sh case 3 (real loopback fill) |
| 5a-telescope | outside -> the host's public address, a closed port | telescope:5 | - | <host>/kernel.log | telescope:5 | covered |
| 19a-webprobe | outside -> www (the site name): GET /.env | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
| 19a-apex | outside -> the apex name (redirect block): GET /.env | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
| 19a-http | outside -> www over http :80 (the site block logs its redirect) | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
| 13-honey-login | outside -> honey: an FTP login (crash is trusted in the lab: honey-test; an untrusted source gives honey-login 4) | honey-test:5 | - | honey/opencanary.log | honey-test:5 | covered |
| 19b-ns53 | outside -> ns :53 from a non-secondary | - | - | - | - | NOT RUN: crash is the lab's DNS secondary: its queries are allowed by design |


### 1.3 After SR-05, SR-08, SR-11, SR-13 and the remainders (2026-12-04, afternoon)

defcon 0.7.0 (released, pinned), every changed phase applied to snapshot `10-selftest`
(14-integrity included): **every row as expected, twice in a row** (63 passed, 0 failed, 3
skipped: 15a-backup is lab/test-backup.sh's, 19d-disk test-defcon-050.sh's, 19b-ns53 can't run
from crash). Real events only; no forged lines. No GAP row is left: SR-05's rows (4-*, 14-*)
and SR-08's (6-wg, 7-systemd, 8-dpkg, 9-incus, 10-cron, 11-segfault, 17-clock) are covered,
19b-stale (SR-13) runs the real `dnscheck --syslog` against a stale local SOA server, and
16-defcon-stop now scores `service-stopped` 2 when defcon comes back (SR-10 stays open for a
defcon that stays down). Changed rows: the "untrusted address" logins (1a-login, 1a-badkey)
use the admin user, since the viewer is admitted only from WireGuard (SR-21; the containment
checks 21-viewer-wg / 21-viewer-uplink prove both sides with one key), 15c-vhview comes from
the host's WireGuard address (a trusted source: DEFCON 4), and 16-honey-dns sends a DNS query
straight to the host's honeynet address (honey's lease names no DNS server since SR-16, so
`getent` asked no one). Same tree: passive self-test 115 passed / 0 failed, red team 14
passed / 2 skipped, lab/test-integrity.sh 17/17, test-09-viewers 24, test-backup 42,
`install.sh` re-run 0 changed (01-09), OpenCanary up on Twisted 26.10.0 in honey and canary,
security gate 6/6.

| Row | Real event | Expected | Emitted (program(facility)) | On logmon | defcon (replay) | Result |
|---|---|---|---|---|---|---|
| 1a-login | host: a real SSH login from an untrusted address (the admin, a throwaway key forced to /bin/true) | ssh-login-untrusted:1 | sshd-session(auth) | <host>/sshd-session.log | ssh-login-untrusted:1 | covered |
| 1a-badkey | host: a real SSH attempt with a key that isn't authorized | ssh-fail-untrusted:2 | sshd-session(auth) | <host>/sshd-session.log | ssh-fail-untrusted:2 | covered |
| 1a-root | host: a real SSH attempt as root (PermitRootLogin no, not in AllowUsers) | ssh-fail-untrusted:2 | sshd-session(auth) audispd(authpriv) | <host>/sshd-session.log | ssh-fail-untrusted:2 | covered |
| 1b-logmon | logmon: a real SSH login and pull as spool (from the host's backnet address: trusted) | ssh-login:5 | sshd-session(auth) | logmon/sshd-session.log | ssh-login:5 | covered |
| 1b-logmon-fail | logmon: a real SSH attempt as spool with a key that isn't authorized | ssh-fail-trusted:4 | sshd-session(auth) | logmon/sshd-session.log | ssh-fail-trusted:4 | covered |
| 3a-useradd-host | host: a real useradd of an unexpected user | user-added:2 | useradd(authpriv) | <host>/useradd.log | user-added:2 | covered |
| 3a-useradd-ct | www: a real useradd of an unexpected user | user-added:2 | useradd(authpriv) | www/useradd.log | user-added:2 | covered |
| 2a-sudo-nonsudoer | host: a real sudo with a wrong password by a user NOT in sudoers | sudo-denied:2 | sudo(authpriv) | <host>/sudo.log | sudo-denied:2 | covered |
| 2a-sudo-fail | host: a real sudo with a wrong password by a sudoer | sudo-fail:3 | sudo(authpriv) | <host>/sudo.log | sudo-fail:3 | covered |
| 2b-sudo-ok | host: a real sudo by root | NONE:root's own sudo is not scored (§2a) | sudo(authpriv) | <host>/sudo.log | none | no rule, by design (root's own sudo is not scored (§2a)) |
| 2b-su | host: a real su | su-session:3 | audispd(authpriv) su(auth) su(authpriv) | <host>/su.log | su-session:3 | covered |
| 2b-chpasswd | host: a real chpasswd | password-changed:3 | chpasswd(authpriv) | <host>/chpasswd.log | password-changed:3 | covered |
| 2b-passwd | host: a real passwd -l | password-changed:3 | passwd(authpriv) | <host>/passwd.log | password-changed:3 | covered |
| 3b-usermod-other | www: a real usermod -s /bin/bash nobody (not an expected account) | user-modified:2 | usermod(authpriv) | www/usermod.log | user-modified:2 | covered |
| 3b-usermod-sudo | www: a real usermod -aG sudo | user-modified:2 | usermod(authpriv) | www/usermod.log | user-modified:2 | covered |
| 3c-gpasswd | www: a real gpasswd -a USER adm | group-modified:2 | gpasswd(authpriv) | www/gpasswd.log | group-modified:2 | covered |
| 3c-groupmod | www: a real groupadd + groupmod -n | group-modified:4 | groupadd(authpriv) groupmod(authpriv) groupdel(authpriv) | www/groupadd.log www/groupdel.log www/groupmod.log | group-modified:4 | covered |
| 3d-userdel | www: a real userdel | user-deleted:3 | userdel(authpriv) | www/userdel.log | user-deleted:3 | covered |
| 4-authkeys | host: a key appended to an authorized_keys file | file-changed:2 | audispd(authpriv) | <host>/audispd.log | file-changed:2 | covered |
| 14-sensitive | host: a file dropped into /etc/sudoers.d | file-changed:2 | audispd(authpriv) | <host>/audispd.log | file-changed:2 | covered |
| 4-authkeys-www | www (inside): a key appended to root's authorized_keys | file-changed:2 | none | <host>/audispd.log | file-changed:2 | covered |
| 14-rename-www | www (inside): /etc/sudoers.d edited by temp file + rename (sed -i) | file-changed:2 | none | <host>/audispd.log | file-changed:2 | covered |
| 14-chmod-logmon | logmon (inside): chmod and chown of /etc/passwd | file-changed:2 | none | <host>/audispd.log | file-changed:2 | covered |
| 4-authkeys-logmon | logmon (inside): a key file added to /etc/ssh/authorized_keys | file-changed:2 | none | <host>/audispd.log | file-changed:2 | covered |
| 14-locked | host: an audit rule deleted while the rules are locked (auditctl -D) | audit-locked-change:2 | audispd(authpriv) | <host>/audispd.log | audit-locked-change:2 | covered |
| 14-planned | host: a phase reinstalls a watched file (14-integrity apply, vh-aide removed first) | file-changed-planned:4 | audispd(authpriv) vh-phase(authpriv) | <host>/audispd.log <host>/vh-phase.log | change-window:5 file-changed-planned:4 file-changed:2 | covered |
| 5b-ct-host | www -> the host's backnet address :22 (dropped by input) | internal-blocked:2 | none | <host>/kernel.log | internal-blocked:2 | covered |
| 5b-honey-host | honey -> the host's honeynet address :22 (dropped by input) | honeypot-to-host:2 | none | <host>/kernel.log | honeypot-to-host:2 | covered |
| 5c-lateral | www -> znc :22 (bridge isolate) | internal-blocked:2 | kernel(kern) | <host>/kernel.log | internal-blocked:2 | covered |
| 5d-honey-out | honey -> 1.1.1.1:443 | honeypot-egress:2 | kernel(kern) | <host>/kernel.log | honeypot-egress:2 | covered |
| 5d-canary-out | canary -> 1.1.1.1:443 | canary-egress:2 | kernel(kern) | <host>/kernel.log | canary-egress:2 | covered |
| 16-honey-dns | honey: a DNS query to the host's honeynet address :53 (UDP and TCP) | honeypot-to-host:2 | kernel(kern) | <host>/kernel.log | honeypot-to-host:2 | covered |
| 18-v6-canary | canary -> logmon :514 over IPv6 link-local (allowed over IPv4) | internal-blocked:2 | kernel(kern) | <host>/kernel.log | internal-blocked:2 | covered |
| 6-wg | host: a real wg set: a peer added (kept until vh-wgcheck's next run) and removed | wg-peer-unexpected:2 | vh-wg(local6) | <host>/vh-wg.log | wg-peer-unexpected:2 | covered |
| 7-systemd | www: a real systemctl stop/start of a timer | service-stopped:2 | systemd(daemon) | www/systemd.log | service-stopped:2 | covered |
| 8-dpkg | www: a real dpkg -i and -r of a package (dpkg's status file, watched) | file-changed:2 | none | <host>/audispd.log | file-changed:2 | covered |
| 9-incus | host: a real incus config set/unset on www | incus-change:2 | vh-incus(local6) | <host>/vh-incus.log | incus-change:2 | covered |
| 10-cron | www: a file dropped into /etc/cron.d | file-changed:2 | none | <host>/audispd.log | file-changed:2 | covered |
| 11-segfault | host: a real segfault (python3 dereferencing NULL) | process-crashed:3 | kernel(kern) | <host>/kernel.log | process-crashed:3 | covered |
| 17-clock | host: a real clock set (to the same second) | clock-set:2 | audispd(authpriv) | <host>/audispd.log | clock-set:2 | covered |
| 12-canary-http | www -> canary http POST (a login) | canary-hit:1 | none | canary/opencanary.log | canary-hit:1 | covered |
| 12-canary-ssh | www -> canary ssh (a client version string) | canary-hit:1 | none | canary/opencanary.log | canary-hit:1 | covered |
| 13-honey-internal | www -> honey's public address: FTP USER | honey-internal:1 | none | honey/opencanary.log | honey-internal:1 | covered |
| 15a-backup | backup export and pull | - | - | - | - | NOT RUN: covered by lab/test-backup.sh and redteam S2 (needs 11-backup) |
| 15c-vhview | host: a real refused viewer request over WireGuard (ssh viewer nosuch...; a trusted source: 4; the viewer is admitted only from WireGuard, SR-21) | vh-view-refused:4 | vh-view(auth) | <host>/vh-view.log | vh-view-refused:4 | covered |
| 16-defcon-stop | logmon: defcon stopped for 70 s (scored when defcon is back: its saved tail position; a defcon that stays down is still the dead-man's, SR-10) | service-stopped:2 | systemd(daemon) | logmon/systemd.log | service-stopped:2 | covered (defcon-heartbeat reported inactive: not found in the heartbeat file) |
| 18-heartbeat | www: heartbeat lines arriving (the silence timeouts: defcon unit tests) | VERIFY:SR-08 | systemd(daemon) | www/heartbeat.log | none | VERIFIED: none |
| 19b-axfr | host -> ns: a real AXFR from a non-secondary | dns-axfr-denied:4 | none | ns/named.log | dns-axfr-denied:4 | covered |
| 19c-znc | host -> znc:6697: a real login with a wrong password (TLS) | znc-auth-fail:3 | none | znc/znc.log | znc-auth-fail:3 | covered |
| 19b-stale | host: the real dnscheck --syslog against a stale secondary (ns2.example.net -> a local SOA server one serial behind) | dns-secondary-stale:3 | dnscheck(local6) | <host>/dnscheck.log | dns-secondary-stale:3 | covered |
| 19d-disk | disk alerts | - | - | - | - | NOT RUN: covered by lab/test-defcon-050.sh case 3 (real loopback fill) |
| 5a-telescope | outside -> the host's public address, a closed port | telescope:5 | - | <host>/kernel.log | telescope:5 | covered |
| 19a-webprobe | outside -> www (the site name): GET /.env | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
| 19a-apex | outside -> the apex name (redirect block): GET /.env | web-probe:4 | - | www/caddy-access.log | web-probe:4 | covered |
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

## 2a. SR-06 design: groups, passwords, su and unexpected sudo (defcon 0.6.0)

Proposed 2026-12-04; built on the Debian 13 lines observed in the lab (§1.1), quoted as defcon
sees them (`program: message`):

```
gpasswd:  user U added by root to group adm          gpasswd:  user U removed by root from group sudo
groupadd: new group: name=G, GID=1001                 groupdel: group 'G' removed
groupmod: group changed in /etc/group (group G/1001, new name: H)
passwd:   password for 'U' changed by 'root'          chpasswd: pam_unix(chpasswd:chauthtok): password changed for U
su:       pam_unix(su:session): session opened for user U(uid=1002) by A(uid=0)
sudo:     A : PWD=/x ; USER=root ; COMMAND=/usr/bin/true
sudo:     U : user NOT in sudoers ; PWD=/x ; USER=root ; COMMAND=/usr/bin/true
sudo:     U : 1 incorrect password attempt ; PWD=/x ; USER=root ; COMMAND=/usr/bin/true
```

Rules (all with a runbook anchor; keys `host:user` or `host:group`):

| Rule | Lines | Level |
|---|---|---|
| `group-modified` | gpasswd add to a `privileged_groups` group (not in `expected_groups`) | **2** (4 when expected) |
| | gpasswd add to any other group; gpasswd remove; groupadd; groupdel or groupmod of a non-privileged group | 4 |
| | groupmod/groupdel of a privileged group, or groupadd/groupmod to GID 0 | **2** |
| `password-changed` | passwd / chpasswd for root or an `expected_accounts` account (all key-only and locked by design) | **2** |
| | for any other account (the operator changing their own password: acknowledge) | 3 |
| `su-session` | su session opened for root (uid 0) | **2** |
| | for any other user (nothing in vanityhost uses su: phases use `incus exec`/`runuser`) | 3 |
| `sudo-denied` | `user NOT in sudoers`, `command not allowed`: someone without the right tried | **2** |
| `sudo-unexpected` | a sudo that ran (`A : PWD=… ; USER=T ; COMMAND=C`) not matching `[[expected_sudo]]` | **2** |
| `sudo-fail` | unchanged: `incorrect password attempt` | 3 |

`[[expected_sudo]]` (new in defcon.toml, rendered by `lib/render.py`; no built-in list, like
`expected_accounts`): `{ host, user, commands }`, `commands = []` meaning any. Rendered: the
admin user on the host (any command); each viewer user on the host with exactly the viewer
commands sudoers allows them. `root` running sudo is never unexpected (it already is root).
There is no expected sudo in any container (the installer works with `incus exec` as root),
so any successful sudo there by a non-root user is DEFCON 2, as is a new sudoers rule the
first time it is used anywhere. The pam `authentication failure` line that precedes a
denial isn't scored separately.

SR-07 goes with it: `usermod` of a **non-expected** account setting a login shell (anything
but `nologin`/`false`), a home under `/root`, or UID 0 → `user-modified` **2**; other
non-expected changes 4.

## 2b. SR-05 design: file watches (auditd) and a nightly AIDE backstop

Proposed 2026-12-04, reviewed the same day, **built** as `phases/14-integrity.sh` with defcon
0.7.0. The operator's answers: (1) host-only, *conditional on a lab proof with real events*;
(2) lock with `-e 2` as the last step, rule changes through a planned reboot, attempts while
locked page (DEFCON 2), the self-test checks the lock; (3) AIDE at 04:30 with idle I/O, a
changed file whose checksum dpkg verifies is accepted, anything else pages (DEFCON 2), results
to logmon and the digest.

**The lab proof (2026-12-04, before anything was built).** Host auditd with watches on the
rootfs paths of www and logmon only (`-w <rootfs>/<path> -p wa -k vh-<group>:<ct>`), then from
inside each container (`incus exec`: container root, host uid 1000000): (a) `echo … >>`
an authorized_keys file (www `/root/.ssh/authorized_keys`, logmon
`/etc/ssh/authorized_keys/<user>`); (b) `/etc/sudoers.d/` edited by `sed -i` and by Python
writing a temp file and `os.rename()` over it; (c) `chmod` and `chown` of `/etc/passwd`.
Every one was a host audit record (`openat`, `rename`, `fchmodat`, `fchownat`, uid=1000000,
`subj=incus-<ct>_…`) and reached logmon as `<host>/audispd.log`; the same inode is visible
through the idmapped mount, so the host's watch fires. Host-only stands: no auditd in the
containers. Two facts from the proof shaped the build: the record's path is the one the
*writer* saw (`/etc/sudoers.d/x`, not the rootfs path), so **the key names the tree**; and
audispd's syslog plugin logs as program `audispd`, not `audisp-syslog`.

**What was built, and where it differs from the proposal below.**

- Watch groups (rendered, `/etc/audit/rules.d/50-vanityhost.rules`, 156 watches in the lab):
  in every tree `keys` (`/root/.ssh`, `/etc/ssh`; host: the admin's, viewer's and backup
  user's `.ssh`), `accounts`, `sudo`, `pam` (`/etc/pam.d`, `/etc/security`,
  `/etc/ld.so.preload`: added), `units`, `cron` (`/etc/crontab`, `/etc/cron.*`,
  `/var/spool/cron`: added, covers §1 row 10), `bin` (`/usr/local/{bin,sbin}`), `rsyslog`
  (added: the forwarding itself); host `fw` (nftables, WireGuard) and `audit`
  (`/etc/audit`); logmon `defcon`; ns `zones`. Key `vh-<group>:<where>`.
- Only the record types defcon reads leave the host (`40-audit.conf`); PAM/credential records
  stay in `/var/log/audit`.
- **Planned changes** are scored by *change windows*, not by `exe`/`auid` (a phase's writes
  into a container come from `incus exec`/`incus file push`, indistinguishable by process
  from an intruder's): every phase that changes things, `vh-ct-update`, and every dpkg run on
  the host (`DPkg::Pre/Post-Invoke`) log `vh-phase START/END … t=<epoch>`; a watched write
  from 5 s before a START to 10 s after its END is `file-changed-planned` (DEFCON 4). Only the
  host's lines count (a container's are ignored: logmon names sources by address). Because
  `vh-phase.log` and `audispd.log` are separate files that defcon may read a poll apart,
  defcon holds a watch event 15 s and judges it by the record's own timestamp.
- AIDE: one configuration over every tree (watched paths plus `/usr/bin`, `/usr/sbin`,
  `/etc/systemd`, `/etc/rsyslog.d`; `/etc/wireguard` by permissions only). `vh-aide --check`
  runs `aide --update` (one scan: compare and write tonight's database), asks dpkg about
  every changed or added regular file (`dpkg-query -S` + `dpkg --verify`, in a container
  through `incus exec`), logs ACCEPTED/CHANGED per path, replaces the database (old one kept
  as `.prev`): a change pages once. At 04:30, `Nice=19`, `IOSchedulingClass=idle`.
  Phases re-baseline what they change (`vh-aide --accept <phase>`, `aide-accepted` DEFCON 4).
  AIDE does not follow links (a planted link to a host file is reported as a link, its target
  never read: `lab/test-integrity.sh` case 5).
- Residual risk, recorded: container root can rewrite its own dpkg database
  (`/var/lib/dpkg/info/*.md5sums`) so a replaced binary verifies; auditd still saw the write
  in real time if the path is watched, and `/usr/bin`/`/usr/sbin` aren't (AIDE only). Root on
  the host can open a change window: that is host root already (DEFCON 1 doctrine).
- A container rebuilt (`incus delete` + launch) loses its watches until the next reboot
  (`audit-rule-removed`, runbook); 88-integrity FAILs until then.

The proposal as reviewed follows.

**Two layers.** auditd sees a write as it happens (who, which process, which file) but only
for paths it watches and only while it runs; AIDE compares the whole tree once a night and
catches what auditd missed (a stopped auditd, a path nobody thought of, a change made from
the host into a container's rootfs, which a container's own auditd can't see).

**auditd (real time).**

- Where: **the host** watches its own files *and* the containers' trees through their rootfs
  paths (`/var/lib/incus/storage-pools/<pool>/containers/<c>/rootfs/...`). Containers are
  unprivileged system containers: the kernel's audit subsystem belongs to the host's
  namespace, and auditd inside a container can't load rules. So **no auditd package in the
  containers**; one auditd on the host covers all of them, including writes made from inside
  a container (same inode, the host's watch sees it).
- Watches (`-w PATH -p wa -k vh-<key>`), rendered from the config by lib/render.py
  (`/etc/audit/rules.d/50-vanityhost.rules`, `-e 2` last: immutable until reboot):

  | Key | Paths (host, and each container's rootfs where it applies) |
  |---|---|
  | `vh-keys` | every `authorized_keys` vanityhost manages (admin, viewer, vhbackup; `/etc/ssh/authorized_keys/` in logmon), `/root/.ssh`, `/etc/ssh/` |
  | `vh-accounts` | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` |
  | `vh-sudo` | `/etc/sudoers`, `/etc/sudoers.d/` |
  | `vh-fw` | `/etc/nftables.conf`, `/etc/nftables-isolate.nft` (host only) |
  | `vh-defcon` | logmon's `/etc/defcon/`, `/usr/local/bin/defcon` |
  | `vh-zones` | ns's zone directory and `named.conf*` |
  | `vh-units` | `/etc/systemd/system/` (host and containers: a new unit is persistence) |

- Forwarding: audisp's `syslog` plugin (`active = yes`, `args = LOG_AUTHPRIV`) sends the
  records to rsyslog as program `audisp-syslog`; 50-forward.conf adds it to
  `[logging.forward].programs`.
- defcon 0.7.0 (`audit` rule): a record with key `vh-*` → **DEFCON 2** `file-changed`, the
  key, the path (with the container named from the rootfs path), `exe=` and `auid=`;
  **DEFCON 4** when the writer is a known phase or package tool on the host while
  install.sh or apt runs (`exe` in `/usr/bin/dpkg`, `/usr/sbin/useradd`, … and `auid` = the
  admin user), so a re-apply doesn't page. Runbook entry `file-changed`.
- Volume: watches are on rarely written files; `-p wa` (write, attribute) only, no syscall
  rules, no `execve` auditing. `max_log_file_action = rotate`, 5 × 8 MB, under the journal
  cap (13-disk counts it).

**AIDE (nightly backstop).**

- Host only, again through the rootfs paths, so the containers get no package either. One
  `aide.conf` rendered from the same path list plus `/usr/local/bin`, `/usr/local/sbin`,
  `/etc/systemd`, `/etc/rsyslog.d` (the forwarding itself), `/etc/wireguard` (permissions
  only, never content hashes of the key: `p+u+g`, no `sha512`).
- `vh-aide.timer` (03:40, after backups): `aide --check`; a difference logs one line per path
  to syslog as `vh-aide` → defcon `aide-diff` **DEFCON 2** (a path in a `vh-*` group) or
  **3** (anything else); a failed or missing check → `aide-overdue` **3**, like
  `updates-check-overdue`.
- The database: `aide --init` by the phase that installs it, and again by every phase that
  changes a watched file on purpose (`vh-aide --accept` after 01/03/07/08/09 apply; 12-updates
  after an upgrade), so a re-apply is not a finding the next night. The database is
  root-only on the host, and copied with the backup export, so a tampered database shows up
  as a difference from yesterday's copy.

**What it adds.** Host: `auditd`, `audispd-plugins`, `aide` (Debian 13 main; ~3 MB). Containers:
nothing. A new phase `14-integrity` (after 13-disk), its self-test (a real write to each
key's path, the record on logmon, defcon's rule: rows 4 and 14 of §1 become covered), lab
test, runbook entries `file-changed`, `aide-diff`, `aide-overdue`.

**Production impact.** irc has none of this; it would arrive with the migration or a fix set
after defcon 0.7.0.

**Questions for review.** (1) Host-only (as above) vs auditd in each container: host-only is
my recommendation (containers can't load audit rules anyway). (2) `-e 2` (immutable rules,
changes need a reboot) or not. (3) AIDE at 03:40 vs a different time on irc.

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
| **SR-01** | **High** | `defcon`, `09-viewers` | **`vh-view` refused viewer requests have no `defcon` rule.** `vh-view` logs `auth.warning` tag `vh-view` (forwarded to `<host>/vh-view.log`), and `docs/runbook.md#vh-view-refused` exists, but `rules.rs` has no `"vh-view"` match arm — probing a stolen `viewer` key raises zero events (not even DEFCON 4/3). | `templates/host/usr/local/bin/vh-view:13`, `components/defcon/src/rules.rs:285-319` | No: irc has no vh-view (comes with the migration's 09-viewers). | **FIXED** (defcon 0.6.0 `vh-view-refused`: 4 mismatch from a trusted address, 2 probing or untrusted; row 15c covered, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-02** | **High** | `logmon`, `06-logmon`, `08-defcon` | **All local auth/account events inside `logmon` (including `logmon:22` `spool` SSH logins and failures) are invisible to `defcon`.** `logmon` has no `50-forward.conf`, and `10-receive.conf` only routes TCP:514 into `ruleset="remote"`. `expected_accounts` for `defcon`/`spool` on `logmon` and SSH alerting on `logmon:22` never receive real `logmon` lines. | `lib/render.py:609`, `templates/logmon/etc/rsyslog.d/10-receive.conf:28`, `phases/08-defcon.sh:78-105` | Yes: irc's logmon has no forwarding of its own events. Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 1 (not applied). | **FIXED** (logmon `20-local.conf`: its own events written into `<remote_dir>/logmon/<prog>.log`, which defcon tails; rows 1b covered: spool login `ssh-login:5`, bad key `ssh-fail-trusted:4` from the host's trusted backnet address, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-03** | **High** | `znc`, `defcon` | **`znc` auth-failure forwarding is unverified on Debian 13 and at high risk of an `sshd-session`-style blind spot.** `znc.service` runs `znc --foreground` (stdout → journald `daemon`), not explicit syslog; verify in lab whether failed ZNC logins actually reach `znc/znc.log` with `programname == "znc"` and match `rules.rs:302`. | `templates/znc/etc/systemd/system/znc.service:8`, `components/defcon/src/rules.rs:300-306` | Yes: the same `znc --foreground` unit on irc. | **FIXED** (07-roles loads ZNC's `adminlog` with target syslog: `[user] failed to login from IP` → `znc-auth-fail:3`; row 19c covered, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-04** | **Medium** | `logging`, `config.example.toml` | **`[logging.forward].programs` lists `"sshd"` without `"sshd-session"` or `"sshd-auth"`.** Currently works only because `auth`/`authpriv` facilities catch them; narrowing facilities or an OpenSSH helper logging elsewhere would silently drop SSH logs. | `config.example.toml:262-263` | Yes: irc's 50-forward.conf lists `sshd` only (works through auth/authpriv). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 1 (not applied). | **FIXED** (render: `"sshd"` in `[logging.forward].programs` adds `sshd-session` and `sshd-auth`) |
| **SR-05** | **High** | Host, all containers | **No real-time or scheduled file-integrity monitoring for `authorized_keys`, `/etc/{passwd,shadow,sudoers*,ssh}`, `/etc/nftables*`, `/etc/defcon/*`, or zone files.** Direct file edits bypass `useradd`/`usermod` completely. (Planned: AIDE + `auditd` on `ROADMAP.md`.) | `docs/ROADMAP.md` (DEFCON doctrine), `phases/` | Yes. | **FIXED** (14-integrity, defcon 0.7.0: host auditd watches over the host and every container's rootfs, locked with `-e 2`; nightly AIDE 04:30 with dpkg-verified re-baselining; §2b. Lab 2026-12-04: real writes on the host and inside www and logmon (append, temp file + rename, chmod/chown) → `file-changed` DEFCON 2, a rule change while locked → `audit-locked-change` 2, a phase's write → `file-changed-planned` 4; lab/test-integrity.sh 17/17; §1.3) |
| **SR-06** | **High** | `defcon` (`rules.rs`) | **`gpasswd`, `groupmod`, `su`, `passwd`, `chpasswd`, and unexpected `sudo` commands have no `defcon` rules.** `gpasswd -a <user> sudo` (or `adduser <user> sudo`) logs as `gpasswd`, completely bypassing `rules.rs:246` (`usermod` only); setting a password on a key-only account via `passwd`/`chpasswd` is completely silent. Lab (§1.1): a wrong `sudo` password by a user **not in sudoers** never logs "incorrect password attempt" (only `authentication failure` / `user NOT in sudoers`), so `sudo-fail` misses it too. | `components/defcon/src/rules.rs:246-258,290-298` | Yes (irc runs defcon 0.4.0). | **FIXED** (defcon 0.6.0, design §2a: `group-modified`, `password-changed`, `su-session`, `sudo-denied`, `sudo-unexpected` with `[[expected_sudo]]`; rows 2a/2b/3c covered, root's own sudo `NONE` by design, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-07** | **Medium** | `defcon` (`rules.rs`) | **`usermod` shell/home/UID monitoring ignores every non-expected account.** `rules.rs:230` returns early unless the modified user is in `expected_accounts`; `usermod -s /bin/bash nobody` or `usermod -s /bin/bash caddy` or `usermod -o -u 0 nobody` emits nothing. | `components/defcon/src/rules.rs:226-244` | Yes, wider: 0.4.0 has no usermod rule at all. | **FIXED** (defcon 0.6.0: login shell, home under /root or UID 0 on any account → `user-modified:2`; row 3b-usermod-other covered, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-08** | **Medium** | `logging`, `defcon` | **No forwarding or rules for `systemd`, `incusd`, `cron`, `dpkg`/`apt`, `wg`, `systemd-timesyncd`, or non-firewall `kernel` events (OOM, segfaults, module loads, AppArmor denials).** `daemon`/`cron` facilities are not forwarded, and `rules.rs:326-364` ignores all `kernel` lines except the four firewall prefixes. | `config.example.toml:262`, `components/defcon/src/rules.rs:326-364` | Yes. | **FIXED** (defcon 0.7.0 + 14-integrity: dpkg's status file and cron directories watched (auditd), clock_settime/settimeofday audited, `systemd` Stopped/Failed lines forwarded and scored against the watched units, `vh-incus-events` (Incus lifecycle), `vh-wgcheck` (peers vs config, every minute), kernel segfaults; lab 2026-12-04: rows 6-wg, 7-systemd, 8-dpkg, 9-incus, 10-cron, 11-segfault, 17-clock covered with real events, §1.3. OOM, module loads and AppArmor denials: still no rule) |
| **SR-09** | **Medium** | `03-firewall` (`nftables.conf`) | **`inet edge input` drops probes from `incusbr0` and `wg0` to the host silently.** Only `iifname $PUBIF` is logged (`TELESCOPE`) and `$CANARY` (`CANARY-OUT`). A compromised container probing `[backnet].host_ip:22` or a WireGuard peer probing non-22 host ports generates zero log lines. | `templates/host/etc/nftables.conf:16-31`, `lib/render.py:236-238` | Yes: irc's input chain logs `$PUBIF` only. Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 5 (not applied). | **FIXED** (input chain: backnet → host other than DHCP/DNS logged `FWD-DROP` → `internal-blocked:2`; a WireGuard peer on another host port → 3; row 5b-ct-host covered, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-10** | **Medium** | `logmon`, `08-defcon` | **No host-side or in-repo dead-man check if `defcon.service` stops.** Relies solely on external workstation `logmon-deadman` (not in this repo; blind when workstation is off/asleep). | `templates/logmon/usr/local/bin/defcon-heartbeat`, `docs/runbook.md#dead-man-switch` | Yes: the dead-man runs on crash only. | OPEN, design only (operator, 2026-12-03): **the dead-man moves to the always-on puller box (the Orange Pi) alongside vh-backup.** It pulls `heartbeat` from logmon's out_dir as the pull user over WireGuard every 5 min, alerts through its own ntfy/Discord credentials (not logmon's) on `defcon=inactive`, a heartbeat older than 15 min, or no answer; crash keeps its copy as a second opinion. Not built yet. Partly since defcon 0.7.0 (SR-08's systemd rule): a stopped defcon is scored `service-stopped` DEFCON 2 when it comes back (its saved tail position; coverage row 16-defcon-stop, lab 2026-12-04); a defcon that stays down still needs the dead-man. |
| **SR-11** | **Low** | `defcon`, `11-backup` | **`backup-pull` matches SSH `Disconnected from user <pu>` regardless of `rrsync` exit status.** A failed `rrsync` over a clean SSH disconnect still resets `backup-overdue` (mitigated by puller-side `vh-backup` failure alerts; verify puller alerting end-to-end). | `components/defcon/src/rules.rs:368-377` | No: no backup on irc yet. | OPEN |
| **SR-12** | **Medium** | `07-roles` (`honey`) | **`apt-daily.timer` and `apt-daily-upgrade.timer` are not masked in `honey`** (unlike `canary`), risking spurious `HONEY-OUT` DEFCON 2 pages from Debian's default timers. (Scheduled to be fixed in `phases/12-updates.sh`.) | `phases/07-roles.sh:275-336` vs `409-412` | Check in the next fix set (irc's honey timers not in the snapshot). | **FIXED** (efcf418: 12-updates masks both timers in every container; lab-verified in all 6) |
| **SR-13** | **Low** | `tests/active/redteam.sh` | **Case `D1` still injects a forged `logger -t dnscheck "STALE ..."` line** instead of running real `dnscheck --syslog` against a stale lab secondary. | `tests/active/redteam.sh:168` | No (lab test only). | **FIXED** (coverage row 19b-stale: the real `dnscheck --syslog` against a local SOA server one serial behind → `dns-secondary-stale` DEFCON 3, lab 2026-12-04; redteam D1 is now a skip pointing to it) |
| **SR-14** | **Medium** | `03-firewall` (`honeynet`) | **`inet edge input` drops `honeynet` → host probes silently (no `HONEY-OUT` log).** `input_honeynet` allows DNS/DHCP (53/67) to the host and drops everything else silently because `HONEY-OUT` logging exists only in `chain forward`, not `chain input`. Also verify DNS tunneling risk on `honeynet` → host:53. | `templates/host/etc/nftables.conf:16-31`, `lib/render.py:242-251` | Yes: irc accepts honeynet :53/:67, logs nothing else. Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 5 (not applied). | **FIXED** (input chain: honeynet → host other than DHCP logged `HONEY-IN` → defcon 0.6.0 `honeypot-to-host:2`; honeynet :53 removed (SR-16): nothing in the honeypot needs DNS, OpenCanary listens on all 8 ports after the change and the honeynet has no egress to resolve for; rows 5b-honey-host and 16-honey-dns covered, lab, real events (§1.1 coverage rerun 2026-12-04)) |
| **SR-15** | **Medium** | `defcon` (all rules) | **No rename guard (`unknown-log-program`).** `_ => {}` in `rules.rs:318` silently discards any unrecognised `$programname`, leaving the system vulnerable to future daemon renames like `sshd` → `sshd-session`. | `components/defcon/src/rules.rs:318` | Yes (0.4.0). | **FIXED** (defcon 0.6.0 `unknown-log-program` (3) for any program neither handled nor in `[defcon].ignore_programs` (six defaults, each with its reason, from a real lab run); `defcon --programs`; 50-defcon self-test FAILs on an unknown program that logged in 24 h; unit test keeps the handled list equal to the match arms) |
| **SR-31** | **Medium** | `www` (Caddyfile) | **Requests to the apex name are never logged.** The apex block is a bare `redir` with no `log`, so `/.env` probes against `example.com` (rather than the site name) reach Caddy and leave no line; `web-probe` can't see them. The site name over https and http is logged (lab, §1.1). Requests by bare IP / unknown Host not tested yet. | `templates/www/etc/caddy/Caddyfile` (`@@{apex_block}`), `lib/render.py:509`; lab row 19a-apex | Yes: irc's apex block has no `log` either. Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 3 (not applied). | **FIXED** (the apex redirect block imports the same `(access_log)` snippet as the site: coverage row 19a-apex expects `web-probe:4`) |

## 7. Independent verification and its fixes (2026-12-09)

neon verified every finding marked fixed (`docs/security-fix-verification.md`, merged from
`neon/verify-fixes` b51d52f): 14 confirmed, five downgraded to PARTLY (SR-01, SR-06, SR-07,
SR-15, SR-18), six new (SR-32-SR-37), three forged log lines left in lab tests. Fixed in
defcon **0.7.1** and the same commit, each with a real-event test:

| ID | What was left | Fix | Real-event test |
|---|---|---|---|
| SR-01 | a 24-word denylist: `incus`, `systemctl`, `ps`… from a trusted address scored DEFCON 4 | an allowlist: only the six viewers with the arguments vh-view accepts are a mismatch (4); anything else 2 | unit test (18 requests); coverage 15c |
| SR-06 | `su -`/`su -l`, `gpasswd -M`/`-A`/group password, non-zero privileged GIDs silent or 4 | PAM `su-l`; the three gpasswd lines; `[defcon].privileged_gids` for groupadd/groupmod | coverage 2b-su-l, 3c-gpasswd-M, 3c-gpasswd-A, 3c-groupadd-gid; unit test from verbatim lab lines |
| SR-07 | `usermod -g 0`, `usermod -U`, `chsh` silent; `/tmp/nologin` passed as non-login | primary GID onto a privileged GID 2; unlock 2/3; chsh handled like `usermod -s`; exact non-login shells; unknown fields recorded | coverage 3b-usermod-gid, 3b-usermod-unlock, 3b-chsh; unit test |
| SR-15 | no end-to-end test | — | coverage 21-rename-guard (a real unit logging under an unknown name) |
| SR-18 | canary rules IPv4 only; ND accepted on every interface and between containers; the lab test possibly vacuous | ND on the uplink only, dropped between containers; the canary's IPv6 matched by a fixed MAC (`[roles.canary].hwaddr`) | coverage 18-v6-ula-lateral and 18-v6-ula-host: a decoy gives itself a real ULA first |
| SR-32 | 50-defcon false FAIL on `honey/untrusted.log` | fixed in 4486dea (the file maps to `honey-untrusted`); now `host:program` aware | passive 50-defcon |
| SR-33 | `own()` and ignores applied on every host | `own()` only for `[defcon].self_name`; `host:program` ignore entries; the render scopes `honey-untrusted` to the honeypot | coverage 21-own-www (a real unit logging as `defcon` in www); unit test |
| SR-34 | a ULA/global IPv6 source from a container was DEFCON 5 | an IPv6 FWD-DROP in on a container bridge or veth port is a container (`[defcon].bridges`) | coverage 18-v6-ula-lateral (verbatim line in the unit test) |
| SR-35 | three copies of an RSA parser that crashed on a malformed blob | `lib/sshkeys.py`, validated, every bad line reported | `tools/test-sshkeys.py` (real ssh-keygen keys, 9 checks) |
| SR-36 | a quote in an SSH path breaks `rsync -e` | refused at config load (vh-backup, vh-digest, clusterwatch) | test_backup 29, test_digest 23, clusterwatch unit test |
| SR-37 | 70 s wait against a 2-minute heartbeat timer | the row runs the heartbeat service itself and checks the timer | coverage 16-defcon-stop (control) |
| forged lines | lab/test-08-defcon.sh (`sshd`), lab/test-defcon-050.sh (`useradd`) | a real untrusted login (the admin, a throwaway key, from the host's public address over lo); real `useradd` | those tests |

SR-28's status cell said OPEN after the runs closed it: corrected. Still open from the
verification (test gaps, not bypasses): a WireGuard -> host non-22 probe row (SR-09), a
passive check of the WireGuard UDP rule on `$PUBIF` (SR-22), host `sshd -T` checks in 01-base
and 20-access (SR-21), Incus limits in 30-containers (SR-29), `RequiredRSASize` (SR-26),
per-peer forward allowlists (SR-27). The IPv6 state that makes the decoys' IPv6 rules defence
in depth (both bridges `disable_ipv6=1`, forwarding off) is asserted by 18-v6-ula-host.
