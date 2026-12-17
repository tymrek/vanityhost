# vanityhost — roadmap

Drafted 2026-11-29. Rules and conventions: `CLAUDE.md`. Current handoff: `docs/STATUS.md`;
decisions: `docs/DECISIONS.md`; round-by-round history: `docs/HISTORY.md`. Placeholders only in this file (198.51.100.216/29, example.com).

Each milestone ends with an acceptance test; a milestone is done when its test passes in
the lab VM from a `clean` snapshot, with one config file and no manual steps.

---

## Core finish line (2026-12-12)

Decided 2026-12-12T18:06-05:00 (tarpit included 2026-12-12T18:11-05:00; `ircbot` and `panel` parked until core is done, `docs/DECISIONS.md` #48–#50):

1. Settle core branches: `code/rsyslog-resume`, `neon/integration`, `defcon 0.8.3`, `code/tarpit` (lab run, then merge). **Done** (`v0.1` `7434ab9`, `2026-12-12`).
2. Close core step 2 (`neon/core-2`, `2026-12-13`): `NoNewPrivileges` Option B implemented (Decision 59); tarpit provisioning OOM fixed (`12/12` runs, 0 OOMs); `honey`/`www` `imfile` log floods bounded with counted summaries (`defcon 0.8.8`); `attackcheck` + `defcon 0.8.8` SSH refused-then-accepted false alarm fixed; `3c-gpasswd-A` proved late-not-lost (fixed by `70 s` timeout + `2 s` rsyslog resume backoff). `dhcp-range` and `backnet-snat` are already in `v0.1` — only the production fix sets remain (and do not depend on `NoNewPrivileges`); the `canary-defcon` / `2026-12-04-security` fix-set README `labtest/` re-run lives in `~/cluster_docs/fixes`; SR-10 (off-box dead-man) waits for the always-on puller box.
3. Integrity (AIDE) installer side, after the lab measurements.
4. Prove recovery: lab case 8 (DEFCON 1 rebuild), YubiKey and paper-key restores, `age-plugin-yubikey` `0.6.x` re-evaluation (after `2026-12-17`).
5. Final M1 acceptance from `clean` on `v0.1` with all of the above, plus the idempotency second run.

*Update 2026-12-17T00:58-05:00:* step 2 now includes the pre-merge security fixes of neon's 2026-12-13 review
(`code/core-2-fixes`, Decisions 63–70), lab-verified on both configs and fast-forwarded into `v0.1` **locally**
(`7022d94`); the push and the `v0.1` advisory (Decision 65) wait for the operator's go-ahead.

### v0.1 release gates (added 2026-12-17T00:58-05:00)

Release, not merge, blockers; each needs its own task:

- **Independent logmon security review** (Decisions 56, 62): neon, Saturday 2026-12-19 evening; scope = the
  parking-lot row of 2026-12-12T20:28-05:00; the task file is written before then.
- **Recovery proofs, step 4** (Decision 61): YubiKey due Tuesday 2026-12-22; Wednesday 2026-12-23: lab case 8
  (DEFCON 1 rebuild), YubiKey and paper-key restores, `age-plugin-yubikey` 0.6.x re-evaluation.
- **Anti-spoofing harness reliability** (Decision 69): `lab/antispoof-vm.py` captures the NIC state (link, veth
  on the bridge, fdb) between `set_filters(False)` and the send, waits for the re-plug instead of a fixed 2 s,
  and shows N consecutive clean runs. The log-transport mTLS deferral to v0.2 rests on this test.
- **Docs sweep, hands-on** (Decision 71): the operator and Claude install vanityhost **by hand** on a VM or
  rented hardware, following only the docs, and fix the user interface as they go. Goal: someone less technical
  than the operator can install **and operate** it. Operating is the harder part: trigger real alerts on the test
  install (a honeypot touch, a failed backup, a stopped container) and walk each through `docs/runbook.md` as a
  newcomer would, with clear yes/no steps. Folded in: neon's docs audit
  (`.prompts/reports/neon-docs-2026-12-13-2217-report.md`, local), the preseed rewrite from Debian's sources
  only (Decision 66), the runbook anchors, and SR-30's wording ("loaded, not reached", 2026-12-17 lab trace).

---

## M0 — Workstation platform (operator task, not repo work)

The workstation is on Ubuntu 23.10 (EOL). Upgrade to 24.04 LTS. Reasons, in order of weight:

1. **Security.** It holds the WireGuard tunnel to production, the logmon spool key and
   passwordless access to the viewer scripts, and it gets no security updates.
2. ~~Incus for the lab~~: no longer a reason. The lab is a VirtualBox VM on crash
   (`lab/vbox-lab.sh`, decided 2026-11-30), which works on 23.10. Incus is still the
   container runtime *inside* the lab VM and on target hosts, not on the workstation.
3. **NVIDIA ≥ 570** so Ollama on the Pascal GPU moves from Vulkan to CUDA.

Before: back up `~/.ssh`, `/etc/wireguard`, `~/cluster_docs`, `~/Rust`, and the
git-ignored files in this repo (`private.toml`, `docs/private/`, `lab/lab.toml`); GitHub
does not have them.
After, re-verify: workstation tunnel enabled at boot, dead-man and digest timers,
gpu-gamemode, clusterwatch (rebuild from source), its polkit rule, `ollama ps` on GPU.
(The lab no longer needs Incus on the workstation.)

**Not blocked by M0:** all of M1. The upgrade remains due for security and NVIDIA, but the
lab (VirtualBox on 23.10) no longer depends on it.

---

## M1 — finish v0.1: the reference host, reproduced

### 1a. Templates + renderer (no lab needed)

- `templates/` holds every file from the snapshot with values replaced by Jinja-style
  placeholders (or `string.Template` to avoid a dependency — decide; stdlib preferred).
- `lib/render.py config.toml OUTDIR` writes the whole file tree the phases will install.
- **Golden test:** `render private.toml` and diff against the newest snapshot,
  `~/cluster_docs/configs/<latest>/configs/` (2026-11-30 or later: it has dnscheck and
  its timer; take one with `clustersnap`). Expected diff = only the "Derived" and
  "Runtime state" items listed in `docs/HISTORY.md` ("Not settings (by design)"). Every other difference is a bug in a
  template or a missing setting. This proves the config model before anything runs.
  The rendered output contains real values, so it goes to a git-ignored directory.

### 1b. Phases (lab VM)

Idempotent, `set -euo pipefail`, shellcheck-clean, each safe to re-run.

| Phase | Does | Lockout guard |
|---|---|---|
| 01-base | hostname, packages, sshd hardening, sysctl, unattended-upgrades, admin user/key, time sync | refuses if no authorized key for `admin_user`, or if the SSH session isn't `admin_user` |
| 02-uplink | secondary public addresses on the uplink NIC (`ip addr add`, live); `/etc/network/interfaces` written only on confirm, its primary stanza identical to what's running | same auto-revert pattern; never takes the primary NIC down or changes its address/gateway |
| 03-firewall | nftables `inet edge`, `ip edge_nat`, `bridge isolate` | apply with auto-revert: load, then restore the previous tables after 120 s unless `confirm` is run from a new SSH session |
| 04-wireguard | wg0, PostUp key load, peers | same auto-revert pattern; confirm only over the tunnel (session source inside the WireGuard net); never `syncconf` with `wg-quick strip` |
| 05-incus | incus-base (no QEMU), storage pool, backnet, honeynet (`ipv4.nat=false`), default profile, snapshot schedule | refuses an existing pool with another driver, a bridge address held by another interface, a different root subuid range |
| 06-logmon | container, rsyslog receiver, `srchost.json`, quarantine ruleset, logrotate, perms, rsyslog after network-online | `rsyslogd -N1` before any restart; previous files restored on failure |
| 07-roles | www, ns, znc, honey containers; forwards; per-container forwarding, caps, heartbeat. www: Debian's caddy (unpinned within trixie-security; `caddy version` must start with 2.6.). honey (public honeypot, an independent on/off role): opencanary 0.9.10 in a Python 3.13 venv with production's freeze as constraints, freeze verified after install. **Planned: the `canary` role, mandatory** (config check fails if disabled, like logmon): a backnet container (example .230), OpenCanary with fake SSH, SMB, MySQL and an HTTP admin page; `bridge isolate`: any backnet or WireGuard source may reach it, it may reach only logmon:514. Minimal render variant = logmon + canary; role-off render tests show the canary can't be removed. Lab test: a probe from www is logged with www's real source address; a probe of a non-existent backnet address gives FWD-DROP; the canary reaches nothing but logmon. After the lab passes: a production fix set in `~/cluster_docs/fixes/`, not applied, in this order: (1) the containers' resolved drop-in (LLMNR=no, MulticastDNS=no), (2) broadcast/multicast dropped unlogged in `bridge isolate`, (3) the Caddy `(security_headers)` snippet imported by the site and `handle_errors`, (4) the canary, (5) defcon 0.4.1. Built: www, ns, honey, znc (`znc.conf` from `[secrets].znc_config_file`, 0600, re-installed only when the secret changes); every container's baseline (`phases/ct.sh`) has the resolved drop-in; 07 tests assert no FWD-DROP DPT=5355 or multicast/broadcast over 5 minutes and a 404 with HSTS and no Server header Monthly `refresh-canary` (security updates for the canary, which has no egress) | validators before any reload (rsyslogd -N1, named-checkconf/-checkzone, caddy validate); previous files restored on failure |
| 08-defcon | defcon **0.4.3** built from source, installed in logmon with an explicit `defcon.toml` and a unit with resource caps. 0.4.1 implements the DEFCON doctrine (below): untrusted SSH login, any canary hit from an internal source and a container touching the public honeypot = DEFCON 1; container-sourced unicast backnet blocks, honeypot/canary egress SYN, a new account, log silence = DEFCON 2; no built-in `trusted` list (R2): `trusted`, `internal`, `containers` only from `defcon.toml`; 0.4.2: every alert names its runbook entry; 0.4.3: a repeat that pages nobody is journalled as a rate-limited `counted` line, and defcon never reads its own lines. Built with `tools/build-defcon.sh` (clean commit, pins the sha256 in private.toml) | — |
| 09-viewers | weblog (-w)/scopelog/honeylog/attackcheck/defconlog/dnscheck, dnscheck timer, sudoers drop-in; the restricted `viewer` user (keys only, forced command `vh-view` running only the viewers); clusterwatch (`components/clusterwatch`, settings from a config file) connects as it | `visudo -cf` before sudoers is installed; `sshd -t` and rollback for AllowUsers |
| 10-selftest | `apply`: passive checks (`tests/passive`), safe on production; `redteam`: the 2026-11-29 red-team round (`tests/active`), only with defcon in --dry-run or `VH_SELFTEST_PAGES_OK=1` | records itself only when every check passes |

`install.sh -c config.toml [--from NN] [--only NN]` runs them in order and records
completed phases in `/var/lib/vanityhost/state`.

### 1c. Tests (`tests/`, run by 10-selftest and from the lab host via route-guard)

The 2026-11-29 red-team set, automated:

- T1–T4 (exposure scan, WireGuard-only services, honeypot egress, defcon paging path with
  a dry-run notifier).
- F1 log spoofing: a syslog line claiming another host from the honey container lands in
  `honey/untrusted.log`.
- F2 lateral: www → znc on the backnet is dropped and logged `FWD-DROP`.
- F3 host silence: stop one heartbeat timer, expect a level-2 `host-silence` event.
- F4 dead-man: stale heartbeat file → dead-man reports DOWN (dry-run).
- DNS reflection: ANY queries from a non-secondary source are dropped at the firewall.
- DNS health: `dnscheck` reports every secondary in sync after install; a fake
  `logger -t dnscheck "STALE …"` line raises `dns-secondary-stale` (level 3) in defcon.
  In the lab the "secondaries" are a second BIND container standing in for HE.
- Log caps: journald and logrotate limits present in every container.

**M1 acceptance:** fresh lab VM + `lab/lab.toml` → `install.sh` → all tests pass; second
run of `install.sh` changes nothing (idempotency check: no file mtimes change, no unit
restarts). **Passed 2026-12-03** (`lab/test-m1-acceptance.sh`, from snapshot `clean`; the 02/03/04
confirms from new SSH sessions with the applying session open, 04 over the tunnel).

---

## P1 — first customer (pilot), between M1 and M2

A paying customer has agreed to be the first real install, on their own rented server,
managed by the operator. They know it's experimental. Builds on M1; nothing here starts
before the lab passes.

| Item | What | Why |
|---|---|---|
| Distinct ranges | Every install picks its own backnet/honeynet/WireGuard ranges (e.g. 10.11.10.0/24, 10.11.20.0/24, 10.21.0.0/24); `config.py` refuses overlap with `[admin].routed_networks` (the operator's own ranges) | The customer's networks are routed to the operator's; the defaults copy production's |
| Admin uplink | `[admin.uplink]`: the cluster's admins arrive over a WireGuard link to the operator's hub (`wg2` on the operator's host). One-way trust: the operator's admin peers may reach the customer; nothing from the customer side reaches the operator's cluster. No NAT across the link | Same tunnel on the operator's phone reaches both clusters; source-IP trust keeps working |
| Break-glass | SSH from the operator's home IP, as on production | Hub down must not mean locked out |
| Optional roles | ZNC off; public honeypot off. The internal canary is mandatory on every install (decided 2026-12-01): on the backnet, reachable from the backnet and WireGuard side, no public forward or address; any hit from inside = DEFCON 2 (defcon 0.4.1) | Customer doesn't need a public honeypot; the canary catches lateral movement |
| Per-customer config | `customers/<name>.toml` (git-ignored); check-private reads every file there for blocked values | Real values of several clusters, none tracked |
| Alerts | Their defcon pages a separate Discord channel and ntfy topic | Every alert says which cluster |
| Operator tools | `clusterwatch --cluster <name>`, `clustersnap <name>` | Today both assume one cluster |
| Backups | Off-box backups of site content and form data before go-live: **built 2026-12-03** (11-backup, vh-backup, restore.sh); for P1 `[backup].enabled`, the operator's puller pulls theirs, `require_copy = true` (B2 with object lock) | Snapshots on the same disk aren't backups |
| Site | Static site with Git edits + a small form-to-email handler (Rust, own container, mail via the customer's SMTP account), **or** WordPress (pulls M3 forward). Operator decides with the customer | Order form must keep working |
| Cutover | Build and test under a test hostname; DNS moves only when it works; old host kept 2 weeks as rollback | Pilot can't cost the customer their site |

If the rented server comes with one address instead of a block, single-IP mode (M2b)
moves into P1.

**P1 acceptance:** the customer's server comes out of `install.sh` with their config; the
operator administers it over the uplink; a test event pages their channel; the site
serves from the new server after DNS cutover; the old host is still there for rollback.

**P1 checklist** (each done once before P1; record the date and the result here):

| Item | How | Date | Result |
|---|---|---|---|
| Run lab case 8 manually once: the DEFCON 1 rebuild | `lab/test-backup.sh` case 8 is manual: restore a snapshot **without** `--secrets`, VM to snapshot `clean`, new WireGuard key, `sudo lab/wg-lab.sh up` re-keyed for it, `restore.sh files` / `install.sh` / `restore.sh apply`, 10-selftest; the old key gets no handshake, the new one does ([sysop.md#restore](sysop.md#restore), "After DEFCON 1") | | |
| A restore with the YubiKey and one with the paper key | [sysop.md#restore](sysop.md#restore) step 1, once each identity, into `/tmp`; then `shred` | | |
| age-plugin-yubikey 0.6.x re-evaluated (after 2026-12-17) | keep 0.5.1, or pin 0.6.x per the 14-day rule ([design/backup.md](design/backup.md) §11.3) | | |

---

## P2 — customer console, after P1

The pilot customer sees their own cluster (traffic, attacks, DNS health, status) from
their own PC, read-only, with nothing that could change the host or reach beyond it.
Builds on P1; the viewer scripts from 09-viewers exist already.

| Item | What | Why |
|---|---|---|
| Viewer user | A restricted account on the customer host (`[console].viewer_user`, e.g. `vhview`). Its `authorized_keys` lines all read `restrict,command="/usr/local/bin/vh-view" <key>`: no shell, no pty, no forwarding of any kind, no agent | The key can only ever run the dispatcher |
| `vh-view` dispatcher | Reads `SSH_ORIGINAL_COMMAND` and allows exactly: `weblog -w -n N`, `attackcheck N`, `dnscheck`, `status`. Arguments are validated (integers in fixed ranges, e.g. N 0–1000, minutes 1–1440; nothing else, no extra words). It runs the script via `sudo -n` with an argv it built itself, never through a shell. Anything else is refused, and logged with `logger -t vh-view` so defcon can count it | The allowlist lives in one small, testable script |
| `status` | New read-only summary as JSON: DEFCON level, per-host heartbeat age, disk, certificate expiry, site up/down, and the client `profile` (see clusterwatch) | One call gives the console everything it needs for its home tab |
| sudoers | `/etc/sudoers.d/vh-view`: the viewer user may run only `weblog`, `attackcheck`, `dnscheck` and the status script, as root, with `NOPASSWD`. Nothing else, no `ALL` | The viewer scripts read root-only logs; the scripts still reject anything but numbers |
| WireGuard viewer peers | `[[wireguard.peers]]` gain `role = "admin"` (default) or `"viewer"`. 03-firewall admits viewer peers to host:22/tcp only: no ZNC, no logmon SSH, no ping, nothing forwarded to containers. sshd: `AllowUsers` admits the viewer user only from viewer-peer addresses | A leaked viewer config gets a read-only menu, not a network |
| clusterwatch profiles | `operator` (every tab, several clusters, as today) and `customer` (Web, Attacks, DNS, Status for one cluster). The customer profile is set by the server: the client takes it from `status` and doesn't let local config widen it. The server enforces the allowlist regardless | No client build or config file decides what a customer may see |
| Heartbeat over SSH | clusterwatch and the dead-man read the heartbeat over SSH (`status`, or `cat` on the operator side) instead of rsync, on every platform | Windows has an OpenSSH client but no rsync; one code path everywhere |
| Windows build | clusterwatch for `x86_64-pc-windows-*`, cross-compiled on crash (mingw-w64 or cargo-xwin) or built on a GitHub Actions Windows runner. A WireGuard button that only opens the installed WireGuard app (download link if it's missing): no tunnel management, no keys, no admin rights | The customer uses Windows; tunnel handling stays in the official app |
| Distribution | GitHub Releases: zip with the `.exe`, `SHA256SUMS`, and a short install note (WireGuard app, import the viewer tunnel, add the SSH key). Code signing is open (R10) | One public place, verifiable downloads |

Depends on R2 (where clusterwatch lives) and on 03-firewall / 09-viewers from M1.

**P2 acceptance:** on a Windows PC, the customer installs clusterwatch from a GitHub
release, imports their viewer tunnel and sees the customer profile for their cluster.
From that peer, every command outside the allowlist is refused and logged; host:22 is the
only thing that answers, which the lab tests prove; the operator profile is unchanged.

---

## M2 — v0.2: shared IPs, more sites, database, upload

### 2a. Forwards keyed by (ip, proto, port), not by role IP

Today every public role owns an address. Change the model so a role declares listeners
and any address can carry several roles:

```toml
[roles.ftp]
listen = [{ ip = "198.51.100.219", tcp = [21], tcp_range = "50000-50049" }]
```

`lib/config.py` rejects two roles on the same (ip, proto, port). This is the prerequisite
for everything else in M2: the reference /29 has no free address left (.217 gateway,
.218–.222 assigned, .223 broadcast).

### 2b. Single-IP mode

`[uplink] mode = "block" | "single"`. In single mode every listener uses `host_ip`.
Most old-hardware installs (one static IP, or a home line) need this.

- www 80/443, ns 53 (still restricted to the secondaries), WireGuard 51820/udp, sshd as now.
- honey: cannot own an address. Either disabled, or limited to ports no real role uses —
  preflight refuses a port collision. Its `TELESCOPE`/`HONEY-OUT` logic is unchanged.
- Out of scope for v0.2: hosts behind NAT/CGNAT (needs port forwarding docs or a relay).

### 2c. Multiple sites

`[site]` becomes `[[sites]]`: domain, canonical, web_root, headers, own access-log label.
- Caddy: one site block per entry. ns: one zone per entry (or `dns = false` when the
  domain's DNS is elsewhere).
- Logs: the access-log tag carries the site label so `weblog --site NAME` can filter and
  defcon can count per site.
- Ownership: each site's web_root is an Incus custom volume, so it can be shared with
  ftp (2e) and snapshotted separately.

### 2d. `db` role — PostgreSQL

Role name `db`, not `sql`: `sql` is the honeypot's lure DNS name.

- Debian 13 PostgreSQL 17 in its own container, `listen_addresses` = backnet IP only,
  no forward, no public address.
- `pg_hba.conf`: `scram-sha-256` only, one line per (client role, database); no `trust`.
- Firewall: the bridge `isolate` table currently drops all same-bridge traffic except
  → logmon:514. Add explicit `client_ip → db_ip:5432` accepts generated from the roles
  that declare `uses_db = true`. Everything else stays dropped and logged.
- Logs: `log_destination = syslog`, `log_connections`, `log_disconnections`,
  failed-auth to logmon. defcon rule `db-auth-fail` (burst threshold) and
  `db-unexpected-client` (a connection from an address not in the generated list).
- Backups: nightly `pg_dump -Fc` per database into a custom volume, N kept. Volume is
  excluded from container snapshots.
- MariaDB as an alternative engine (`engine = "mariadb"`) arrives with M3, when the
  first CMS needs it.

### 2e. `ftp` role — unFTP

- unFTP (Rust), FTPS **required** (explicit TLS on 21, `--ftps-required=all`), no plain FTP.
- Listener on a shared address (2a): 21/tcp + a fixed passive range. A conntrack FTP
  helper cannot read an encrypted control channel, so the passive range is forwarded
  explicitly; keep it small (default 50 ports).
- Storage: the site's custom volume, mounted read-write in ftp and **read-only in www**.
  Uploads can't change www's own files outside the web root.
- Users: unFTP JSON auth file with PBKDF2 hashes, one user per site, chrooted to that
  site's volume. Passwords via `*_file` secrets like everything else.
- Certificate: Caddy in www obtains `ftp.<domain>` (HTTP-01 works because ftp shares
  www's address). A host-side systemd path unit copies the renewed cert and key into
  the ftp container and reloads unFTP.
- Logs: unFTP's JSON log via journald → forward. defcon rule `ftp-brute`
  (failed logins per source IP per 10 min).
- In single-IP mode honey's FTP emulation must be off (port 21 collision).

**M2 acceptance:** lab in `block` mode and in `single` mode, each with two sites, db and
ftp enabled; tests add: FTPS upload appears on the site; plain-FTP login refused;
db reachable from an allowed client and dropped+logged from www; ftp brute and db
auth-fail fire their defcon rules.

---

## M3 — v0.3: CMS containers

Order: WordPress, then Drupal, then Joomla. All GPLv2+; vanityhost never redistributes
them. The phase downloads the upstream release at install time and verifies it against
the checksum the project publishes; mismatch aborts.

- Role names are generic (`cms`, with `app = "wordpress" | "drupal" | "joomla"`); project
  names appear only in docs and as the `app` value (trademark policies).
- One container per CMS site: PHP-FPM + a local Caddy (or FrankenPHP). www reverse-proxies
  to it over the backnet; the CMS container has no public listener.
- Database on `db` (MariaDB engine for WordPress and Joomla; PostgreSQL works for Drupal).
- Admin paths (`/wp-admin`, `/wp-login.php`, `/user/login`, `/administrator`) are
  answered only for requests from the WireGuard range; public requests get 404. WireGuard
  clients reach the site through www's backnet address (split-horizon or a hosts entry —
  decide).
- Core auto-updates on; file permissions: code read-only to PHP except uploads directory;
  `xmlrpc.php` blocked.
- defcon rules: `cms-login-brute`, `cms-admin-probe` (admin-path hits from public sources),
  `cms-xmlrpc`.

**M3 acceptance:** WordPress site installs unattended, public admin paths 404, admin
works over WireGuard, login brute fires.

---

## DEFCON doctrine (decided 2026-12-01, defcon 0.4.1)

- **DEFCON 1 — confirmed compromise.** Response: a full rebuild on a clean server, not a
  cleanup in place. Triggers: a successful SSH login from an untrusted address; any canary
  hit from an internal source (the backnet or WireGuard ranges); a container touching the
  public honeypot.
- **DEFCON 2 — investigate now.** Triggers: a container-sourced unicast block on the
  backnet (promote to DEFCON 1 after a few weeks with no false positives); honeypot or
  canary egress (a SYN out); a new account; log silence.

Planned, not built yet:

| Item | What |
|---|---|
| DEFCON 1 runbook | Written procedure for the rebuild: what to preserve for forensics, which keys and secrets to rotate, restore order, who is told |
| Off-box backups (production) | **Built 2026-12-03** (11-backup, vh-backup, restore.sh; [design/backup.md](design/backup.md)); production rollout: enable `[backup]`, set up the home puller and the B2 copy, prove a restore |
| AIDE | File-integrity monitoring on the host, covering the containers' rootfs. Only changes from signed repositories are legitimate; any new apt source or key is DEFCON 1. Baseline kept off the box; a missing report alerts; periodic verification from rescue media |
| Decoy credential files | Tempting fake credential files watched by auditd; any access is DEFCON 1 |
| defcon `expected_accounts` (queued 2026-12-03) | A list generated from the config (the backup pull user, the viewer user, the digest's pull user …): an account vanityhost itself creates is logged as expected (DEFCON 4) instead of paging `user-added` (DEFCON 2); any other new account still pages |

---

## Later — site migration tool

A script for moving an existing site onto a vanityhost install, following the production
migration plan: **scan** the old host (files, vhosts, redirects, TLS names), write a
**manifest**, **dry run** (what would be copied and configured), **execute**, **verify**
(every URL seen in the old access logs answers the same on the new host, plus the security
headers), then **cutover** (DNS), with the old host kept for rollback. Decided 2026-12-01;
after P1's manual cutover has shown the steps.

---

## Release track (parallel, before the repo goes public)

- **Name.** `vanityhost` is the working name; pick the public one before first release.
- **License.** **Decided 2026-12-10 (R3): Apache-2.0 OR MIT**, the whole repository (the Rust
  convention): `LICENSE-APACHE`, `LICENSE-MIT`, every `Cargo.toml` `license = "MIT OR
  Apache-2.0"`, an `SPDX-License-Identifier: MIT OR Apache-2.0` line in every script's header.
  Contributions are dual licensed the same way. Nothing here links GPL code.
- **Components into the repo:** defcon and clusterwatch move to `components/` (or stay
  separate repos as submodules — decide). Their configs lose production values the same
  way.
- **CI (GitHub Actions):** shellcheck, `python -m py_compile`, unit tests, golden-render
  test against a synthetic fixture config. check-private fails closed without
  `private.toml`, so CI runs it with a fixture `private.toml` of fake values.
- **Docs:** quickstart, the threat model (what the invariants defend against), the
  operations cheatsheet generalised from `cluster_docs`.
- **Final scrub:** run check-private over the entire history, then review the
  identifying text it can't catch, once more by hand.

---

## Decisions needed from the operator

| # | Question | Suggested default |
|---|---|---|
| R1 | Template engine: stdlib `string.Template` or Jinja2 | **decided 2026-11-30: stdlib** |
| R2 | defcon/clusterwatch: move into this repo or submodules | clusterwatch: **in `components/clusterwatch` (2026-12-02)**; defcon: move into `components/` too; with 0.4.1 defcon's built-in `trusted` list goes: trusted only from `defcon.toml` |
| R3 | License | **decided 2026-12-10: Apache-2.0 OR MIT** (the licensee chooses) |
| R4 | CMS admin access path for WireGuard clients: split-horizon DNS in ns, or hosts entries | split-horizon view in BIND for 10.20.0.0/24 |
| R5 | Default passive FTP range size | 50 ports |
| R6 | Do customer sites get their own Incus project (separate quotas/limits) | not in v0.2; revisit with M3 |
| R7 | Pilot site: static + form handler, or WordPress | open, decide with the customer |
| R8 | Off-box backup tool and target for customer installs | **decided 2026-12-03**: the host exports (age-sealed secrets), the operator's puller stores it in restic; the second copy (required for P1) an S3-compatible bucket with object lock, Backblaze B2 by default ([design/backup.md](design/backup.md) §9) |
| R9 | Pilot server: address block or single IP | open, check before ordering |
| R10 | Code signing for the Windows clusterwatch build (unsigned + `SHA256SUMS`, an OV certificate, or a signing service) | open; unsigned with checksums for the pilot, decide before wider distribution |
