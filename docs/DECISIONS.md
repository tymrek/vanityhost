# vanityhost — decisions

Last updated: 2026-12-12T19:05:00-05:00.

> **Append-only log.** Never edit or delete a past decision. To change or reverse a decision,
> append a new dated entry (ISO 8601 with time zone) that explicitly supersedes the old one by
> number. Where historical entries only recorded a date, the date alone is preserved (no times invented).

## Decisions (answers to the 2026-11-29 questions)

| # | Topic | Decision |
|---|-------|----------|
| 1 | defcon.toml keys | Not drift: production omits `dns_*` and `[expect_hosts]` and relies on defcon's built-in defaults (300/200; irc/www/ns/znc/honey = 15). **Write every key explicitly.** Production `honey_logins_per_ip_10m` is now 250. |
| 2 | Home SSH rule | A deliberate **break-glass** fallback, not temporary. Example defaults to `false`; `private.toml` and the lab use `true`. |
| 3 | BIND transfer/notify | Intentional, so separate settings stay. HE: AXFR from slave.dns.he.net 216.218.133.2, NOTIFY to ns1.he.net 216.218.130.2. |
| 4 | Container logging configs | `collect-remote.sh` now captures them; the snapshot was re-run. |
| 5 | Real-values config | Yes: git-ignored `private.toml`. |
| 6 | Extra NICs | Preflight lists extra NICs as **info**. It warns only if the configured `uplink.interface` is missing or down. |
| 7 | logmon heartbeat | No heartbeat unit on logmon, by design: crash's dead-man switch watches it via `defcon-heartbeat`. |
| 8 | Rendered defcon.toml | Header says "explicit values", not "built-in defaults". |
| 9 | Lab config | Generated: `private.toml` + `lab/lab.override.toml`. |
| 10 | Lab ranges | The lab's bridges live on crash, where 10.10.10/24 and 10.20.0/24 already route into the operator's tunnel to production. So the lab uses backnet 10.110.10.0/24, honeynet 10.110.20.0/24, WG 10.120.0.0/24, same last octets. Plus the routing guard; tests run inside the VM by default. |
| 11 | Lab break-glass | `admin.home_ip` = crash on the lab bridge = the /29 gateway (.217). |
| 12 | Preflight thresholds | Disk 10/20 GiB, RAM 1/2 GiB, timeout 5 s accepted. Clock: WARN > 5 s, FAIL > 60 s. |
| 13 | python3 | python3 >= 3.11 is a documented prerequisite, checked first in plain sh (hint, exit 2). |
| 14 | History | Squash into one root commit; backup branch `pre-squash-backup`; `main` and `v0.1` both point at the new root. Not pushed. |
| 15 | Generalise | Domain → `example.com`; user name → configurable `admin_user`; tunnel → `wg0` default; owner name → `AUTHORS`. Private defaults (10.10.10.0/24 …) stay. |
| 16 | Real-values file | Renamed to `private.toml` so the blocklisted name never appears in tracked files. |
| 17 | Commit identity | Keep the current git author/committer identity; check-private doesn't scan identity fields. |
| 18 | Publishing | `main` fast-forwarded to `v0.1` and pushed (no force). Backup branch gone; reflogs expired and gc'd, so only the squashed root and later commits remain locally. |
| 19 | Template engine (R1) | Python stdlib `string.Template`: `${name}` substitution only; anything conditional (roles off, optional blocks) lives in `lib/render.py`. No packages beyond python3 on the host. Decided 2026-11-30. |
| 20 | OpenCanary (2026-12-01) | Pinned to production's environment: opencanary **0.9.10**, production's full `pip freeze` (2026-12-01) as `roles/honey/constraints.txt`, a **Python 3.13** venv at `[honey].install_dir` (no fallback to another Python). After install the venv's freeze must match the file exactly (missing, extra or different-version packages fail the role). Upgrades: test a new freeze in the lab, then replace the file. Settings `[honey].version`, `[honey].constraints`. |
| 21 | Caddy (2026-12-01) | Production runs Debian's `caddy` 2.6.2-12+deb13u1 (trixie/main + trixie-security, stock modules, no xcaddy). Install Debian's package, **not pinned** to a revision: it follows trixie-security via unattended-upgrades, like production. Post-install check: `caddy version` must start with `2.6.`, else the role fails (catches a third-party repo or a manual binary). |
| 22 | Internal canary (2026-12-01, planned; corrected the same day) | **Mandatory, not optional.** A `canary` role, always installed: `config.py` check fails if it's disabled, like logmon. No `honey.mode` setting (dropped). The public honeypot (`honey`) stays an independent on/off role. The canary: a container on the backnet (example address .230) running OpenCanary with tempting fake services (SSH, SMB, MySQL, an HTTP admin page). In the `bridge isolate` table any backnet or WireGuard source may reach the canary; the canary may reach only logmon:514. The minimal render variant becomes **logmon + canary**, and the role-off render tests must show that the canary can't be removed. Lab test: from www, probe the canary → the hit is logged with www's real source address; probe a non-existent backnet address → FWD-DROP; the canary reaches nothing but logmon. Once it passes in the lab: a production fix set in `~/cluster_docs/fixes/`, not applied. |
| 23 | defcon 0.4.1 | Superseded in its levels by the DEFCON doctrine (30). Also in 0.4.1: the built-in `trusted` list is removed (see R2; it held a real address): `trusted`, `internal` (backnet, honeynet, WireGuard) and `containers` (backnet, honeynet) come only from `defcon.toml`, rendered by vanityhost. |
| 24 | Site migration (later) | A site-migration script following the production migration plan: scan, manifest, dry run, execute, verify (the URLs seen in the access logs, plus the security headers), then cutover. |
| 25 | Container LLMNR/mDNS (2026-12-01) | The Debian 13 image runs systemd-resolved with LLMNR, so containers probe each other on 5355 and `bridge isolate` logged every probe as FWD-DROP (lab: 144 lines a minute). Every container's baseline gets `/etc/systemd/resolved.conf.d/vanityhost.conf` (`LLMNR=no`, `MulticastDNS=no`), installed by `phases/ct.sh`. 07 lab test: no FWD-DROP with DPT=5355 over 5 minutes. |
| 26 | Isolation: link noise (2026-12-01) | In `bridge isolate`, `meta pkttype { broadcast, multicast } drop` silently, before the FWD-DROP log rule (IGMP, IPv6 RS/MLD, DHCP broadcasts were logged). IPv6 stays on. ARP and IPv6 neighbour discovery are accepted earlier in the chain, so container-to-logmon traffic is unaffected. 07 lab test: no multicast/broadcast FWD-DROP over 5 minutes, and a unicast block (www -> ns tcp/22) is still logged. |
| 27 | ZNC config (2026-12-01) | `znc.conf` comes from `[secrets].znc_config_file`: pushed 0600 znc:znc, never printed. ZNC rewrites its own copy, so the phase installs it again only when the secret changes (sha256 recorded in the state dir); edits made inside ZNC last until then. |
| 28 | Caddy security headers on errors (2026-12-01) | The headers and `-Server` live in a `(security_headers)` snippet imported by the site and by `handle_errors`: Caddy's own 404s carried no HSTS and a `Server` header (production too: same Caddyfile and version). 07 lab test: a 404 carries HSTS and no Server header. |
| 29 | Production fix set order (2026-12-01, planned, not applied) | One set in `~/cluster_docs/fixes/`, written once the canary passes in the lab: (1) the containers' resolved drop-in (25), (2) the isolation link-noise drop (26), (3) the Caddy snippet (28), (4) the internal canary (22), (5) defcon 0.4.1 (23) last, so the noise is gone before `internal-blocked` from a container pages DEFCON 2. |
| 30 | DEFCON doctrine (2026-12-01, defcon 0.4.1) | **DEFCON 1 = confirmed compromise; the response is a full rebuild on a clean server** (not cleanup in place). Triggers: a successful SSH login from an untrusted address; **any canary hit from an internal source** (backnet or WireGuard ranges); **a container touching the public honeypot** (`honey-internal`, raised from 2 on 2026-12-01). **DEFCON 2 = investigate now.** Triggers: a container-sourced unicast block on the backnet (`internal-blocked`; promote to DEFCON 1 after a few weeks with no false positives); honeypot or canary egress (a SYN out: HONEY-OUT / CANARY-OUT); a new account; log silence (a host or logmon gone quiet). |
| 31 | Planned, not built (2026-12-01) | (a) A written **DEFCON 1 runbook** (rebuild on a clean server: what to preserve for forensics, which keys and secrets to rotate, the restore order). (b) **Off-box backups** for production. (c) **AIDE** file-integrity monitoring on the host, covering the containers' rootfs; only changes from signed repositories count as legitimate; **any new apt source or key is DEFCON 1**; the baseline is kept off the box; a missing report alerts; periodic verification from rescue media. (d) **Decoy credential files** watched by auditd: any access is DEFCON 1. |
| 32 | Canary security updates (2026-12-01) | The canary has no egress and its apt timers are masked, so nothing updates it on its own. **Monthly:** `sudo phases/07-roles.sh -c CONFIG refresh-canary` (a dynamic address with OpenCanary stopped, `apt-get full-upgrade`, back to its address, then the canary role as in apply: venv = constraints, files, services, listening). A plain re-run of apply only repairs drift; it doesn't upgrade. |
| 33 | Secrets in tool output (2026-12-01) | `tools/golden-diff.py` masks secret values in all output (honeycreds, passwords and password hashes, WireGuard keys, ZNC Hash/Salt, tokens, webhooks, ntfy topics); `tools/test-golden-diff-mask.py` checks it (unit cases + an end-to-end run with fake secrets). Production's honeycreds were exposed in a session before this: `~/cluster_docs/fixes/2026-12-01-rotate-honeycreds/` (written, lab-tested, not applied). defcon builds go through `tools/build-defcon.sh` (from a clean commit of `~/Rust/defcon`, now a local git repo with the 0.1.0-0.4.1 history; it writes `[defcon].binary_sha256` into private.toml itself and regenerates lab.toml). |


---

## Decisions recorded in round notes (34–49)

Extracted from `docs/HISTORY.md` (the round-by-round notes) and `CLAUDE.md`. Dates are preserved exactly as recorded in the source (no times invented).

### 34 — VirtualBox lab VM on crash (2026-11-30)
- **Decision:** Run the lab in a VirtualBox VM on crash (`lab/vbox-lab.sh`, host-only `198.51.100.216/29`) rather than Incus directly on the workstation.
- **Rationale:** Works on Ubuntu 23.10, so M1 is not blocked by the M0 24.04 workstation upgrade. Incus still runs inside the lab VM and on target hosts.
- **Alternatives rejected:** Waiting for M0 (Ubuntu 24.04) to run Incus directly on crash.

### 35 — WireGuard confirm only over the tunnel (2026-12-01)
- **Decision:** `04-wireguard confirm` refuses unless the SSH session's source is inside `[wireguard].address`, and hands `wg0` over to `wg-quick@wg0` via a transient PID-1 unit (`vanityhost-wg-handover`).
- **Rationale:** Proves the tunnel actually passes admin SSH before persisting `/etc/wireguard/wg0.conf`, and prevents a session drop during handover from leaving the tunnel half-configured.
- **Alternatives rejected:** Confirming over plain uplink SSH or restarting `wg0` synchronously inside the SSH session.

### 36 — Stale honeypot replies dropped unlogged (2026-12-01)
- **Decision:** Drop `iifname "honeynet" tcp flags & (syn|ack) != syn` silently before the `HONEY-OUT` log rule.
- **Rationale:** Stale replies after connection teardown were falsely paging `honeypot-egress`.
- **Alternatives rejected:** Logging all non-SYN outbound packets from `honeynet`.

### 37 — logmon rsyslog listener without `address=` (2026-12-01)
- **Decision:** Bind `imtcp` on every interface inside `logmon` (which only has `eth0` and `lo`) rather than a specific `address=`, while keeping the `network-online.target` drop-in as belt and braces.
- **Rationale:** At boot rsyslog started before `eth0` had its address and silently ran without a listener; binding wildcard survives boot ordering even without the drop-in.
- **Alternatives rejected:** Relying solely on `address=<backnet_ip>` + `network-online.target`.

### 38 — Linux-only decoy profiles (2026-12-03)
- **Decision:** Replace the `windows-sql` decoy profile (MSSQL, RDP, IIS, Microsoft FTP) with `db-server` (Debian OpenSSH, MariaDB, Apache, vsFTPd); `test-new-config.py` fails any Windows-only service or banner in the pool or drawn configs.
- **Rationale:** A Windows banner on a Linux TCP stack is an easy fingerprint giveaway.
- **Alternatives rejected:** Keeping Windows service profiles in the randomisation pool.

### 39 — Tests never pass by not looking (2026-12-03)
- **Decision:** Any test that runs zero checks or fewer than expected is a FAIL; every loop over checks has an expected-count assertion; swallowed errors fail; absence checks must prove the looking happened (sentinel, positive control, `remote_absent`).
- **Rationale:** Earlier tests silently passed on failed scans, empty port lists, unreadable files, and skipped checks.
- **Alternatives rejected:** Best-effort checks that treat empty output or command errors as "clean".

### 40 — Off-box backup design and follow-up pins (2026-12-03)
- **Decision:** Host exports via `11-backup` (`vh-backup-export`, `age`-sealed secrets, atomic `mv -T --exchange`), reading containers live rather than from temporary Incus snapshots (`docs/design/backup.md` §11.1); workstation puller (`vh-backup`) stores in pinned `restic 0.19.1` with B2 object-lock second copy (`require_copy = true` for P1); `age-plugin-yubikey` pinned to `0.5.1` (newest release ≥ 14 days old, crate checksum pinned; re-evaluate `0.6.x` after `2026-12-17`); lab case 8 (DEFCON 1 rebuild) stays manual and must be run once before P1.
- **Rationale:** Local Incus snapshots on the same disk are not off-box backups; 14-day pin rule avoids fresh-release supply-chain risk.
- **Alternatives rejected:** Temporary Incus snapshots per backup export; unpinned upstream `age` / `age-plugin-yubikey` binaries (lab `age` switched to Debian's apt-verified package).

### 41 — Container updates policy (`12-updates`) (2026-12-04)
- **Decision:** Security-only `unattended-upgrades` driven from the host (`vh-ct-update`) in `www`/`ns`/`znc`/`logmon` (`logmon` last); every container's own apt timers masked; `canary`/`honey` counted from the host and never updated in place; never auto-reboot; `APT::Update::Error-Mode=any` (added 2026-12-10) so fetch failures are never treated as success.
- **Rationale:** Keeps decoys isolated with zero egress while ensuring regular containers receive security patches in a controlled, observable order.
- **Alternatives rejected:** Letting containers run independent unattended-upgrades timers or giving decoys egress.

### 42 — Pre-go-live file integrity (`14-integrity`, SR-05) (2026-12-04)
- **Decision:** Host-only `auditd` covering container rootfs writes, locked with `-e 2` as `14-integrity`'s last step (rule changes require a planned reboot), plus nightly `AIDE` at 04:30 with idle I/O where dpkg-verified changes are accepted and others alert DEFCON 2; phases log change windows (`vh-phase`).
- **Rationale:** Lab proved writes inside containers generate host audit records that reach `logmon` and page; `-e 2` prevents tampering with audit rules at runtime.
- **Alternatives rejected:** Per-container `auditd` daemons or unlocked runtime audit rules.

### 43 — Repository license: Apache-2.0 OR MIT (R3) (2026-12-10)
- **Decision:** Dual-license the whole repository under `Apache-2.0 OR MIT` (`LICENSE-APACHE`, `LICENSE-MIT`, Cargo `license`, `SPDX-License-Identifier: MIT OR Apache-2.0` on scripts; `templates/` exempted because installed files are golden-diffed). No GPL code linked or vendored.
- **Rationale:** Standard Rust ecosystem convention; permits downstream reuse without copyleft conflicts.
- **Alternatives rejected:** Copyleft licenses (GPL) or unlicensed repository.

### 44 — Role framework policies and per-address uplink-only SNAT (2026-12-10)
- **Decision:**
  - `network.egress.mode` defaults to `"none"` (default-deny); `"internet"` requires a written reason and keeps `deny_private = true`.
  - Private bridges never NAT (`ipv4.nat = false`, `roles.py` refuses `nat = true`). Containers with internet egress get a single per-address uplink-only SNAT rule next to `BOT-OUT`; `logmon`, `backnet`, and private bridges are never translated.
  - Every `[[defcon_rules]]` entry requires `samples`, replayed through `defcon` in `security-gate` with forged variants (including sibling-container forgery).
  - Every non-decoy role declares a backup; secrets default to `0600` owned by the role's service account (world-readable refused).
  - Security updates for role containers flow through `12-updates` (`apt_proxy` or backnet), so `apt = "auto"` needs no role egress (revising earlier role-template Decision #1).
- **Rationale:** Prevents accidental NAT/egress widening and ensures every role alert rule is empirically bound to its real sender.
- **Alternatives rejected:** Bridge-wide masquerade on private bridges; permissive default egress; untested regex rules.

### 45 — Canary HTTP skin `nasLogin` (2026-12-10)
- **Decision:** Require `nasLogin` for OpenCanary's HTTP skin across example, profiles, and lab; `lib/config.py check` refuses other skins.
- **Rationale:** OpenCanary `0.9.10`'s `basicLogin` skin lacks `redirect.html`, causing every `GET /` on the canary to return HTTP 500.
- **Alternatives rejected:** Leaving `basicLogin` selectable.

### 46 — `install.sh` runs `10-selftest` last (2026-12-10)
- **Decision:** Run `10-selftest` after `14-integrity` without renumbering `10-selftest`.
- **Rationale:** `10-selftest` then validates the entire install (including `11-backup` through `14-integrity`), while avoiding churn to state files, docs, and production fix sets.
- **Alternatives rejected:** Renumbering `10-selftest` to `15-selftest`.

### 47 — Security first, in documented layers; container hardening & anti-spoofing (2026-12-11)
- **Decision:**
  - "Lean towards security. Even if it means more complexity, I want anyone trying to break in thinking this is absolutely labyrinthine, with golden documentation of exactly how." Every layer is tested and documented.
  - Manifest role containers run no `systemd-resolved` (static `/etc/resolv.conf`; zero `nameserver` lines when `allow_dns_host = false`).
  - `NoNewPrivileges` drop-ins applied for `caddy`, `named`, and `rsyslog` in containers.
  - Anti-spoofing on every container NIC: Incus MAC and IPv4 filtering; IPv6 dropped by `bridge isolate`'s first rule rather than Incus `ipv6_filtering` (which requires `br_netfilter` and would pull bridged traffic into `inet` chains).
  - Pair policy amended: topology isolation alone only when both sides share the same trust level; **mTLS on top** when one side handles untrusted input or faces the internet.
  - `tarssh` pinned at `v0.7.6-vh.1` (`tools/build-tarssh.sh`, reproducible; superseded locally on `tymrek/tarssh` by `v0.7.6-vh.2` on 2026-12-11 to fix `--version`, pending re-pin).
- **Rationale:** Eliminates link-local/stub-resolver noise, stops L2/L3 spoofing between containers, and enforces cryptographic identity across trust boundaries.
- **Alternatives rejected:** Incus `ipv6_filtering` (requires `br_netfilter`); topology-only trust between untrusted-input fetchers and core bots.

---

## Decisions (2026-12-12)

### 48 — Core finish line (2026-12-12T18:06-05:00; amended 2026-12-12T18:11-05:00)
- **Decision:** The finish line is the *core*: M1 acceptance on `v0.1` from `clean` (plus idempotency second run) with core work merged, **including the `tarpit` role** (added 2026-12-12T18:11-05:00).
- **Rationale:** Focuses effort on shipping a verified, maintainable core host before expanding into optional application roles.
- **Alternatives rejected:** Holding M1 core acceptance for all optional roles (`ircbot`, `panel`) simultaneously.

### 49 — Park `ircbot` (rustybot) until core is done (2026-12-12T18:11-05:00)
- **Decision:** Park `ircbot` / `rustybot` until core M1 acceptance is complete (tracked in `.prompts/parking-lot.md`).
- **Rationale:** Keeps core scope tight and avoids blocking core acceptance on bot-specific mTLS and lab work. *(Note on repo state: `code/ircbot-merge` `dd73443` was already merged into `v0.1` in round 11 `ecc0306`; the unmerged/not-lab-tested follow-up is `neon/ircbot-mtls` + `vh-role-ca` currently on `neon/integration`.)*
- **Alternatives rejected:** Completing `ircbot` mTLS lab wiring as part of core step 1.

### 50 — Park `panel` (`code/panel`) until core is done (2026-12-12T18:12-05:00)
- **Decision:** Park the `panel` role (`code/panel`, `neon/panel`) until core M1 acceptance is complete (tracked in `.prompts/parking-lot.md`).
- **Rationale:** A new request-handling service adds attack surface, and core alerting already works via `defcon` (Discord + ntfy).
- **Alternatives rejected:** Including `panel` in the core M1 finish line (superseding the 2026-12-12T18:11-05:00 draft that briefly included `panel`).

---

## Roadmap decisions (R1–R10, verbatim from `docs/ROADMAP.md`)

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

---

## Decisions (2026-12-12, core step 1 part 2)

### 51 — `defcon 0.8.6` version numbering (skipping `0.8.4` and `0.8.5`) (2026-12-12T20:12:00-05:00)
- **Decision:** Release the core SYN-only `FWD-DROP` + `serde 1.0.230` + clippy build of `defcon` on `neon/core-1` as **`0.8.6`** (explicitly documenting in `CHANGELOG.md` that `0.8.4` and `0.8.5` are parked builds on `neon/integration` not contained in `0.8.6`).
- **Rationale:** `0.8.4` (`code/panel`) and `0.8.5` (`neon/defcon-syn` / `neon/integration`, including `ircbot` mTLS refusal rules) already exist on parked branches. Using a fresh version number keeps every `defcon-<version>` binary and its SHA-256 pin unambiguous.
- **Alternatives rejected:** Reusing `0.8.4` or `0.8.5` for a different core-only build, which would create two distinct binaries under the same version string and break the SHA-256 pin trail.

### 52 — Core-only split on `neon/core-1` (parked code kept off core) (2026-12-12T20:12:00-05:00)
- **Decision:** Port only core changes from `v0.1..neon/integration` onto `neon/core-1` (`defcon` SYN-only `FWD-DROP` split + `serde 1.0.230` + clippy + `internal_stale_per_ip_5m`, `65-roles` strict `resolv.conf` check + TCP+UDP `:53`, YaLt `v0.2.0` handover, and core-only docs truth hunks). Keep all of the following out of `neon/core-1` and frozen on `neon/integration` (`fb6ea69`):
  - `code/panel` (12 commits, `defcon 0.8.4`, `roles/panel`, `components/panel`, `tools/panel-ca`) — parked per Decision 50;
  - `neon/ircbot-mtls` (`ircbot` mTLS code, `f389967` `ircbot-fetch-mtls-refused*` rules & `roles/ircbot/manifest.toml` hunks, `52d695b` `docs/design/ircbot.md` and `role-developer-guide.md` mTLS hunks) — parked per Decision 49;
  - Role CA (`vh-role-ca`, `lib/ca.sh`, `vh-role-ca-renew.{service,timer}`, non-resolver hunks of `fb6ea69`) — parked and gated behind Claude's independent review findings 1–5 (`.prompts/reports/claude-2026-12-12-role-ca-review.md`, `.prompts/parking-lot.md`);
  - `08724d9` (`ports.wireguard` `peers_key` and `ports.backnet`) — unused by any core role (only parked `roles/panel` uses it);
  - `167bbf2` `docs/STATUS.md` hunk — dropped on `neon/core-1` because `STATUS.md` is split on `neon/status-split` (YaLt `v0.2.0` handover supersedes `R2`/`R10`'s `components/clusterwatch` location on `neon/core-1`).
- **Rationale:** Preserves a minimal, auditable, lab-verified core branch without dragging parked attack surface or unverified role-CA code toward `v0.1`.
- **Alternatives rejected:** Merging `neon/integration` wholesale into `v0.1`; porting `08724d9` speculatively without a core consumer.

### 53 — STATUS split accepted and merged into `v0.1` (2026-12-12T20:20-05:00; merge approved 2026-12-12T20:31-05:00)
- **Decision:** Accept the `docs/STATUS.md` → `STATUS.md` / `DECISIONS.md` / `HISTORY.md` split (`neon/status-split`) and merge it into local `v0.1` (`79a7503`).
- **Rationale:** Keeps session handoff concise (≤ 150 lines) with an append-only decision log and verbatim archive.
- **Alternatives rejected:** Keeping the 1,100+ line monolithic `STATUS.md`.

### 54 — `ircbot` stays dormant in `v0.1` until core is done (2026-12-12T20:20-05:00)
- **Decision:** Keep `roles/ircbot` / `components/ircbot` in `v0.1` dormant (verified off by default unless `config.toml` explicitly sets `[roles.ircbot].enabled = true`; `lib/mroles.py:41–42`). No further `ircbot` work until core is done (reaffirms Decision 49).
- **Rationale:** Zero runtime footprint when disabled; avoids churn of removing already-merged Round 11 code while keeping core focused.
- **Alternatives rejected:** Stripping `ircbot` out of `v0.1` now; continuing `ircbot` mTLS work before core finishes.

### 55 — Log transport, Option C: dated `v0.1` exception superseding Decision 47 for log transport only (2026-12-12T20:28-05:00)
- **Decision:** Supersede Decision 47's "mTLS on top when one side faces the internet" rule **for log transport only**, for `v0.1`. Container → `logmon` syslog forwarding (`50-forward.conf`) stays plaintext TCP, trusted by anti-spoofed source IP (`srchost.json`).
- **Rationale:** mTLS does not stop a compromised `www` from lying as itself (it holds its own client cert); what mTLS adds is a second cryptographic layer if L2/L3 anti-spoofing fails. Putting mTLS in core now would require shipping a host CA that is not ready (`vh-role-ca` independent review Finding 1, `.prompts/reports/claude-2026-12-12-role-ca-review.md`).
- **Alternatives rejected:** Option A (permanent exception for log transport) and Option B (implement log-transport mTLS now, blocking core).
- **Condition:** This exception holds **only while the anti-spoofing checks toward `logmon` pass** on every enabled container NIC (forged IPv4, IPv6, and MAC dropped; no line forged as another host appears under that host's directory on `logmon`). Any failure revokes the exception and pulls mTLS into core.
- **Follow-up:** mTLS for log transport is tracked for `v0.2` behind the Role CA gate (`.prompts/parking-lot.md`, `2026-12-12T20:28-05:00`).

### 56 — In-depth independent `logmon` security review is the closing task before `v0.1` push (2026-12-12T20:30-05:00)
- **Decision:** Require an in-depth independent security review of `logmon` and its policies ("keeping `logmon` secure above all else") as the **closing task after core M1 acceptance and before `v0.1` is pushed**.
- **Rationale:** `logmon` sees, judges, and alerts on every host and container; if `logmon` falls, detection is blind. Scope is recorded in `.prompts/parking-lot.md` (`2026-12-12T20:28-05:00`: rsyslog receive/`srchost.json`, honey quarantine, `defcon` rules/bindings, size/rate/disk caps, sandbox, egress, heartbeat/deadman, attacker-from-`www`/`ns`/`honey` impact, and `logmon` update/backup/restore paths).
- **Alternatives rejected:** Pushing `v0.1` immediately after M1 acceptance without a dedicated independent `logmon` audit.

### 57 — `defcon 0.8.7` for source-bound `tarssh` handling and `tarpit.service` watch (2026-12-12T21:13:00-05:00)
- **Decision:** Bump `components/defcon` to **`0.8.7`** on `neon/tarpit` to add `"tarssh"` to `HANDLED_PROGRAMS` / `SERVICE_PROGRAMS` (DEFCON 5 `tarpit-activity`, forged senders → DEFCON 2 `log-forgery`) and add `("tarpit.service", 3)` to `UNITS_WATCHED`.
- **Rationale:** Without `"tarssh"` in `HANDLED_PROGRAMS`, enabling `roles/tarpit` causes `defcon`'s rename guard (`unknown-log-program`, DEFCON 3) to fire on legitimate tarpit events. Using fresh version `0.8.7` preserves the unambiguous SHA-256 pin trail established in Decision 51.
- **Alternatives rejected:** Adding `"tarssh"` to `ignore_programs` (loses source-binding forgery detection from other containers); reusing `0.8.6`.

### 58 — Core step 1 (`neon/core-1` + `neon/tarpit`) merged into local `v0.1` (2026-12-12T23:18:00-05:00; merged 2026-12-12T23:19:25-05:00)
- **Decision:** Merge `neon/tarpit` (`f1439db`, which includes `neon/core-1` `0d80190`) into local `v0.1` (`79a7503` → `1ba8903`, `--no-ff`, hooks enabled) following operator acceptance of `.prompts/reports/neon-2026-12-12-core-3.md` and explicit operator go-ahead (`2026-12-12T23:18-05:00`). Nothing pushed; `main` untouched.
- **What went in:** Core step 1 — rsyslog resume backoff (`2 s` / max `30 s`), `defcon 0.8.7` (SYN-only `FWD-DROP` split + source-bound `tarssh` + `tarpit.service` watch), strict `65-roles` resolver check, YaLt `v0.2.0` handover, `tools/new-config` `--avoid` `node_id` fix + `--seed` (0/1,000 failures), per-container L2/L3 anti-spoofing and syslog source-IP proofs (`test-antispoof.sh` 52/52, redteam `F1b`), and the hardened `roles/tarpit` decoy role (`tarssh v0.7.6-vh.1` Landlock/seccomp, `ForwardToSyslog=no` + `imjournal` rate limiting, isolated decoy provisioning, firewall rotation idempotency, flood-test verified).
- **Tree-identity proof:** `git diff --stat f1439db v0.1` is empty (byte-identical to the tree that passed M1 acceptance from `clean`, `roles/tarpit/tests/lab.sh`, red-team, and the tarpit flood test); `check-private` clean across all 30 commits in `79a7503..1ba8903`; offline smoke suite re-run green on `v0.1`.
- **Alternatives rejected:** Cherry-picking onto `v0.1` (would break tree identity with the lab-verified commit and require a redundant full M1 lab re-run).

---

## Decisions (2026-12-13)

### 59 — `NoNewPrivileges` in containers: Option B (2026-12-13T01:04-05:00)
- **Decision:** Adopt **Option B**: install a global `/etc/systemd/system/service.d/zzzz-nnp.conf` (`NoNewPrivileges=yes`) in every container with a fail-closed empty-allowlist proof check in `tests/passive/30-containers.sh`, plus restore `PrivateNetwork=yes` per unit on `vh-tarpit-spool.service`.
- **Evidence:** `.prompts/reports/neon-2026-12-13-nnp.md` (`neon/nnp-options` `1a6b531`: M1 **ACCEPTED 6/6**, passive `172/0/3`, red-team `36/0/1`, idempotent, 0 failed services, 100% of running services at `NoNewPrivs=1` with empty allowlist).
- **Alternatives rejected:**
  - **Option A** (per-unit drop-ins): leaves base daemons at `NoNewPrivs=0` and carries high 3-place maintenance per new service.
  - **Option C alone** (masking `/etc/systemd/system-generators/lxc`): leaves 7 unit types (`opencanary`, `smbd`, `ssh`, `dbus`, `systemd-udevd`, `unattended-upgrades`, `console-getty`) at `NoNewPrivs=0`.
  - **Option D** (no change): leaves internet-facing `honey`'s `opencanary.service` (`nobody`) at `NoNewPrivs=0` alongside 13 root-setuid binaries.
  - **Hybrid B+C**: adds ~100 boot-time `udevadm trigger` permission-denied journal lines per container and future Debian/Incus upgrade risk.

### 60 — Repository visibility and pull-request policy (2026-12-13T01:04-05:00)
- **Decision:** Record that the repository has been **public** since the license decision (`R3`, `2026-12-10`). Pull requests are not accepted `"until we are into creating containers"` (operator's exact words): issues are welcome, and pull requests are closed without review for now. Documented identically in `CONTRIBUTING.md`.
- **Rationale:** Keeps the core stabilization track focused without external PR review overhead before container-creation work opens up.

### 61 — Recovery proofs (step 4) wait for operator's YubiKey (2026-12-13T01:04-05:00)
- **Decision:** Core step 4 (hardware recovery proofs, including YubiKey/paper-key restores and `age-plugin-yubikey` re-evaluation after `2026-12-17`) waits for the operator's YubiKey, which is currently in the mail.
- **Rationale:** Hardware restore proofs cannot be honestly verified without the physical YubiKey.

### 62 — Amends Decision 56: independent `logmon` review gates `v0.1` release, not push (2026-12-13T01:05-05:00)
- **Decision:** Supersedes Decision 56 in part: the in-depth independent `logmon` security review is now the closing task before the **`v0.1` release** (tag and announcement), rather than before pushing `v0.1` to the public remote. Operator pushed `v0.1` (`7434ab9`) to `origin/v0.1`.
- **Rationale:** The repository has already been public since `2026-12-10` (and pushed `2026-12-11`), the merged tree (`7434ab9`) is lab-verified, and `.githooks/pre-push` enforces `check-private`; holding back the push hides little while delaying publication of verified fixes.
- **Accepted risk:** `logmon`'s configuration is visible on the public remote prior to its dedicated independent security review.
- **Alternatives rejected:** Holding the `v0.1` push until after the closing `logmon` review.

---

## Decisions (2026-12-16)

### 63 — neon's 2026-12-13 review accepted as the pre-merge fix list (2026-12-16T20:30-05:00)
- **Decision:** neon's 2026-12-13 review is accepted as the pre-merge fix list. Findings 1, 3, 4 and 6 are fixed on `code/core-2-fixes` before `neon/core-2` merges into `v0.1`. Finding 2 goes into step 3 (AIDE installer side). Findings 5, 7 and 8 go into the next defcon maintenance bump (0.8.9). The docs audit goes into a pre-release docs sweep. The honeypot fingerprint report is parked.
- **Exposure:** Findings 1 and 4 are in the already-public `v0.1` (`7434ab9`); production does not run either script (operator check, 2026-12-16T20:28-05:00: no `/usr/local/sbin/vh-backup-*` and no backup timer on production). Whether to publish an advisory for the public `v0.1` is an open operator question.
- **Sources:** `.prompts/reports/neon-2026-12-13-2205-bugreport.md`, `neon-docs-2026-12-13-2217-report.md`, `neon-GPL-2026-12-13-2238-report.md`, `neon-honey-2026-12-14-2052-report.md`. These stay **local and untracked** (operator, 2026-12-16): the repository is public, and the bug report and honeypot report carry exploit and fingerprinting detail for code that is public and, until this fix lands, unfixed.
- **Alternatives rejected:** Committing the four reports to the public repository (the task as first written); fixing all eight findings in one branch (mixes the Rust defcon release and the AIDE step into a pre-merge security fix).

### 64 — Deviation 4 of the core-2 fixes accepted: the restore `no_links` guard stays in `7817436` (2026-12-16T21:20-05:00)
- **Decision:** the `phases/restore.sh` `no_links` guard (sealed parts no longer follow symlinks when restored into containers), reported as deviation 4 in `.prompts/reports/code-2026-12-16-core2-fixes.md`, is accepted as part of the finding 1 fix and stays in `7817436` (operator review, 2026-12-16T21:20-05:00).
- **Rationale:** it is the same trust boundary as finding 1 (container-controlled backup content handled by host-root tools); splitting it out would leave restore exploitable on its own. The "stop and report a HIGH outside scope" rule exists so scope doesn't grow unseen; the change was reported, so the rule did its job.
- **Alternatives rejected:** a separate commit or finding for the guard (restore would stay exploitable between the two).
- **Still open (no operator answer yet):** an advisory or CHANGELOG security note for the public `v0.1`; the preseed provenance wording; `pip-audit` on crash for the security gate.

### 65 — A GitHub security advisory for the public `v0.1` once the core-2 fixes are pushed (2026-12-16T21:22-05:00)
- **Decision (operator, 2026-12-16T21:22-05:00):** once `code/core-2-fixes` is pushed, publish a short GitHub security advisory for the public `v0.1` (`7434ab9`, findings 1 and 4 of neon's 2026-12-13 review: the host-root backup tools trusted tar streams and names from containers), together with the CHANGELOG `### Security` entries already written. The draft lives untracked in `.prompts/reports/`. **Publishing needs a separate operator go-ahead**; nothing is published by this decision.
- **Rationale:** the repository is public and anyone who ran `v0.1`'s backup (11-backup) is exposed to a root-level file write from a compromised container; production does not run it (Decision 63).
- **Alternatives rejected:** a CHANGELOG note only (easy to miss for anyone running the tagged `v0.1`); no notice.
- Also confirmed at 2026-12-16T21:28-05:00: deviation 4 (Decision 64).

### 66 — Rewrite the lab preseed from Debian's sources only, in the pre-release docs sweep (2026-12-16T21:28-05:00)
- **Decision (operator, 2026-12-16T21:28-05:00):** `lab/vbox/debian13-preseed.cfg` is rewritten independently from Debian's `example-preseed.txt` and the installer documentation, so that no line copied from VirtualBox's GPLv3 template (`debian_preseed.cfg`) remains (R3: no GPL code in the repository). VirtualBox's `--script-template` placeholder tokens are used only as its interface. **Timing:** the pre-release docs sweep, not the core-2 fixes, unless the lab's VirtualBox install fails on the current file.
- **Context:** 26 of the file's 44 directive lines are textually identical to VirtualBox 7.0's template (measured 2026-12-16); the 2026-12-16 header reword (`22ddf9f`) kept a provenance note rather than hiding it.
- **Alternatives rejected:** keeping the file with the provenance note (leaves possibly GPL-derived lines in an MIT/Apache repository); dropping the attribution without rewriting (misstates the file's origin).

### 67 — `private.toml` pins defcon 0.8.8 to match core-2; agents never edit `private.toml` without asking (2026-12-16T22:36-05:00)
- **Decision:** the git-ignored `private.toml` pins defcon 0.8.8 (`binary_sha256 = "c00b0bf…"`, the core-2 build), matching what core-2 had put only into the generated `lab/lab.toml`. The previous 0.8.7 pin is kept there as a comment. Claude made this edit during the 2026-12-16 lab run (`lab/mkconfig.py` had reverted `lab/lab.toml` to 0.8.7 and 08-defcon refused the binary); accepted after the fact by the chat review, **pending the operator**, and reported to him.
- **Rule going forward:** no agent edits `private.toml` without asking the operator first: it is the operator's real-values file.
- **Alternatives rejected:** leaving the drift (every `mkconfig.py` run, e.g. `lab/test-backup.sh`, breaks the lab's 08-defcon); editing `lab/lab.toml` only (the drift that caused it).

## Decisions (2026-12-17)

### 68 — The anti-spoofing flake is not attributed to `code/core-2-fixes` (2026-12-17T00:45-05:00)
- **Decision (operator):** the two anti-spoofing failures of 2026-12-16 (install A, tarpit config: 61/62 and 58/62) are not attributed to `code/core-2-fixes`.
- **Evidence** (`.prompts/reports/code-2026-12-16-core2-lab.md`, § Finish): install A ran the same product code as installs B, D and E (`git diff 884bbfc 54a69a0` touches only docs and test scripts), and those passed 12 of 12, including D, which repeated A's prior red-team history. With 2 failures in 21 runs, the chance that both fall in the branch group of 15 by luck alone is C(15,2)/C(21,2) = 105/210 = 0.5: the data gives no evidence against the branch. Only filters-off positive controls failed; no filters-on check failed in 18 runs. Suspected cause, in the harness and unproven: `set_filters` re-plugs the NIC and waits a fixed 2 s.
- **Correction recorded:** the Part 3 rule of 2026-12-16T22:50-05:00 ("only the branch flakes → caused by the branch") compared code versions when the variable was installs. Claude's error (the rule's author), not the run's.
- **Alternatives rejected:** keeping the flake attributed to the branch until the harness is instrumented (blocks a merge on no evidence).

### 69 — Anti-spoofing harness reliability is a v0.1 release blocker, not a merge blocker (2026-12-17T00:45-05:00)
- **Decision (operator):** before v0.1 is released, `lab/antispoof-vm.py` must be made reliable: capture the NIC state (link, veth on the bridge, fdb) between `set_filters(False)` and the send; wait for the re-plug instead of a fixed 2 s; then show N consecutive clean runs (N set in that task).
- **Rationale:** the v0.1 exception that defers mTLS for log transport to v0.2 (parking lot, 2026-12-12T20:28-05:00) holds only while anti-spoofing toward logmon is proven on every container NIC; a flaky positive control weakens that proof whatever the cause.
- The parking-lot row of 2026-12-16T22:25-05:00 moves into STATUS and ROADMAP as this blocker.

### 70 — Merge `code/core-2-fixes` into `v0.1` locally; the push waits (2026-12-17T00:45-05:00)
- **Decision (operator):** fast-forward `v0.1` to `code/core-2-fixes` (which contains `neon/core-2`) locally. **Push deferred:** "no one is downloading this code yet"; publishing the fix and the advisory (Decision 65) needs a separate go-ahead.
- **Alternatives rejected:** pushing with the merge (nothing is waiting on it; the advisory and the push go together later).

### 71 — The docs sweep is a hands-on install-and-operate test for a less technical operator (2026-12-16T22:28-05:00)
- **Decision (operator, stated 2026-12-16T22:28-05:00; recorded 2026-12-17T00:58-05:00):** the pre-release docs sweep is done hands-on: the operator and Claude install vanityhost by hand on a VM or rented hardware, following only the docs, and fix the user interface as they go. **Goal:** someone less technical than the operator can install **and operate** vanityhost. Folded in: neon's docs audit, the preseed rewrite (Decision 66), the runbook anchors.
- **Claude's note (adopted into the sweep's scope):** operating is the harder part (reading a DEFCON alert at 3 a.m. and following the runbook correctly). The sweep triggers real alerts on the test install (a honeypot touch, a failed backup, a stopped container) and walks each through `docs/runbook.md` as a newcomer would. The "labyrinthine to an attacker" stance (2026-12-11) and this goal are compatible only if the complexity stays inside the installer and the alerts and the operator sees clear yes/no steps.
- **Alternatives rejected:** a desk review of the docs only (doesn't test whether a newcomer can follow them, or operate the system).
- Source: `.prompts/handoff-2026-12-16.md` (local).
