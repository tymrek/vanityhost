# Changelog

All notable changes to vanityhost are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Dates and entries are derived from
repository commits.

## [Unreleased]

### Security
- **License hygiene** (`2026-12-16`, neon's GPL report): `SPDX-License-Identifier: MIT OR Apache-2.0` in the five tarpit scripts that lacked it; `lab/vbox/debian13-preseed.cfg`'s header now says what the file is (VBoxManage's template interface, Debian installer answers checked against Debian's trixie `example-preseed.txt`) and keeps a dated note that it was first written from VirtualBox 7.0's template.
- **`bridge isolate`: default deny between containers on every bridge** (`2026-12-16`, neon's review finding 3): a bridge other than the backnet and the roles' private bridges (the honeynet, where honey and the tarpit sit) was accepted wholesale; now ARP only, broadcast/multicast dropped silently, the rest logged `FWD-DROP:` (defcon `internal-blocked`, DEFCON 2) and dropped. `docs/security.md#bridge-isolation`; tests: `tools/test-render-variants.py`, `tests/active/redteam.sh` F4.
- **Caddy: the apex redirect carries the security headers** (`2026-12-16`, neon's review finding 6): the `<domain>` → `https://<canonical>.<domain>` 301 now imports `(security_headers)` (HSTS, `X-Content-Type-Options`, `Referrer-Policy`, no `Server` header with `strip_server_header`). Tests: `tools/test-render-variants.py` (apex block), `tests/passive/60-services.sh` (the live 301 carries every header the site does).
- **Backup: containers are untrusted input to the host-root export and restore** (`2026-12-16`, Decision 63, neon's 2026-12-13 review findings 1 and 4; affects the public `v0.1` `7434ab9`): new `vh-untar` streams every container's output through a hard cap (`[backup].max_stream_mib`, default 1024), validates every tar member name before it touches the disk, never creates a container's symlink, device or FIFO on the host, and writes no-follow; `vh-backup-roles` (manifest roles) and `vh-backup-export` (www's site, logmon's summaries, the sealed parts, the zone) use only it. Restore re-checks `meta.tsv` and reads no-follow, recreates symlinks inside the container (they now round-trip; before, a role's symlinks weren't restored), and refuses a symlink in a sealed part. The manifest hashes regular files only; `vh-backup-export.service` times out after 4 h; container checks in `vh-backup-export`, `vh-tarpit-rotate`, `06-logmon`, `30-containers` and three lab tests match exact names. `docs/security.md#backup-trust-boundary`; tests: `tools/test-backup-untar.py` (78 checks), `tests/passive/80-backup.sh` (+2).

### Added
- **Core step 2 — `NoNewPrivileges` Option B, `defcon 0.8.8`, and release-blocker fixes** (`2026-12-13`):
  - **Global `NoNewPrivileges=yes` in containers (Decision 59, Option B):** every container installs `/etc/systemd/system/service.d/zzzz-nnp.conf` (`phases/ct.sh` `ct_baseline`, one-time container restart on change) sorting after the Debian Incus image's `zzz-lxc-service.conf`, plus per-unit `vh-tarpit-spool.service.d/zzzz-sandbox.conf` restoring `PrivateNetwork=yes` on `logmon`. `tests/passive/30-containers.sh` enforces a fail-closed empty-allowlist proof check (`docs/runbook.md#nonewprivileges-selftest`).
  - **Bounded `honey` and `www` `imfile` log forwarding (`defcon 0.8.8`):** caps OpenCanary forwarding at `600 lines/min` + `2 MiB/min` (plus local `RotatingFileHandler` `4 × 50 MiB`) and Caddy access-log forwarding at `1,200 lines/min` + `4 MiB/min`, emitting neutral counted `RATE-LIMIT status=engaged/summary suppressed=N` summaries that raise DEFCON 3 `honey-log-throttled` and `web-log-throttled` (`docs/runbook.md#honey-log-throttled`, `docs/runbook.md#web-log-throttled`) without weakening `logmon`'s quarantine.
  - **Correlated SSH failure counting (`attackcheck` and `defcon 0.8.8`):** correlates per connection (`(ip, port)` / PID) on verbatim Debian 13 `sshd-session` lines so a trusted client offering a refused public key before its accepted key does not false-alarm (`tools/test-attackcheck-ssh.py`, `defcon` `rules.rs`). Untrusted IPs continue to alert DEFCON 2 immediately.
  - **Public-repo PR policy (Decision 60):** documented verbatim in `CONTRIBUTING.md` and `docs/DECISIONS.md` (no PRs accepted `"until we are into creating containers"`).
- **`roles/tarpit` & `defcon 0.8.7`** (`2026-12-12`):
  - Merged `code/tarpit` (`roles/tarpit`, `tools/tarpit-ports`, `tools/build-tarssh.sh` pinned to `tarssh v0.7.6-vh.1` `d7e8fff`, `vh-tarpit-rotate`, `vh-tarpit-spool`, `vh-digest` tarpit facts, `code/r11` honeynet DHCP + `honey` IP reservation).
  - **`defcon 0.8.7`**: handles `tarssh` lines as DEFCON 5 `tarpit-activity` (source-bound to the tarpit container via `SERVICE_PROGRAMS` / `[program_sources]`, eliminating `unknown-log-program` noise while still raising DEFCON 2 `log-forgery` on forged senders) and watches `tarpit.service` at DEFCON 3 (`service-failed`).
  - Tarpit security & runtime hardening (`2026-12-12T22:35-05:00`): `roles/tarpit/README.md` security-layer matrix; `MemoryMax=96M`/`TasksMax=32` in `tarpit.service`; real `logmon` rate limiting (`zz-tarpit-no-syslog-bypass.conf` sets `ForwardToSyslog=no` so Debian's `syslog.conf` cannot bypass per-unit `LogRateLimitBurst=100/10s`, `40-tarpit-journal.conf` reads the rate-limited journal via `imjournal` and drops `ACCEPT` lines before `50-forward.conf`); isolated decoy provisioning in `phases/07-roles.sh` (`mrole_provision_net`); firewall rotation idempotency in `phases/03-firewall.sh`; bounded `16 KiB` container read, `sort -u` `comm` fix, and idempotent state write in `vh-tarpit-rotate`; `100,000`-line daily spool cap in `vh-tarpit-spool`; and systemd hardening on `vh-tarpit-rotate.service` and `vh-tarpit-spool.service`.
- **`[logging.forward]` resume backoff settings (`50-forward.conf`)**: added bounded `resume_interval_s` (default `2`, range `1..300`) and `resume_interval_max_s` (default `30`, range `resume_interval_s..3600`) mapping to rsyslog `action.resumeInterval` and `action.resumeIntervalMax` while keeping `queue_max_disk = "100m"` unchanged.
- **`defcon 0.8.6`** *(note: `0.8.4` and `0.8.5` are parked builds on `neon/integration` for `panel` and `ircbot` mTLS and are **not** contained in `0.8.6`)*:
  - SYN-only TCP `FWD-DROP` classification (`internal-blocked` DEFCON 2/3 stays on new `SYN` without `ACK`, `SYN`+ECN, malformed `SYN+FIN`/`SYN+RST`, TCP NULL scans, and non-TCP protocols; late non-SYN TCP packets such as `ACK`/`PSH`/`FIN`/`RST` after Incus snapshot freezes score DEFCON 5 `internal-stale` and escalate to DEFCON 3 `internal-stale-burst` at `[defcon.thresholds].internal_stale_per_ip_5m`, default `100`).
  - Updated yanked `serde` `1.0.229 -> 1.0.230` in `components/defcon/Cargo.lock` and resolved pre-existing `clippy` warnings in `rules.rs`.
- **YaLt handover (`v0.2.0`):** `clusterwatch` moved to standalone [tymrek/YaLt](https://github.com/tymrek/YaLt) (`v0.2.0` Linux & Windows SHA-256 pinned in `tools/install-yalt.sh` and `docs/customer.md`); `components/clusterwatch` removed (git history remains in this repo). `tools/security-gate.sh` now audits `components/defcon` and `components/ircbot`.
- **Per-container anti-spoofing & log-source verification (`tests/active/redteam.sh` `F1b`, `lab/antispoof-vm.py`, `lab/test-antispoof.sh`):** added positive-controlled syslog hostname-forgery (`F1b`, 15 checks) and L2/L3 anti-spoofing (forged IPv4, MAC, ARP, IPv6 across all 5 non-logmon containers including `honey`, 52 checks) supporting Decision 55's dated `v0.1` log-transport exception.
- **`tools/new-config` `--avoid` `node_id` fix & `--seed`:** fixed `honey.node_id` / `canary.node_id` ignoring `--avoid` (exposed by 1,000-seed sweep: seeds `134`, `183`, `958`; now `0/1,000` failures); added `--seed` / `VH_TEST_SEED` determinism to `tools/test-new-config.py` with fixed regression checks.

- Optional manifest roles in development (parked off core): two-container `ircbot` and read-only WireGuard mTLS phone `panel`.

### Fixed
- **Tarpit provisioning OOM & container resource-limit ordering (`phases/07-roles.sh`, `phases/ct.sh`, `tests/passive/65-roles.sh`, `2026-12-13`):** deferred container `limits.memory`/`limits.processes` until after package/venv provisioning in `mrole_unit`, `role_honey`, and `role_canary`, enforcing and verifying the live cgroup `/sys/fs/cgroup/lxc.payload.<ct>/memory.max` strictly before any service starts or is exposed (`0/12` OOM kills and `0/12` fork rejections on fresh `128MiB`/`64`-proc tarpit provisioning).
- **Stdin-swallowing `while read` loops (`2026-12-13`):** fixed `incus`/`ssh` commands inside `while read` loops consuming remaining loop items in `tests/passive/30-containers.sh`, `lab/test-backup.sh`, and `phases/restore.sh`.

## [2026-12-10]

### Added
- Documentation round (neon, merged 2026-12-10): refreshed `docs/install.md`,
  `docs/troubleshooting.md`, `docs/migration.md`; new `docs/security.md`, `docs/architecture.md`,
  `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, and an expanded `README.md`.
- **Licence (R3): Apache-2.0 OR MIT**, the licensee's choice: `LICENSE-APACHE` (the operator's
  Apache-2.0 text, unchanged), `LICENSE-MIT`, `license = "MIT OR Apache-2.0"` in every
  `Cargo.toml`, an `SPDX-License-Identifier: MIT OR Apache-2.0` line in every script; contributions
  are dual licensed the same way (`28b659b`, `2e1e293`).
- **`defcon 0.8.2`** (`19ee116`): `log-forgery` (DEFCON 2, keyed `sender:program`) for a trusted
  program name from the wrong sender and for every line logmon quarantines from the honeypot
  (`honey-untrusted`, now bound to honey and no longer ignored); `canary_name` (a renamed
  canary's hits are `canary-hit`, not honeypot touches); `defconlog -N`/`--no-follow`.
- **`defcon 0.8.1`** (`0d60f98`, `e8232fc`, `cefc36d`): binds trusted service program names (`opencanary`, `named`, `caddy-access`, `znc`) and host programs to their configured senders via `[program_sources]`; `--programs` prints active bindings; `50-defcon` and `tools/role-rule-samples.py` test forged lines from other containers.
- **`defcon 0.8.0`** (`fcfb9b0`, `aba5f35`, `5bea6c6`): adds `pin-stale`, `pin-ok`, and `bot-egress` rules, and binds `kernel` firewall lines strictly to `host_name` so containers cannot forge `FWD-DROP:`/`BOT-OUT:` lines.
- **Roles framework** (`fcfb9b0`, `7da220e`, `2a4038c`, `aba5f35`): fail-closed manifest validator (`lib/roles.py`), install/firewall planner (`lib/mroles.py`), `roles/_template/`, `tools/new-role`, passive verifier `tests/passive/65-roles.sh`, forged-line replay gate `tools/role-rule-samples.py`, default-deny egress (`egress.mode = "none"`), uplink-only SNAT for `egress.mode = "internet"` containers, multi-container `[[containers]]` support with per-role private bridges (`vhp<label>`, no NAT, `stop-dns-rebind`), `0600` service-owned secret defaults, `zzzz-sandbox.conf` (`NoNewPrivileges=yes`) drop-in, and `docs/role-developer-guide.md`.
- **`clusterwatch 0.1.11`** (`57404c9`, `4fc6abd`, `c211bee`): merges Windows x86_64 MSVC/wgpu build, reconnect backlog deduplication, and optional Digest tab (`latest.txt`); replaces hand-rolled SHA-256 with `sha2 0.11`; refreshes `Cargo.lock` off yanked `pin-project-lite 0.2.18`.

### Fixed
- The canary's HTTP skin is `nasLogin`: OpenCanary 0.9.10's `basicLogin` has no `redirect.html`,
  so every `GET /` was a 500 on production; `lib/config.py check` refuses it and no profile
  draws it (`19ee116`).
- `vh-ct-update` sets `APT::Update::Error-Mode=any` so lost update paths fail loudly instead of exiting `0` (`14e2282`).
- `52security-only` stripped of giveaway comments for neutral installs (`7da220e`).
- `refresh-canary` installs from a random locally administered MAC, so dnsmasq can't hand back the
  old lease (the canary's own .230, where CANARY-OUT drops everything, so `apt-get update` hung);
  it refuses if the dynamic address is the canary's, and apt has timeouts.
- test-07: the znc.conf check ignores the `LoadModule = adminlog` line the role adds (SR-03) and
  checks it separately; the decoy login pages follow nasLogin's redirect to the right path.

## [2026-12-09]

### Added
- **`defcon 0.7.1`** (`ad2eaec`, `a8babb3`): hardens `vh-view` allowlist (SR-01), account/group/shell rules (`su -l`, `gpasswd -M/-A`, `usermod -g/-U/-L`, `chsh`, exact nologin shells, SR-06/07), `self_name` + `host:program` ignores (SR-33), container IPv6 detection (SR-34), fixed canary MAC IPv6 rules (SR-18), `lib/sshkeys.py` forced-command key parser (SR-35), and `rsync -e` path checks (SR-36).
- **`vh-digest` voice styles & atomic `latest.txt`** (`50ad1b8`, `bf02d96`, `90a51d5`): deterministic daily style selection, number validation with plain-text fallback, and fsynced `latest.txt` output.
- **`clusterwatch` reconnect & Digest tab** (`90dcb49`, `c5ff064`, `e5c0153`): backlog deduplication with dim reconnect marker and optional Digest tab polling `latest.txt` with persistent seen hash.

## [2026-12-04]

### Added
- **`defcon 0.7.0` & `14-integrity`** (`4486dea`, `7f073ce`): host-only `auditd` watches locked with `-e 2` (`50-vanityhost.rules`), nightly `vh-aide` at 04:30, `vh-phase` change windows, SR-08 event sources (`systemd`, `vh-incus`, `vh-wg`, segfaults, clock), `vh-backup-serve` (SR-11), `fix-rollback`, hash-locked OpenCanary venv (SR-23), and `tests/passive/88-integrity.sh`.
- **`defcon 0.6.0` & pre-go-live security review** (`6af8c13`, `8cef87d`, `21d5263`, `40bce0b`): `tools/security-gate.sh`, real-event coverage harness (`tests/coverage/coverage.sh`), `unknown-log-program` rename guard (SR-15), `vh-view-refused` (SR-01), `honeypot-to-host` `HONEY-IN:` (SR-14), `honeynet` DNS disabled (SR-16), `logmon` local forwarding (SR-02), `znc` adminlog (SR-03), `sshd-session`/`sshd-auth` forwarding (SR-04), control-char stripping in viewers (SR-20), and `docs/security-review*.md` / `docs/security-fix-verification.md` (`b51d52f`).
- **`12-updates` & `defcon 0.5.1`** (`efcf418`, `026e1d2`): host-driven nightly `vh-ct-update` running Debian-Security `unattended-upgrades` (`logmon` last, decoys counted from host, never reboots), `container-updates-behind`/`container-update-failed`/`host-reboot-pending`/`updates-check-overdue`, and `tests/passive/82-updates.sh`.
- **`clusterwatch` Windows support** (`61914db`, `dbd7cf3`): Windows `x86_64-pc-windows-msvc` build with `wgpu` renderer.

## [2026-12-03]

### Added
- **M1 acceptance & `install.sh`** (`3fac4e1`): top-level `install.sh` with config check, full render, `preflight.sh`, three-confirm flow (`02`/`03`/`04`), and M1 acceptance pass in the lab.
- **`components/defcon` imported** (`596d0f0`, `a934f74`): `defcon` moved into the repository as source of truth; `tools/build-defcon.sh` builds and pins from `components/defcon`.
- **Per-install neutrality (`tools/new-config`)** (`c5da377`, `0b6df04`): one-time randomisation of names, private ranges, ports, web fingerprint, and Linux-only decoy profiles, verified by `70-fingerprint` and `tools/test-new-config.py`.
- **`vh-digest`** (`ed45d3e`, `0ca039e`): daily summary puller (`components/digest/vh-digest`, default `provider = "none"`) with read-only `rrsync -ro` pull user in `08-defcon`.
- **`defcon 0.4.3`** (`ea59b13`): logs `counted` totals for suppressed/open-incident repeats and ignores its own `defcon` lines.
- **`11-backup`, `vh-backup`, `phases/restore.sh`, & `defcon 0.4.4`** (`827ad46`, `05c6c7e`, `a2f5be0`, `48d307a`): nightly age-sealed host export (public recipients only, pinned `age-plugin-yubikey 0.5.1`), off-box `vh-backup` puller with pinned `restic 0.19.1` and S3 object-locked copy, `restore.sh`, `backup-export-failed`/`backup-overdue`, and `tests/passive/80-backup.sh`.
- **`defcon 0.4.5`** (`6f3d257`, `a2c9709`): matches Debian 13 OpenSSH 10 `sshd-session` lines and `AllowUsers` refusals; adds real SSH login and backup-pull red-team checks.
- **`13-disk` & `defcon 0.5.0`** (`045be6d`, `30b378c`): persistent `offsets.json` tail positions, derived `[[expected_accounts]]`/`[[expected_groups]]`, `vh-diskcheck` growth-aware disk alerting (`disk-space`, `disk-inodes`, `disk-projected`, `disk-steady-state`, `disk-container`, `disk-check-overdue` with verified `CLEAR`), and `tests/passive/85-disk.sh`.

### Fixed
- `vh-backup-export` uses `mv -T --exchange` so subsequent nightly exports swap cleanly; `restore.sh` preserves `web_root` `0755` permissions (`0058f9d`).
- Strict test harnesses (`tests/lib.sh`, `lab/testlib.sh`) prevent silent passes when subcommands fail (`30bb75d`).

## [2026-12-02]

### Added
- **`components/clusterwatch` (`0.1.6`–`0.1.9`)** (`b113050`, `2c9d8a4`, `9e23555`, `7707576`): imported into the repository; externalised config file, `--check` OK/QUIET/FAIL mode, `tools/install-clusterwatch.sh`.
- **`09-viewers`** (`5b0fa8f`): read-only viewers (`weblog`, `scopelog`, `honeylog`, `attackcheck`, `defconlog`, `dnscheck`), `/etc/sudoers.d/viewers`, and restricted `viewer` user forced to `/usr/local/bin/vh-view`.
- **`defcon 0.4.2`** (`e5ba69b`, `9f71969`): attaches `Runbook: docs/runbook.md#<rule>` to every alert and keys `user-added` per host and account; full `docs/runbook.md` written (`7707576`).
- **`10-selftest`** (`f8f44b9`, `5a01ebf`): passive check suite (`tests/passive/*`), `--report-only` health check, and active `redteam` checks (`tests/active/redteam.sh`).

## [2026-12-01]

### Added
- **`05-incus`, `06-logmon`, `07-roles`, `08-defcon`** (`b813384`, `499f9c8`, `3591d39`, `eaa9950`): unprivileged Incus host setup, `logmon` source-IP rsyslog receiver, mandatory internal `canary` decoy, `www`/`ns`/`znc`/`honey` roles, LLMNR/mDNS drop-in, Caddy `(security_headers)` on 404s, and `08-defcon` with SHA-256 binary pin.
- **`defcon 0.4.1`** (`d042d84`, `eaa9950`): formalises DEFCON 1–5 doctrine (`canary-hit` and `honey-internal` at DEFCON 1) and removes built-in trusted IPs in favour of rendered `defcon.toml`.

## [2026-11-30]

### Added
- **M1a templates & renderer** (`6667a16`): stdlib `lib/render.py`, `templates/`, and `tools/golden-diff.py`.
- **VirtualBox lab & phases `01-base`–`04-wireguard`** (`677abe5`, `ccbb372`, `300efe4`, `9bf8bb6`, `bbe286f`, `269a596`): unattended Debian 13 lab VM (`lab/vbox-lab.sh`), `01-base`, `02-uplink`, `03-firewall`, `04-wireguard` (confirm over WireGuard only), and shared PID-1 rollback timer (`phases/revert.sh`).
- **`defcon 0.4.0` baseline** (`5b74e2b`, `911cec9`): initial imported baseline with `dnscheck` rules.
