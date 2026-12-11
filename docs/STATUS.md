# vanityhost — status

Last updated: 2026-12-11 (rounds 12-21). Plan and rules: `CLAUDE.md`. Reference system: `~/cluster_docs/`
(snapshot `configs/2026-11-29`, STATE.txt taken 2026-11-30T03:33Z).

## Done

- **Plan step 1: `config.example.toml`** (done).
  - Every literal in the snapshot is either a setting, derived from other settings, or
    listed as FIXED at the end of the file. Each block's comment names its source file.
  - Placeholders: lab block 198.51.100.216/29 (same last octets as production),
    `example.com`, home IP 203.0.113.10, peer keys `REPLACE_WITH_…`.
  - Secrets are referenced by file path under `[secrets]`, never stored as values.
  - Updated for the re-run snapshot:
    - `[logging.forward]`: one identical file on the host and in every container except logmon.
    - `[logging.local]`: journald 200M, local logrotate (3 × daily, 100M), hourly timer.
    - `[logging.heartbeat]`: 5 min, `local6.info`, tag `heartbeat`.
    - `[viewers]`: passwordless sudo, `defconlog`, default `-n 10`, attackcheck tail sizes.
    - `honey_logins_per_ip_10m = 250`.
- **`private.toml`** (formerly named after the production domain): real production
  values (0600), git-ignored along with `config.toml` and `*.local.toml`. It holds the
  home IP, contact addresses, peer public keys, admin user and workstation tunnel name,
  but no secrets. It follows the example's layout and comments; keep the two in step.
- **Lab config**: `python3 -I lab/mkconfig.py` merges `lab/lab.override.toml` into
  `private.toml` and writes `lab/lab.toml` (git-ignored, 0600).
  - Ranges move, keeping last octets: uplink (real /29 from `private.toml`) → 198.51.100.216/29,
    backnet 10.10.10.0/24 → 10.110.10.0/24, honeynet 10.10.20.0/24 → 10.110.20.0/24,
    WireGuard 10.20.0.0/24 → 10.120.0.0/24. Comments are remapped too.
  - `admin.home_ip = 198.51.100.217` (crash on the lab bridge = the /29 gateway) and
    `home_ssh_fallback = true`.
  - mkconfig refuses: unknown override keys, range-size changes, new ranges that overlap
    each other or any production range, and leftover production addresses.
- **`lab/route-guard.sh TARGET…`**: refuses a target inside any production range (read
  from `private.toml`) or one the kernel routes via the operator's tunnel (`[admin].workstation_wg_interface`
  from `private.toml`, default `wg0`; `VH_GUARD_DEVS` overrides). It fails
  closed if `private.toml` is missing. Exit 0 ok / 3 refused / 2 config error. Tests run
  inside the lab VM by default; anything run from crash calls the guard first. Tested on
  crash: production addresses refused by range, and (with the ranges masked) by route;
  lab addresses pass.
- All of these files parse with Python `tomllib`.
- **Plan step 2: `preflight.sh`**, done. shellcheck 0.9.0 is clean on
  `preflight.sh` and `lab/route-guard.sh`, and on the sh preamble alone with `-s sh`. The
  one finding (SC2015 in `reset()`) was fixed.
  - A POSIX-sh preamble checks python3 >= 3.11 first. If it's missing it prints the
    install hint (`apt-get install python3`) and exits 2; then it re-execs under bash.
    Tested with no python3, a fake 3.9, and a run via `/bin/sh` (dash).
  - Read-only. Output is a PASS/WARN/FAIL/INFO/SKIP table in sections: bootstrap, config,
    os, kernel, tools, network, ports, access, resources, clock, reachability, existing
    state. Exit 0 = no FAIL, 1 = FAIL, 2 = usage error, unreadable config or missing
    prerequisite.
    `--no-network` skips everything that sends packets.
  - `lib/config.py` parses the TOML and does the config-consistency checks in Python
    (`ipaddress`), and `env` exports `VH_*` shell variables. The phases will use it too.
  - Checks:
    - config: CIDR math, duplicate addresses, overlaps, peer keys, heartbeat vs dead-man;
    - system: Debian 13 + arch, not running inside a container;
    - kernel modules: nf_conntrack_bridge and nft_meta_bridge for the isolate table,
      nf_log_syslog, wireguard;
    - cgroup2 and user namespaces;
    - network: uplink missing or down → WARN; other NICs → INFO; host_ip and default route
      must match → FAIL; public IPs free or already ours; private ranges vs. existing routes;
    - ports: 22 listening, 53/80/443/51820 free;
    - access: admin user and SSH key present, `sshd -T` pubkey on, current session
      survives lockdown;
    - resources: disk and RAM;
    - clock: NTP, plus skew vs. HTTP Date (WARN above 5 s, FAIL above 60 s);
    - reachability: HTTPS to Debian, Incus images, Let's Encrypt and Discord; 53/tcp to
      the NOTIFY targets;
    - existing state: Incus instances, nft tables, secrets file permissions.
  - New `[preflight]` thresholds in `config.example.toml`.
  - Tested on crash, as non-root, with and without network: no stderr output, and only
    the expected FAILs (Ubuntu, no `enp5s0f0`, no authorized_keys). The first run caught
    the lab/production range collision (decision 10); with the lab ranges it's gone.
- **Real values kept out of tracked files.**
  - Tracked files use placeholders: 198.51.100.216/29 for the /29, `example.com` for the
    domain, a configurable `[host].admin_user` for the user name, and `wg0` as the default
    tunnel name (`[admin].workstation_wg_interface`). The owner name is in `AUTHORS`. Real
    values live in `private.toml` and the git-ignored `docs/private/production.md`
    (/29 → role table, home IP, domain, user and tunnel names, reference PDF name).
    Private defaults such as 10.10.10.0/24 stay as they are (decision 15).
  - `tools/check-private.py` derives its blocklist at run time from `private.toml`
    vs. `config.example.toml`:
    - addresses: every IPv4 address or CIDR that the example doesn't also have; a CIDR
      blocks everything inside it;
    - words: the domain and its first label, the admin user, the workstation tunnel
      name and the peer public keys, matched case-insensitively in file contents, file
      paths and commit messages.

    It fails closed if `private.toml` is missing. Author and committer identities aren't
    checked (decision 17).
  - Hooks in `.githooks/` (enabled with `git config core.hooksPath .githooks`; a fresh
    clone must set it again, as the README says): `pre-commit` scans the index, `commit-msg` the message,
    `pre-push` every commit being pushed (trees + messages).
  - Tested: a staged leak is blocked, placeholders pass, a leak in a commit message is
    blocked, a missing `private.toml` blocks, and a push of `v0.1` to a local bare repo
    was blocked with nothing transferred.
- **History squashed** into a single root commit made from the cleaned tree. `main` and
  `v0.1` both point at it. The old history stays on the local branch
  `pre-squash-backup`, which must never be pushed; the pre-push hook would block it.

- **M1a: templates + renderer** (committed after review of the golden diff).
  - `templates/<target>/<install path>`: 41 templates, derived from the 2026-11-30 snapshot.
    `common/` holds the logging files shared by the host and every container;
    `_parts/` holds optional sections (attackcheck web/honeypot).
  - `lib/render.py [--serial N] CONFIG OUTDIR`: stdlib `string.Template` with delimiter
    `@@` (`@@{name}`; a line holding only `@@{name}` is a block that may expand to several
    lines or vanish). All conditional logic lives here. Writes `OUTDIR/<target>/<path>` +
    `MANIFEST.tsv` (target, path, mode, template); validates JSON/TOML output; never reads
    secrets (`telnet.honeycreds` is a placeholder filled at install).
  - `tools/golden-diff.py CONFIG SNAPDIR`: renders into `build/golden` (git-ignored) and
    diffs against the snapshot by target + basename. It reads the zone serial from the
    snapshot's SOA and passes `--serial`, and reports hunks listed in its `ACCEPTED` table
    as accepted (so far: the reworded `dns_secondaries` comment in nftables.conf).
    Result on `private.toml`: 67 of 70 files identical; the remaining 3 are expected:
    `telnet.honeycreds` (secret placeholder), the removed `# define HOME … TEMPORARY`
    comment in nftables.conf (decision 2), and defcon.toml's header and explicit keys
    (decisions 1, 8).
  - `[viewers.dnscheck].timer_accuracy` (default `1min`) is a setting now.
  - defcon.toml's `secrets` path comes from `[secrets].alerts_file`, the path inside
    logmon (`private.toml`: `/etc/defcon/secrets.toml`). defcon.service doesn't name the
    file: defcon reads its default `/etc/defcon/defcon.toml`, which points to it. render.py
    refuses paths under /home, /root or /run/user, which `ProtectHome=yes` would hide.
  - New settings `[defcon] attack_paths` and `crawlers`: defcon 0.4 reads them and
    production uses the built-in lists (decision 1: write every key explicitly).
  - Rendered scripts pass `bash -n` and shellcheck; example, lab and a honey/znc-off
    variant all render.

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

## Not settings (by design)

| Kind | Values | Why |
|------|--------|-----|
| Secrets | WG private key, Discord token/channel/user, ntfy URL, ZNC passwords, OpenCanary honeycreds | Safety rules; referenced by `*_file` path |
| Derived | zone serial, host WG public key, defcon `trusted`, NOTIFY SNAT source, NIC secondary addresses, firewall secondaries set, `[defcon.expect_hosts]` host list, Incus `inet incus` table, storage-pool paths | Computed from other settings at install time |
| Runtime state | Incus `volatile.*`, image serial/hash, snapshot names, WG endpoints/handshakes | Not configuration |
| Fixed | role names; log prefixes `TELESCOPE`/`FWD-DROP`/`HONEY-OUT`; tags `caddy-access`/`opencanary`/`heartbeat`; facilities `local5`/`local6`; scopelog/honeylog port tables | defcon rules, srchost.json and the quarantine rule match these literals |
| Invariants | honeynet NAT off; honey egress only to logmon:514; bridge `isolate` table; no `flush ruleset`; source-IP host naming; logmon and (planned) the internal canary always installed | Turning any off reopens a 2026-11-29 finding |

## Production changes since the 2026-11-29 snapshot (2026-11-30)

Made on the live cluster, recorded in `~/cluster_docs/fixes/2026-11-30-*`; already
reflected in `config.example.toml` (`[viewers.dnscheck]`, weblog widths, FIXED tags):
dnscheck viewer + 15-min timer on the host, defcon 0.4 (dnscheck rules), `weblog -w`,
clusterwatch 0.1.5, `clustersnap`. Take a new snapshot before the M1a golden diff.

## Next

M1a done. Next: the VirtualBox lab VM, then M1b phases, and the pilot customer milestone P1 (docs/ROADMAP.md) after M1.

The full plan (milestones M0–M3, release track, operator decisions R1–R10) is in
`docs/ROADMAP.md`. The lab no longer depends on M0 (the 24.04 upgrade): it is a VirtualBox
VM on crash, which stays on 23.10 for now.

1. Plan step 3: lab VM, now VirtualBox (`lab/vbox-lab.sh`). **Built 2026-11-30**: `range-up`
   and `nat-up` applied by the operator; `vboxnet0` carries .217/29 (DHCP off); VM
   `vanityhost-lab` installed unattended in about 15 min and verified (Debian 13 trixie,
   kernel 6.12, 4 vCPU, 8 GB, enp0s3 .218/29 gw .217, internet via crash's NAT, key SSH,
   sudo with password). `restore` tested. VBoxManage echoes the admin password during
   `unattended install`: the script now filters that line, the password was rotated, and
   `clean` was retaken afterwards.
   - Probes from the VM (operator-approved, 2026-11-30): production www public address
     tcp/443 and production backnet .219 tcp/443 both time out (dropped at crash);
     control deb.debian.org tcp/443 connects.
   - First preflight run as root inside the VM with `lab/lab.toml` (after `restore`):
     PASS 42 · WARN 2 · FAIL 0 · SKIP 1, exit 0. WARNs: documentation-range block
     (expected in the lab) and NTP not yet synchronised right after the restore.
     Reachability skipped because the base install has no curl (phase 01 installs it).
   - Fixed (2026-11-30): `lib/session.sh` (`vh_session`) walks the process ancestry to
     `sshd`/`sshd-session` and reads SSH_CONNECTION from the nearest ancestor's
     `/proc/<pid>/environ`; fallback `loginctl show-session` by audit session id. Exposes
     `VH_SESSION_KIND/SOURCE/METHOD/SSHD_PID`; `bash lib/session.sh` prints them. Preflight
     over SSH with sudo now reports `SSH from 198.51.100.217 = home_ip` (via environ); a
     reparented process gets the same answer via loginctl. Reachability falls back to
     Python urllib without curl: PASS 49 · WARN 2 · FAIL 0 · SKIP 0.
   - `lab/vbox-lab.sh` gained `push`, `run CMD…` (sudo in the VM, password from the
     credentials file on stdin), `snapshot NAME` and `restore [NAME]`.
   - VirtualBox 7.0.14 on crash; host-only network for 198.51.100.216/29 with crash at
     .217 and VirtualBox DHCP off; VM `vanityhost-lab` (Debian 13.8 netinst, unattended,
     4 vCPU, 8 GB, 40 GB, only NIC host-only, static .218/29 gw .217, admin user with the
     operator's SSH key, password in git-ignored `lab/vbox/build/credentials`);
     snapshot `clean`; `restore` rolls back to it.
   - Root changes on crash, each shown by `plan` before it runs, each with an undo:
     `range-up` (VirtualBox only allows host-only ranges outside 192.168.56.0/21 once
     they're in `/etc/vbox/networks.conf`) and `nat-up` (per-interface forwarding on the
     host-only interface and the uplink only, `/etc/nftables-vanityhost-lab.nft` with a
     masquerade for the lab block and drops for everything else incl. production ranges,
     and a `ufw route allow` because ufw's forward policy is DROP). `range-down` and
     `nat-down` undo them. Runtime only: re-run `nat-up` after a reboot of crash.
   - The production WireGuard interface isn't touched or referenced; the route guard
     must accept .218 before each step.
   - `lab.override.toml` sets `uplink.interface = "enp0s3"` (the VM's NIC).
   - Then run preflight as root inside it: the first real target. Lab WireGuard needs its
     own interface on crash, never the production tunnel (changing WireGuard on crash
     needs approval first).
2. **Phase 01-base: done in the lab (2026-11-30).**
   - `phases/lib.sh` (shared): `-c CONFIG`, root, config as `VH_*`, renders all templates
     once; `install_file` compares contents/mode/owner and writes atomically only on a
     difference; `pkg_install` installs only what's missing (`apt-get update` at most once);
     `unit_enable_now`; `phase_done` records `/var/lib/vanityhost/state` (rewritten only
     when it differs) and prints "N changed, M unchanged".
   - `phases/01-base.sh`: guards (admin key present; an SSH session must be admin_user
     because of AllowUsers), hostname from `[host].hostname` (hostnamectl) plus the
     /etc/hosts line `<host_ip> <hostname>.<domain> <hostname>`, host packages, admin in `sudo`, sshd hardening (`sshd -t`,
     rollback, reload only on change, effective values verified with `sshd -T`), sysctl,
     unattended-upgrades (new template `20auto-upgrades`, setting
     `[host].unattended_upgrades`), systemd-timesyncd enabled and NTPSynchronized awaited
     (`NTP_WAIT_S`, default 180 s).
   - Lab: first run on `clean` passed in 48 s (8 changed; synced after 15 s). From crash:
     key login works, sshd offers only publickey, root refused. Snapshot `01-base`.
   - `lab/idempotency-check.sh 01-base`: second run 0 changed, no file under /etc,
     /var/lib/vanityhost or /usr/local newer than the marker, ssh/timesyncd/rsyslog
     InvocationIDs and start times unchanged, no ssh reload. Negative control (a hand
     edit to 10-hardening.conf) was caught and repaired.
   - golden-diff lists rendered-only files (`RENDER_ONLY`: `20auto-upgrades`) as accepted.
   - Re-tested with the hostname step: first run from `clean` 9 changed, hostname `irc`,
     /etc/hosts line replaced; snapshot `01-base` retaken; second run idempotent.
3. **Phase 02-uplink: done in the lab (2026-12-01).** Phases renumbered the same day:
   01-base, 02-uplink, 03-firewall, 04-wireguard, 05-incus … 10-selftest (the firewall and
   WireGuard entries below were written under their old numbers 02 and 03).
   - Secondary public addresses (.219–.222: per-role addresses and the WireGuard
     endpoint) added live with `ip addr add`; addresses inside the block that the config
     doesn't list are removed; never the primary, never `ifdown`/`ifup` or a networking
     restart. Same PID-1 auto-revert as the firewall (`phases/revert.sh`).
   - Guard (apply and confirm): the rendered primary stanza must be what's running: same
     interface, `host_ip/prefix` as the primary address, default route via `gateway`.
     The `dns-*` lines aren't compared: they only act with resolvconf, which isn't installed.
   - `confirm` (new SSH session) writes /etc/network/interfaces; nothing is reloaded.
   - `lab/test-02-uplink.sh`, each case from `01-base`: (1) confirmed from a second login,
     crash pings .219–.222, file = rendered, still there after the timeout, and after a
     reboot all four come back from the file; (2) second run changes nothing; (3) never
     confirmed: removed again 123 s after arming (VM monotonic clock), primary and the
     installer's file untouched; (4) a config with another gateway is refused before
     anything changes.
   - Snapshot chain rebuilt on top of it: `01-base` → `02-uplink` → `03-firewall` →
     `04-wireguard`, each phase's cases re-run on the new base (all pass). The pre-uplink
     snapshots are kept as `old-02-firewall` / `old-03-wireguard`.
   - Lab fixes on the way: `restore` sets the VM clock from crash (a restored VM resumed up
     to ~90 min behind until timesyncd stepped it) and waits for the systemd jobs the jump
     triggers (`apt-listchanges.timer` ran its one-time job and removed its own link from
     timers.target.wants in the middle of an idempotency check); timing asserts use the
     VM's monotonic journal timestamps.
4. **Phase 03-firewall: done in the lab (2026-11-30).**
   - `apply`: one `nft -f` transaction replaces only `inet edge`, `ip edge_nat` and
     `bridge isolate` (isolate file inlined); never `flush ruleset`. First saves the
     whole ruleset (`ruleset.before.nft`) and the three tables as they were
     (`rollback.nft`, checked with `nft -c`), then arms `systemd-run --on-active=120s`
     (`[firewall].confirm_timeout_s`) running `rollback.sh` from PID 1, independent of
     the SSH session. Nothing goes to /etc before confirm. Loads `nf_conntrack_bridge`
     and `nft_meta_bridge` (`/etc/modules-load.d/vanityhost.conf`).
   - `confirm`: only from a NEW SSH session (sshd process started after the apply,
     compared in uptime so clock steps can't fool it; not the applying sshd pid; another
     audit session). Cancels the timer, checks the live tables are still the applied
     ones, writes /etc/nftables-isolate.nft, /etc/nftables.conf and a
     `nftables.service` drop-in with an empty `ExecStop` (Debian's unit flushes the
     whole ruleset on stop), enables and starts `nftables.service`, records the phase.
   - Re-run: when the live tables and the rendered rules equal the confirmed ones,
     nothing is loaded.
   - `lab/test-03-firewall.sh`, each case from snapshot `02-uplink` (`01-base` before the renumbering):
     1. apply; confirm in the same SSH connection refused; confirmed from a second
        login; three tables live, timer gone, nftables.service enabled + active with no
        ExecStop, /etc/nftables.conf loads and has no `flush ruleset`; new SSH from
        crash accepted, 80/tcp dropped; still live 135 s later.
     2. apply + confirm, then `lab/idempotency-check.sh 03-firewall`: 0 changed, no file
        newer, ssh/timesyncd/rsyslog/nftables not restarted.
     3. lockout (break-glass off, so no rule for .217), never confirmed: 16 new SSH
        attempts failed, access returned on its own at +130 s (timeout 120 s; probes
        every ~8 s); tables back to none, `rolled-back.env`, the rollback logged
        (auth.warning, tag `vanityhost-firewall`), nothing in /etc, phase not recorded.
   - Lab fixes on the way: phases call Python with `-B` (root left `__pycache__` in the
     admin's checkout); `push` removes the old checkout with sudo.
5. **Phase 04-wireguard: done in the lab (2026-12-01).**
   - The apply/confirm/rollback machinery moved from 02 into `phases/revert.sh` (shared);
     all three 02 cases re-run and pass after the move.
   - `apply`: creates `[wireguard].private_key_file` if absent (wg genkey, 0600; never
     replaced, never printed; the public key is printed), records how the interface was
     (unit / by hand / absent), arms the PID-1 rollback, brings `wg0` up from a pending
     copy (`wg-quick up <path>`); nothing in /etc yet. Idempotent when config, /etc, live
     interface (address, port, public key, peers) and unit match the confirmed state.
   - `confirm` (new SSH session, over the tunnel since the change below): /etc/wireguard/wg0.conf (0600, no PrivateKey), a
     `wg-quick@wg0` drop-in with an empty ExecReload (Debian's reload is
     `wg syncconf %i <(wg-quick strip %i)`, which drops the PostUp key), then
     `enable --now wg-quick@wg0` (a sub-second bounce).
   - `lab/test-04-wireguard.sh`, each case from snapshot `03-firewall`:
     1. same-connection confirm refused; confirmed from a second login; wg0
        10.120.0.1/24, port 51820, the peers from lab.toml, interface key = host.key; wg0.conf and
        host.key 0600 root; unit enabled + active, `systemctl reload` refused; firewall
        tables untouched; still up 135 s later.
     2. second run: 0 changed, nothing newer, no unit restarted (wg-quick@wg0 included).
     3. a changed tunnel (.9, port 51821) left unconfirmed went back to the confirmed one
        on its own: 121 s by the VM's journal, +121 s seen from crash; /etc untouched;
        logged under tag `vanityhost-wireguard`. One earlier run saw it from crash only at
        +181 s while the VM journal said ~127 s, with kernel clocksource "long readout"
        warnings: likely a VM stall. The test now asserts the VM journal and prints
        every poll.
   - **Real handshake through the lab (2026-12-01).** crash end: interface `wg-lab`
     (`lab/wg-lab.sh`, approved): own key (0600, never printed), 10.120.0.2/32, AllowedIPs
     the lab tunnel net + lab backnet only (no default route), endpoint the lab's .222 via
     vboxnet0, not enabled at boot; `down` removes interface, config, key and public key.
     The production tunnel isn't read beyond its name or touched. `lab.override.toml` now
     replaces the VM's peers with `crash-lab` (`lab/mkconfig.py` supports
     `[[wireguard.peers]]` with `public_key_file`). Applied and confirmed as a real peer
     change under the rollback guard. `lab/test-wg-lab.sh`: crash routes 10.120.0.1 via
     wg-lab (route guard ok); tcp/22 open; SSH over the tunnel arrives from 10.120.0.2;
     VM wg0 handshake recent, endpoint = crash on vboxnet0; ping to 10.120.0.1 dropped by
     the host input chain (only tcp/22 on wg0, as in production). crash's wg-lab handshake
     time needs root (`sudo lab/wg-lab.sh status`).
   - Known behaviour: confirm restarts wg0, so peers' sessions are void until they
     re-handshake (seconds; WireGuard retries on its own). The first test right after the
     confirm timed out in that gap; the test now waits up to 60 s for tcp/22.
   - **Confirm only over the tunnel (2026-12-01).** `confirm` refuses unless the SSH
     session's source (lib/session.sh) is inside the `[wireguard].address` network, with
     a message naming the tunnel address to use; the timer stays armed. It now enables
     the unit, records the phase and prints the result first, then hands wg0 over
     (`wg-quick down` pending, `systemctl start wg-quick@wg0`) in a transient PID-1 unit
     `vanityhost-wg-handover`, so a session dropping in the stall can't stop it halfway;
     if the unit fails to start, the pending copy is brought back up and logged at
     auth.crit. `lab/vbox-lab.sh run` takes `VH_LAB_VIA=<tunnel address>` (route guard).
     `lab/test-04-wireguard.sh` now confirms over crash's wg-lab: snapshot `03-firewall`
     has no key, so cases 1-3 carry the VM key from snapshot `04-wireguard` (in memory,
     over SSH stdin, never printed or written on crash) so wg-lab's peer key matches.
     New case 4: no carried key (apply generates one), a confirm from a new plain SSH
     session from .217 is refused; timer, pending state and pending wg0 unchanged, /etc
     and the unit untouched. All four cases pass: case 1 confirm session from 10.120.0.2,
     output order confirmed → handing → now run by the unit; case 3 rollback 133 s by the
     VM journal (earlier runs 121 s; crash's polls were also slow, 11-15 s apart, so
     likely a slow VM; the case 3 journal was gone after case 4's restore; watch it).
     Case 3's timing is now two checks on the VM's monotonic journal: the rollback unit
     starts 120-125 s after apply (systemd's timer), and the rollback completes within
     180 s (the restore itself). Re-run: started 120 s, complete 121 s (restore 1 s).
6. **Firewall: stale honeypot replies dropped unlogged (2026-12-01).** Production fix
   2026-12-01 (stale honeypot replies were paging honeypot-egress), now in the template:
   `iifname "honeynet" tcp flags & (syn|ack) != syn drop` just before the HONEY-OUT log
   rule, with production's comment. Golden diff against the fresh 2026-12-01 snapshot:
   67 identical, 4 accepted (rendered only), 3 differ: the same three as before
   (honeycreds placeholder, the HOME comment, defcon.toml explicit keys); the new rule
   matches.
7. **Phase 05-incus: done in the lab (2026-12-01).**
   - Packages `incus-base` (not `incus`: that one pulls QEMU, swtpm and virtiofsd for
     VMs), `incus-client`, `dnsmasq-base` (the bridges' DHCP/DNS; only a Recommends) and
     `apparmor`. Units: `incus.socket` and `incus-startup.service` enabled (Debian's
     incus.service is socket-activated, "indirect"). /etc/subuid and /etc/subgid get
     `root:1000000:1000000000` (production's map); a different root range is refused.
   - Storage pool (dir; another driver refused), `incusbr0` (address, NAT per config, no
     IPv6), `honeynet` (NAT always off), default profile (autostart, snapshot
     schedule/expiry, root disk, eth0 on the backnet). Each key compared, only differing
     ones set. Snapshot schedule lives on the default profile (production has it per
     container; same effect).
   - `lab/test-05-incus.sh`, from snapshot `04-wireguard`: 1. apply + checks + a smoke
     container per bridge: DHCP in the right net; unprivileged (idmap Hostid 1000000,
     init runs as uid 1000000 on the host; files on disk stay uid 0 because Incus uses
     idmapped mounts); backnet reaches the internet via NAT; honeynet has no egress.
     2. second run 0 changed, incus not restarted (idempotency-check now watches incus).
     3. reboot: an autostart container is running again, bridges and the 3 vanityhost
     tables + `inet incus` back. All pass (re-run with the masks). Snapshot `05-incus`
     taken (with the masks).
   - `incus-user.socket` and `incus-user.service` (Debian's per-user daemon for the
     `incus` group) are stopped and masked: admin access is root via sudo only. Checked by
     test case 1 and by lab/idempotency-check.sh (masked and inactive before and after
     the second run).
   - Accepted state difference (tools/golden-diff.py `STATE_ACCEPTED`, printed as a NOTE
     until STATE.txt is compared): snapshots.schedule/expiry on the default profile, not
     in each container's own config as in production.
8. **Phase 06-logmon: done in the lab (2026-12-01), not committed yet.**
   - `phases/ct.sh` (shared with 07-roles): container create with eth0 on a bridge at a
     static address (an existing one elsewhere is refused, never renumbered), packages,
     file push compared by content/mode/owner with the previous file kept for restore,
     unit enable.
   - 06-logmon: container `logmon` on the backnet; rsyslog + logrotate; 10-receive.conf,
     srchost.json, logrotate for remote_dir, the local caps; remote_dir root:adm 0750.
     `rsyslogd -N1` before any restart (on failure the previous files go back); restarts
     only what changed (HUP for srchost.json alone). defcon stays in 08.
   - **Bug found by the reboot case, fixed here:** at boot rsyslog started before eth0 had
     its address, the bind to the receiver address failed, and rsyslog ran on
     without a listener (active, receiving nothing). New drop-in
     `rsyslog.service.d/vanityhost.conf` (After/Wants network-online.target; the image
     enables systemd-networkd-wait-online). golden-diff: rendered only. **Production's
     logmon has no such drop-in in the snapshot (the collector doesn't capture
     rsyslog.service.d), so it may have the same latent fault after an irc reboot.**
   - `lab/test-06-logmon.sh`, from snapshot `05-incus`: 1. apply; listener on the
     backnet address only; perms; raw lines whose header claims host www: from the host
     filed under its hostname, from an unlisted container under unknown/, from a
     honeynet container at the honey address opencanary -> honey/opencanary.log and a
     forged sshd line -> honey/untrusted.log (program honey-untrusted); files root:adm
     0640. 2. second run 0 changed, nothing restarted on the host or in logmon. 3. reboot:
     logmon back and receiving. All pass. Snapshot `06-logmon` taken.
   - **Listener without address= (2026-12-01).** 10-receive.conf's imtcp input now binds
     every address in the container (eth0 and lo only); the network-online drop-in stays
     as belt and braces. Test case 4: reboot with the drop-in removed → still receiving,
     so each fix holds alone. Cases 1-4 pass (case 1 checks the wildcard listener and
     that logmon has only eth0 and lo). golden-diff: accepted hunk for the listener line
     (both snapshot copies of 10-receive.conf) until production gets the fix. Snapshot
     `06-logmon` retaken.
   - **Production fix set, not applied:** `~/cluster_docs/fixes/2026-12-01-logmon-listener/`
     (README, install-on-irc.sh, undo-on-irc.sh, the drop-in). Install shows the diff,
     backs up inside logmon, rsyslogd -N1 before the restart (failure: all put back, no
     restart), checks the wildcard listener and After=. Dry-run in the lab against a
     production-like logmon: install, re-install ("already installed"), undo (twice), and
     the -N1 failure path (rsyslog not restarted).
9. **Phase 07-roles: done in the lab (2026-12-01).**
   - Lab safety first: the lab rendered production's real names. `lab.override.toml` now
     sets the site to example.com with `[site].tls = "internal"` (new setting; Caddy's
     local CA via `local_certs`, no ACME traffic; production keeps `"acme"` and renders
     unchanged), the DNS secondaries to crash's lab address (NOTIFYs stay on vboxnet0),
     dns-search and DMARC to placeholders. `lab/mkconfig.py` takes list values and keys
     the base leaves at their defaults (they must exist in config.example.toml). The
     lab render contains none of the real domain, ACME/SOA/DMARC addresses or HE
     secondaries. Snapshot `06-logmon` refreshed (01-base /etc/hosts, 02 dns-search,
     03 secondaries re-applied and confirmed).
   - Built: host and container common (forwarding, heartbeat, caps), honey (decision 20;
     eth0 moves to the backnet only while packages install, OpenCanary stopped), ns
     (named-checkconf/-checkzone before `rndc reconfig`/`reload`), www (decision 21;
     `caddy validate` before reload), forwards (one API PUT when they differ). znc waits
     znc (decision 27). Every container's baseline (`phases/ct.sh`): resolved without
     LLMNR/mDNS (decision 25). Firewall template: broadcast/multicast dropped unlogged in
     `bridge isolate` (decision 26). Caddyfile: the security-headers snippet (decision 28).
   - `lab/test-07-roles.sh` (from `06-logmon`): 1. behaviour from crash (www https + HSTS,
     no Server, apex redirect, Debian caddy 2.6; ns SOA + AXFR; honey FTP banner, login
     attempt at logmon, venv, honeycreds filled, no egress; znc.conf = the secret, TLS
     over the lab tunnel; a 404 with HSTS and no Server; heartbeats from all);
     2. idempotent, nothing restarted in the containers; 3. venv drift repaired;
     4. a fake caddy v2.8.4 refused; 5. reboot; 6. no FWD-DROP DPT=5355 and none for
     multicast/broadcast for 5 min (before the drop-in: 144 DPT=5355 lines in one
     minute), a unicast block still logged. All six cases pass (case 5 re-run after a
     test-only fix: it expected four containers, there are five with znc).
   - Bugs found on the way: provisioning set honey's eth0 network and address in two
     calls (Incus rejected the first, the container stayed stopped): now one call;
     OpenCanary start is awaited (first port listening); 01-base fed install_content
     through a pipe, so its /etc/hosts change wasn't counted.
   - Found and fixed (decision 28): Caddy's own 404s carried neither the configured
     headers (no HSTS) nor the `-Server` removal; production likely too.
10. **Internal canary (decision 22): done in the lab (2026-12-01).** Role `canary`, required
    (config.py check and render refuse it disabled; `tools/test-render-variants.py`: full,
    honey/znc off and the minimal logmon + canary variant render, canary-off and logmon-off
    are refused). Backnet .230, OpenCanary 0.9.10 in the honey environment (shared
    install helpers), fake SSH, SMB (Samba full_audit, decoy share), MySQL, an HTTP admin
    page; apt timers and nmbd masked; provisioning on a dynamic address because the
    firewall keys on .230. Firewall: `bridge isolate` lets any backnet source reach it,
    WireGuard may reach it, it may reach only logmon:514 and DHCP; anything else is
    CANARY-OUT. `lab/test-07-roles.sh` case 7: a probe from www logged with www's address,
    one over WireGuard with crash's tunnel address; the canary reaches only logmon:514.
    **A non-existent backnet address gives no FWD-DROP** (the plan expected one): the
    prober's ARP fails ("No route to host") and nothing is bridged, so sweeps of empty
    addresses are invisible to the firewall; the canary is what catches them. All seven
    07 cases pass. Snapshot `07-roles` retaken.
11. **Phase 08-defcon on defcon 0.4.1: done in the lab (2026-12-01).** defcon 0.4.1
    (`~/Rust/defcon`, source tarball in `~/cluster_docs/defcon/`): the doctrine (decision 30),
    no built-in trusted list, `internal`/`containers` keys, 12 unit tests. The phase pins
    the binary by sha256 (`[defcon].binary_file`, `binary_sha256`), validates the config
    with `--replay /dev/null` before a restart, creates a placeholder secrets file only if
    none exists (never printed). The lab runs it with `--dry-run` (`[defcon].dry_run`):
    nothing is ever sent. `lab/test-08-defcon.sh`: canary hit -> DEFCON 1, www -> ns block
    -> DEFCON 2, canary egress -> DEFCON 2, useradd -> DEFCON 2, an untrusted sshd login
    line -> DEFCON 1, no multicast/broadcast alerts; idempotent; a wrong sha256 refused.
    Rebuilt after `honey-internal` became DEFCON 1 (decision 30); cases 1 and 3 re-run.
    Snapshot `08-defcon` taken.
12. **Production fix set written, not applied:** `~/cluster_docs/fixes/2026-12-01-canary-defcon/`,
    the order of decision 29: (1) resolved drop-in, (2) isolate link noise, (3) Caddy
    headers, (4) the canary, (5) defcon 0.4.1; each with an undo, each refusing if its
    target changed since the 2026-12-01 snapshot. Not dry-run in the lab (the scripts check
    production's file hashes); parts 4 and 5 follow the code the lab tests exercise.
13. **clusterwatch in the repo (2026-12-02). `components/clusterwatch` is the source of truth
    from now on.** Imported with `git subtree add` at v0.1.6 **with its history**, from a
    scrubbed copy of `~/Rust/clusterwatch` (every commit's real domain became example.com and
    the WireGuard interface wg0; check-private is clean on all of them; `~/Rust/clusterwatch`
    itself is unchanged), then 0.1.7 from `fixes/2026-12-02-scroll` (same scrub) and 0.1.8
    as separate commits. 0.1.8: every site value (title, ssh host and arguments, WireGuard
    interface and unit, heartbeat source and key) is read at startup from `--config FILE` or
    `~/.config/clusterwatch/config.toml`; no config = exit, unknown keys refused;
    `clusterwatch.example.toml` tracked, the real values in the git-ignored
    `components/clusterwatch/clusterwatch.toml` (ssh_host still `irc` until production has
    the viewer user); `--check SECONDS` runs every tab without a window. R2 is thereby
    decided for clusterwatch. `~/Rust/clusterwatch` (local git; it has v0.1.7, from its
    update.sh run outside this session) is an older copy, not to be developed further.
14. **Phase 09-viewers: done in the lab (2026-12-02).** The viewers (weblog -w, scopelog,
    honeylog, attackcheck, defconlog, dnscheck + its timer) and sudoers.d/viewers
    (`visudo -cf` before install), templated from the snapshot; the restricted viewer
    user `[viewers].user` (shell /bin/sh, no password, no groups, root-owned home; keys from
    `[viewers].authorized_keys_file`, each forced to `restrict,command="/usr/local/bin/vh-view"`;
    vh-view allows only the installed viewers with validated arguments, logs refusals at
    auth.warning, runs them with `sudo -n`); sshd AllowUsers admin + viewer (`sshd -t`,
    rollback). 01-base now accepts several AllowUsers. `lab/test-09-viewers.sh`: 1. the
    host side; as the viewer over the tunnel dnscheck runs, id/bash/shell syntax/unknown
    flag/paths/no command are refused and logged, port forwarding refused; clusterwatch
    `--check` over wg-lab: all six tabs got lines, a tagged web request and a tagged FTP
    login streamed in; 2. idempotent (idempotency-check now settles 2 s before its marker:
    a reload in the same second as the marker counted against the second run); 3. a keys
    file with its own options refused. All pass. Snapshot `09-viewers` taken. golden-diff
    accepts the AllowUsers and sudoers hunks via `@@{admin_user}`/`@@{viewer_user}`
    placeholders (no real names in the tracked file).
15. **Docs (2026-12-02).** CLAUDE.md rule: docs are part of done. New `docs/`: install.md
    (01–08 short sections, 09 in full: what it installs, how to verify), sysop.md
    (clusterwatch, the viewer user and vh-view), config-reference.md (every clusterwatch key,
    `[viewers]`, `[viewers.dnscheck]`), cheatsheet.md (each viewer, clusterwatch --check,
    phase commands), runbook.md (`vh-view-refused`, whose log line carries the anchor; a
    to-write list for the existing alerts, defcon's rules first), troubleshooting.md,
    developer.md (architecture, writing a phase, adding a container role with ns as the
    example).
    **Doc debt paid (2026-12-02):** runbook.md has an entry for every defcon rule (40, checked
    against defcon's source), the rollback-timer events (`rollback-uplink`, `-firewall`,
    `-wireguard`, `-failed`) and the dead-man switch (`deadman-unreachable`, `-stale`,
    `-defcon`, `-silence`, `-disk`, `-recovered`), each heading its anchor. The alerts carry
    the anchors: **defcon 0.4.2** adds `Runbook: docs/runbook.md#<rule>` to every page and
    DEFCON 3 summary line (local repo v0.4.2, pinned via tools/build-defcon.sh; the canary-defcon
    fix set's part 5 now installs 0.4.2); `phases/revert.sh`'s rollback lines name theirs;
    the dead-man switch on crash needs `~/cluster_docs/fixes/2026-12-02-deadman-runbook/`
    (written, dry-run tested, not applied: `/usr/local/bin/logmon-deadman` is a system file
    on crash). config-reference.md now also covers `[defcon]`.
    **clusterwatch 0.1.9:** `--check` tells OK (lines), QUIET (ssh logged in, nothing to show)
    and FAIL (no connection, or the viewer failed) apart; it exits 1 only on FAIL, and
    tools/install-clusterwatch.sh refuses only then. "Connected" means ssh printed
    "Authenticated to" (LogLevel=VERBOSE in check mode): a stalled tunnel is FAIL, not QUIET.
    Lab: normal (quiet streams pass), an unreachable address, a stalled tunnel and a missing
    sudoers file all classified correctly.
16. **Phase 10-selftest: done in the lab (2026-12-03).** `phases/10-selftest.sh`: `apply` runs
    the passive checks in `tests/passive` (firewall, access, containers, logging end to end,
    defcon, services; 85 checks in the lab), safe on production; records the phase only when
    nothing fails; results in /run. `redteam` runs `tests/active/redteam.sh` (the 2026-11-29
    round: honeypot egress, a new account, a forged honeypot log line, lateral www -> znc, a
    canary hit, a stale DNS secondary; 14 checks), refused unless defcon is in --dry-run or
    VH_SELFTEST_PAGES_OK=1, because the alerts are real. `lab/test-10-selftest.sh`: passive
    all pass; an exposure scan from crash finds exactly the expected ports on every public
    address; the red-team round passes; idempotent; a deleted isolate table is caught and
    the phase isn't recorded. Snapshot `10-selftest` taken.
    Found and fixed on the way: **defcon `user-added` was keyless**, so a second new account
    while the first incident was open was folded into it, unpaged and unnamed (defcon 0.4.2
    now keys it per host and account; 0.4.2 amended, never released). **07's zone serial**
    was rendered from today's date, so a re-run on a new day rewrote the zone and reloaded
    named for a serial alone; now a zone that differs only in its serial is kept, and a
    changed zone gets a serial above the installed one (07 case 9).
    Not automated yet (ROADMAP 1c): F3 host silence (needs 15 min), F4 the dead-man switch
    (runs on crash), DNS secondaries in sync (the lab has no second BIND standing in for HE).
17. **install.sh and the M1 acceptance: passed (2026-12-03).** `install.sh -c CONFIG [--from NN]
    [--only NN] [--no-preflight]` validates the config first (`config.py check`: no FAIL rows;
    a full render), runs preflight on a fresh host, then 01 … 10. The confirms of 02/03/04 are
    never automatic: install.sh stops (exit 3); the operator keeps that session open and runs
    the same command from a NEW session over the path the phase switched to (04: the tunnel).
    That run confirms only if it is that new session (the phase checks; 04: from the tunnel
    net) and the applying session (its sshd pid from pending.env) is still open; otherwise
    nothing is confirmed and the rollback timer fires. `lab/test-install.sh`: a config with a
    FAIL row stops before anything runs; with the applying session closed, no confirm and the
    rollback restores the addresses. **`lab/test-m1-acceptance.sh` from snapshot `clean`:
    ACCEPTED** — install.sh finished in 4 runs (each confirm from a new session with the
    applying one open; 04 over the tunnel), all ten phases recorded, 10-selftest 85/85 inside
    install.sh, the red-team round 14/14, and a second install.sh changed nothing (every phase
    0 changed, no file newer than the marker, no unit restarted, no ssh reload). Snapshot
    `m1-accepted`. install.md now starts with "run install.sh"; the phase sections stay as
    reference.
18. **defcon imported (2026-12-03):** `components/defcon` (git subtree of a scrubbed copy of
    ~/Rust/defcon, v0.1.0-v0.4.2 with dates and messages; domain, home address, public
    addresses and the admin name replaced with the example values in every commit;
    check-private clean over all of them). It is the source of truth; ~/Rust/defcon is frozen.
    `tools/build-defcon.sh` builds from it by default (git archive of the subdirectory);
    the rebuilt 0.4.2 has a new sha256 (the User-Agent string and test lines changed), pinned
    in private.toml, lab.toml and the canary-defcon fix set. 08 and 10 pass with it.
19. Before P1 (2026-12-03, in order): per-install randomisation (ranges, addresses, decoys,
    names, public fingerprint, WireGuard port, address roles; tools/new-config), the digest
    with provider "none" as the default, and one install on real non-lab hardware.
    - **Randomisation lab run 1 (gen-a, 2026-12-03): failed in 07, fixed.** The drawn
      honey profile (windows-sql) had only ftp, telnet, http 8080, mssql, rdp; OpenCanary
      kept the template's ssh/mysql/redis on and refused to start (httpproxy, disabled, also
      on 8080). render.py: the config's honey service list is now the whole set, and a
      disabled module is moved off any port in use. test-new-config checks both over every
      pair. Run 2: 07 passed; 10-selftest failed twice, both fixed: 60-services required
      HSTS and no Server header regardless of the config (gen-a drew `Server: Caddy`, a stock
      Caddy host): it now checks what the config asks for; 70-fingerprint found "Thinkst
      Canary" in pip's download cache in both decoys: 07 installs with --no-cache-dir and
      removes /root/.cache/pip. On that VM, install.sh --from 07: 97 passed, 0 failed.
      Run 3 (fresh VM): **passed** — install.sh in 4 runs, 10-selftest, red team, a second
      run changed nothing, www/404/TLS/AXFR from outside. The honeypot's outside checks had
      not run (a Python 3.12-only f-string, the error swallowed); fixed (read first, a
      failure is a FAIL; banners read with a socket: `timeout … head` lost them) and re-run
      on that install with the new `outside-a` step: ftp 220 Microsoft FTP Service, http
      Microsoft-IIS/10.0, mssql, rdp, telnet: all as drawn, nothing gives it away.
    - **gen-b passed (2026-12-03)** on a fresh VM: install.sh, 10-selftest, red team, idempotent
      second run, outside view (honeypot dev-box: http/8000 Apache 2.4.29, mysql, redis,
      ssh/2222 OpenSSH 7.4p1; www without Server). **compare passed**: headers and honeypots
      differ.
    - **Linux-only decoy profiles (queue item 6, 2026-12-03):** windows-sql (MSSQL, RDP, IIS,
      Microsoft FTP) replaced by db-server (Debian OpenSSH, MariaDB, Apache, vsFTPd);
      test-new-config.py fails a Windows-only service or banner in the pool or in any of the
      40 draws (shown to fail with the old pool). gen-a regenerated from the same input
      (--avoid gen-b): edge-device / it-admin, all 35 drawn items differ from gen-b; the old
      file kept as gen-a.windows-sql.toml.old (git-ignored). **gen-a re-run passed
      (2026-12-03, defcon 0.4.3):** install.sh, 10-selftest, red team, idempotent second run;
      outside: honeypot ftp/21, http/8080 mini_httpd, ssh/22 dropbear, telnet/23; www with
      Server. **compare passed** against gen-b. Randomisation item: lab-complete.
    - **Tests never pass by not looking (2026-12-03):** tests/lib.sh (done_, mark/expect, EXIT
      trap), lab/testlib.sh (case_begin/end, expect, remote_absent, nonempty, finish), exact
      totals in the Python tests; 10-selftest's runner FAILs silent tests. Silent passes found
      and fixed: 70-fingerprint (a failed scan read as "clean"), 60-services (empty port list),
      50-defcon (unreadable ExecStart read as "sends alerts"), 10-firewall/20-access (missing
      files read as "no flush"/"no key"), redteam T1/F1/F2, idempotency-check (failed find or
      journal read as "nothing changed"), test-10/test-install (ssh/sudo failure read as "not
      recorded"), test-02, test-07, test-08, test-digest (refusals without a positive control),
      test-wg-lab, test-new-config (honeypot checks silently skipped, empty www output),
      test-render-variants, test-new-config.py (nothing rendered read as neutral, empty
      compare). On gen-b's install the new self-tests: 97 passed, 0 failed.
    - **Red-team repeats (2026-12-03):** a second round within `suppress_hours` failed
      honeypot-egress and internal-blocked: defcon counted the repeat in memory only. Fixed
      without touching suppression: **defcon 0.4.3** journals a repeat that pages nobody as
      `counted DEFCON <l> <rule> key <k> (xN, incident open | suppressed until …)`, first at
      once then at most once a minute per key with the running total (engine tests: a
      1000-event flood writes 1 line, then 1 at the minute with x1001); its own lines (program
      `defcon`) never match a rule or count as traffic (test, shown to fail without the
      filter; logmon doesn't forward its own journal today, so this is a guard). The red
      team's `alert` passes on a count above what the running defcon showed before the round
      for that rule and key: a page's "seen N×" (a first alert, x1) or a counted line; a
      reminder with no new event doesn't count; neither is a FAIL. Runbook: #counted.
      A round first waits until defcon has written any total still pending from before (≤ 63 s,
      only when a counted line is that recent): two rounds 51 s apart showed a pending total
      would otherwise land after T0 and pass for a detection. Lab (defcon 0.4.3, four rounds
      back to back): round 1 passes on alerts (x1), rounds 2-4 on counted repeats (e.g.
      honeypot-egress x9 was x2, x17 was x13); with no new event both rules give no proof.
    - **Digest lab test passed (2026-12-03, 14 checks)** after fixes: 08 installs python3 for
      rrsync (a Python script; Debian's rsync only suggests python3, so every pull failed with
      "rrsync: not found") and checks `rrsync -h` runs; the pull user's home is the spool (no
      "Could not chdir" on every pull; moved on existing installs). Test fixes: sshd -T
      settings checked one by one (its own order); a "no summary yet" verdict FAILs when the
      pull failed (was a silent pass); "a command is refused" requires rrsync's own refusal;
      wait ≤ 60 s for logmon:22 after a restore. test-10's fresh() places the lab secrets
      (08 now needs the pull key).
    - **The digest (vh-digest, 08-defcon step 6): written (2026-12-03); its lab test passed (above).**
      `components/digest/vh-digest` (stdlib Python, runs on the operator's workstation like
      production's logmon-digest): `[llm].provider = none | ollama | openai-compatible |
      anthropic`, default none (template prose from the numbers; no request). The models get
      counts, rule names and IP addresses only (no log line, URI, user or host name); the
      numbers block is always computed locally; a failing model falls back to the template;
      `style` kept. `tools/install-digest.sh` (user timer, config kept on update). 08-defcon
      step 6: pull user `[defcon].pull_user` (default spool) in logmon, keys from
      `[defcon].pull_authorized_keys_file` forced to `rrsync -ro out_dir`, sshd drop-in
      (AllowUsers, keys only, no forwarding), WireGuard only. `test_digest.py` passes (8
      checks); `lab/test-digest.sh` written, to run with the default lab tunnel.
      Docs: digest.md (new), config-reference, install, cheatsheet, troubleshooting.
    - **Off-box backup (2026-12-03), design approved with decisions and additions A–C
      ([design/backup.md](design/backup.md) §9–§11).** Host: `phases/11-backup.sh` (age, the
      pinned age-plugin-yubikey for YubiKey recipients, the `vhbackup` pull user forced to
      `rrsync -ro`, `vh-backup-export` + timer; four age-sealed secrets files, the outbox
      swapped atomically). defcon 0.4.4: `backup-export-failed` (D2), `backup-overdue`
      (D3, then D2), `backup-export-ok`, `backup-pull` (D5). Puller: `components/backup/vh-backup`
      (pinned restic 0.19.1 per architecture, password_command / 0600 password_file /
      systemd-creds, pull cap, manifest check, plaintext-secret refusal, anomaly alert with
      the snapshot kept, `copy_to` + `require_copy`, retention, subset check, `restore
      --secrets`), `tools/install-backup.sh`, the digest's `backup:` line.
      `phases/restore.sh` (`files` before install.sh, `apply` after). Deviation to note:
      the export reads containers live, not from temporary Incus snapshots (§11.1).
      Tests: `test_backup.py` 27/27, `test_digest.py` 10/10; lab cases 1, 2, 5 passed
      (17 checks); a manual chain on the lab VM (export → restic on crash → paper-key
      decrypt → restore.sh apply, twice: 0 changed). Lab cases 3, 4, 6, 7, 9 need the lab
      tunnel; case 8 (DEFCON 1 rebuild with a new WireGuard key) is manual.
      Docs: install (11-backup, the keys, the puller), sysop (backup, restore), runbook
      (backup-export-failed, backup-overdue, backup-failed, backup-anomaly), config
      reference, cheat sheet, digest.
    - **Backup follow-ups (decided 2026-12-03, 17:00):** the export reads containers
      live (accepted for all containers; design §11.1). **age-plugin-yubikey pinned to
      0.5.1** (2026-04-08, the newest release ≥ 14 days old), built from crates.io with the
      crate checksum pinned (0.5.1 has no Linux binaries); **re-evaluate 0.6.x after
      2026-12-17** (P1 checklist in ROADMAP). Lab case 8 stays manual: **run it once before
      P1** (P1 checklist in ROADMAP, with date and result). Queued, not built:
      **defcon `expected_accounts`**, a list from the config (the backup pull user, the
      viewer user, the digest's pull user …): accounts vanityhost itself creates are logged
      as expected (DEFCON 4) instead of paging `user-added` (DEFCON 2); any other new
      account still pages.
    - **Backup lab run of cases 3, 4, 6, 9 (2026-12-03, 17:00–17:35): stopped, not green,
      not pushed.** Passed: case 3 (6/6), case 4 (every check; its expected count was 6 instead
      of 5, fixed), 6a (export-failed DEFCON 2, old export kept), 6b DEFCON 2, 6c (puller
      backup-failed). Open:
      1. **defcon bug (real, wider than backup): Debian 13's OpenSSH logs `Accepted`,
         `Disconnected` etc. as program `sshd-session`, and defcon's sshd rules match only
         `sshd`** (rules.rs:98). So `backup-pull` never fires on Debian 13; `ssh-login-untrusted`
         and the other sshd rules likely miss real logins too (the red team forges `-t sshd`,
         which hides it). Fix: match `sshd-session` as well, a test with real Debian 13
         lines, and a red-team case that uses a real login. defcon 0.4.5.
      2. 6b's DEFCON 3 check: DEFCON 3 is batched (no immediate line); defcon did log
         `now DEFCON 3` 189 s after the restart. The test must look for that.
      3. 6d failed at "export + pull with 10 site pages" and the run stopped (case 9 didn't
         run): not yet investigated.
      Then case 7, push, the 07 re-run and new 10-selftest snapshot, neon's branch.
    - **defcon 0.4.5 (2026-12-03, evening; priority):** OpenSSH 10 on Debian 13 logs
      logins and auth failures as `sshd-session` (`sshd-auth` installed, silent in the lab);
      every defcon before 0.4.5 matched `sshd` only: **real SSH logins raised nothing**,
      `ssh-login-untrusted` (DEFCON 1) included, on irc too (confirmed by the operator:
      logmon files irc's logins under `sshd-session.log`). Fixed for all sshd rules; `not
      allowed because not listed in AllowUsers` now counts as an auth failure (it matched
      nothing); a test with verbatim OpenSSH 10.0p1 lines; a journal line per backup pull.
      Audit of every program-keyed rule against what logmon receives on Debian 13: only sshd
      was renamed. Red team: **S1, a real login** as the viewer user from the host's public
      address (throwaway key forced to `/bin/true`, the key file restored byte for byte) ->
      ssh-login-untrusted DEFCON 1; **S2, a real pull** by vhbackup -> backup-pull. Lab: 18/18
      (twice). A first round across midnight UTC failed C1 and D1: logrotate moved the files
      under the checks; C1 now polls ≤ 20 s, D1 replays the line it found. Production fix set
      `2026-12-01-canary-defcon`: part 5 now installs 0.4.5 (`05-defcon-045-on-irc.sh`,
      `--dry-run`; refuses unless the new binary and config score a real Debian 13
      untrusted login as DEFCON 1); dry-run in the lab passed; 0.4.4 scores the same line as
      nothing (the control). irc untouched.
    - **Backup export bug found by case 6d (2026-12-03, night):** `mv --exchange NEW current`
      without `-T` treats the existing `current` as a directory to move into, so **every
      export after the first failed** (`FAILED publish`, DEFCON 2 `backup-export-failed` from
      the second night on). Fixed (`mv -T --exchange`, `-T` on the first `mv` too); case 4
      now runs two exports in a row. Not in production (the backup isn't there yet).
      Also: 6b looks for defcon's batched `now DEFCON 3` (≥ 170 s after the restart: the
      overdue timer, nothing else); 6d prints the export/pull output when it fails; an
      unhandled failure in a lab test now prints "stopped early" and the failures so far
      (lab/testlib.sh EXIT trap; before, the run just ended with exit 1, which is how case 9
      never ran); case 9's count was 3 for 2 checks. Lab: cases 4, 6, 9 green.
    - **Two more bugs found by case 7 (2026-12-03, night):** (1) every fresh install with
      `[backup].enabled` failed 10-selftest: the render puts the pull user in AllowUsers from
      01-base on, 20-access expected it only after 11-backup; 20-access now follows the config.
      (2) **A restored site answered 403:** restore.sh's tar overwrote web_root's own mode with
      the staging copy's 0750 (root:root; Caddy runs as caddy). Fixed (`--no-overwrite-dir`:
      web_root keeps 07-roles' 0755). 10-selftest had passed anyway (it accepted any answer
      with the right headers): 60-services now wants a 404 for a missing page and checks the
      caddy user can read web_root (negative control: 0750 -> both FAIL; 0755 -> both PASS).
    - **Lab age is Debian's package** (`lab/lab-age.sh`, apt-verified .deb, 1.2.1-1+b5); the
      upstream binary is gone.
    - **Lab snapshot `10-selftest` re-taken (2026-12-03, night):** from the old one, 05-09
      re-applied (07: 17 changed, the LLMNR drop-ins; 08: defcon 0.4.5; 09: AllowUsers with
      the pull user), then 10-selftest from a restore of the new snapshot: 87 passed, 0
      failed (skips: dry-run, hand-written config, 80-backup before 11-backup); red team 16
      passed (S2 skips: no 11-backup in this snapshot). 07 again: 0 changed.
    - **Merged neon's `cheatsheet-and-updates-design`** (reviewed: every command and code
      reference checked against the tree; check-private clean): cheatsheet fixes and
      `docs/design/container-updates.md`, approved with its §11 decisions. Not implemented
      (waits for the go-ahead; it needs defcon tail persistence first, design §3).
    - **irc checked read-only by the operator (2026-12-03):** logmon holds irc's
      `sshd-session.log` (1556 `Accepted` lines in the current file): production's defcon 0.4.0
      is blind to them, as found. Every login in all rotated files came from crash's tunnel
      address with one key, and once from the phone's: nothing slipped through. The operator
      applies the canary-defcon fix set (defcon 0.4.5) in a later session.
    - **Merged neon's `designs-disk-accounts`** (f514641): `docs/design/disk-alerting.md` and
      `docs/design/expected-accounts.md`, approved. Corrected at merge: the vhbackup entry is
      generated by render.py from `[backup].pull_user` (UID 100-999, `/var/lib/<pull_user>`,
      `/bin/sh`, as 11-backup creates it); a disk CLEAR leaves the level at 3, not 5, for the
      hour after a DEFCON 3 (write_level's hold).
    - **defcon 0.5.0 built and pinned (2026-12-03, night; 045be6d, sha256 423ed171...):** the
      three approved changes. (a) Persistent tail positions: `state_dir/offsets.json`, resume
      after a restart, the rest of `<log>.1` when rotated while stopped; a stop (SIGTERM) and
      every DEFCON 1-3 event or clear save at once (the lab found a restart inside the 1 s
      save interval re-scoring a DEFCON 3 line). (b) Expected accounts: render.py derives the
      list (viewer, the backup pull user, defcon, the digest's pull user, znc; groups);
      wrong host / shell / UID / home still page DEFCON 2, a repeat creation is DEFCON 3,
      new `user-modified` and `user-deleted`. (c) Disk alerting: `phases/13-disk.sh`,
      `vh-diskcheck`, `[disk]`, six rules, the CLEAR path (only its own incident, level
      recomputed, forgery guard), 85-disk, the preflight steady-state warning, the digest's
      disk section. Runbook, config reference, cheat sheet, install, sysop, digest docs.
      Lab: `lab/test-defcon-050.sh` 81 checks green (unpinned build and pinned); from snapshot
      `10-selftest` with 0.5.0 installed by 08: 10-selftest 87 passed, 0 failed (4 skips:
      dry-run, hand-written config, no 11-backup, no 13-disk), red team 16 passed, 0 failed.
      `lab/test-10-selftest.sh` still restores the older `09-viewers` snapshot, which predates
      the LLMNR drop-ins and AllowUsers-with-pull-user: 7 FAILs there (and red team D1), all
      that snapshot's state, not 0.5.0's. Re-take `09-viewers` (or move the test to
      `10-selftest`) next time the lab snapshots are refreshed.
    - **Finding: the lab VM's disk is too small for 7 daily dir snapshots:** use 14%, steady
      state 83-84% (seven full copies of every container). 13-disk reports it as
      `disk-steady-state` (DEFCON 3) and the self-test and preflight warn. Production may be
      the same: measure before 13-disk goes on irc (below).
    - **Production fix-set plan, extended (not a fix set yet; nothing touches irc):**
      1. The canary-defcon set as written (defcon 0.4.5), applied by the operator first.
      2. Then defcon 0.5.1 on irc (0.5.0 plus the container-update rules, which stay silent
         until step 5: `updates_overdue_hours = 0`): the binary (pinned sha below) and defcon.toml with
         `[[expected_accounts]]`/`[[expected_groups]]` rendered from private.toml (the
         production viewer, digest pull user, defcon, znc; the backup pull user only once
         `[backup]` is enabled there), `host_name` = irc's log-source name and
         `disk_overdue_minutes = 0` until step 4. The first start has no offsets.json and
         starts at the end of every log, as 0.4 does: no replay of old lines. Undo: the 0.4.5
         binary and config. Check afterwards: `offsets.json` written, a test useradd of an
         unexpected name in a container pages, `defcon --replay` of the real viewer creation
         is `user-added-expected`.
      3. Before 13-disk: read-only sizes on irc (`df -B1 /`, `du -sxB1` of each container and
         its snapshots), with approval, to see whether the steady state is over 80%. If so,
         the operator decides between a shorter `snapshot_expiry`, smaller containers or a
         higher `warn_pct` before alerting goes live (else DEFCON 3 on day one).
      4. 13-disk on irc (vh-diskcheck, its units, disk.json in logmon), then
         `disk_overdue_minutes = 60` in defcon.toml. Undo: disable the timer, remove the
         files, `disk_overdue_minutes = 0`.
      5. 12-updates on irc, with approval: production's containers have NAT egress
         (`config.py check private.toml`: config.updates PASS), so no proxy. First a read-only
         look (`apt list --upgradable` in each container, `/run/reboot-required` on irc), since
         the first timer run at 03:30 applies every pending security update at once; then
         12-updates apply (its own first run only scans), `updates_overdue_hours = 36`.
         Undo: disable vh-ct-update.timer, unmask the containers' apt timers, remove the
         drop-ins, `updates_overdue_hours = 0`.
20. **Done (2026-12-04): container updates (item 3 of the 2026-12-03 night prompt).**
    `phases/12-updates.sh` and the host's `vh-ct-update` per docs/design/container-updates.md:
    security-only unattended-upgrades in www/ns/znc/logmon (logmon last), every container's
    apt timers masked, canary/honey counted from the host (never updated in place),
    `refresh-canary` rescans, never a reboot. defcon **0.5.1** (efcf418, sha256
    5f4f64d701b0a5abc5f70612ba1489ee84302d3b4f1b9c163002e07b9e755ea1, pinned):
    container-updates-behind, container-update-failed (verify: DEFCON 2), host-reboot-pending,
    updates-check-overdue, accepted from host_name only. Digest updates section, passive
    82-updates, render variants 31, runbook/config reference/cheat sheet/install/digest/sysop.
    Lab: `lab/test-container-updates.sh` 51 checks green (local Debian-Security/Debian repos,
    timer-driven run, needrestart restart, the non-security package left alone, 8/15-day and
    decoy 36/61-day thresholds, reboot-pending, a forged line ignored, znc verify failure with
    the others still updated, decoys unmoved with no egress, digest). It found a real bug:
    held packages (dpkg `hi`) were not counted as pending; fixed. Regressions with 0.5.1:
    test-defcon-050 81 green; from snapshot `10-selftest` with 08 and 12 applied: 10-selftest
    100 passed, 0 failed (skips: dry-run, hand-written config, no 11-backup, no 13-disk), red
    team 16 passed (S2 skipped: no backup). golden-diff: the 12-updates and 13-disk files are
    now RENDER_ONLY (the 13-disk ones were missed in 0.5.0); the 3 remaining DIFFs
    (defcon.toml, nftables.conf, honey's opencanary.conf) were already there at 30b378c and
    are the pending production fix sets.
21. **Done except SR-10 (2026-12-04): the pre-go-live security review** (`.prompts/code.md`
    2026-12-03 night; docs/security-review.md, docs/security-review-results.md). Done:
    - merged neon/security-review-plan and neon/security-static; tools/security-gate.sh
      (cargo audit, gitleaks, pip-audit, check-private, golden-diff masking); the real-event
      coverage harness (lab/test-coverage.sh → tests/coverage/coverage.sh, `10-selftest
      coverage`, lab only), now with a `NONE:` expectation and containment checks.
    - **defcon 0.6.0**: group-modified, password-changed, su-session, sudo-denied,
      sudo-unexpected (`[[expected_sudo]]` rendered), usermod of any account (SR-06/07),
      vh-view-refused (SR-01), honeypot-to-host (HONEY-IN, SR-14), IPv6 link-local FWD-DROP
      as a container (SR-18), the rename guard unknown-log-program with `ignore_programs` and
      `--programs` (SR-15). clusterwatch 0.1.10 (SR-24).
    - logmon's own events reach defcon (20-local.conf, SR-02); ZNC adminlog to syslog (SR-03);
      input chain logs container/WireGuard probes of the host (SR-09), honeynet DHCP only and
      HONEY-IN (SR-14), honeynet without DNS (`dns.mode=none`, `raw.dnsmasq=port=0`, SR-16),
      IPv6 ND-only and IPv4-only egress (SR-18), uplink-only WireGuard/ping accepts (SR-22),
      WireGuard ping to the backnet only (SR-27); spool's own group (SR-17); weblog/honeylog
      through `incus exec` (SR-19); control characters stripped in the viewers (SR-20); host and
      logmon sshd hardening (SR-21, partly); `--locked` builds (SR-23, partly); StrictHostKey
      Checking in the pullers (SR-24); viewer/sudoers hardening (SR-25); short RSA keys refused
      for service accounts (SR-26, partly); limits on honey and canary (SR-29, partly); apex
      requests logged (SR-31); sshd-session/sshd-auth always forwarded (SR-04).
    - SR-05 (auditd + nightly AIDE): **design written, waiting for review** (security-review.md
      §2b) before anything is built. SR-10: design note only (the dead-man moves to the Orange
      Pi with vh-backup).
    - golden-diff against the 2026-12-01 snapshot: 17 files differ, all of them the security
      changes production shares (the "production impact" columns): they become the security
      fix set, after the pending canary-defcon set, or travel with the migration.
    - Lab (2026-12-04, the fixed tree on snapshot `10-selftest`): coverage 51 rows as
      expected plus the containment checks (SR-17/18/19/20), passive self-test 118 passed /
      0 failed, red team 18 passed, `install.sh` re-run idempotent (security-review.md §1.2).
      defcon unit tests 39, digest 18, backup 27, render variants 31.
    - **defcon 0.6.0 released** (21d5263, sha256
      a0aebff0ec6fab220aae2b9f3dff11c1460e39518dc4a3e491f2d7cdd7acdf98, pinned as
      `defcon-0.6.0`; the binary the lab results above ran).
    - **2026-12-04 afternoon** (`.prompts/code.md`, "SR-05 answers and next steps"):
      - SR-05 built as decided: host-only auditd + AIDE after the lab proof (writes from inside
        www and logmon — append, temp file + rename, chmod/chown — are host audit records that
        reach logmon and page); `-e 2` lock as 14-integrity's last step (rule changes: a planned
        reboot, docs/sysop.md#changing-the-audit-rules; a change attempt while locked pages
        DEFCON 2, verified live); AIDE 04:30, idle I/O, dpkg-verified changes accepted, others
        DEFCON 2; results to logmon and the digest. Phases log change windows (vh-phase).
      - SR-08 (dpkg, cron, clock, systemd, Incus, WireGuard, segfaults), SR-11
        (vh-backup-serve), SR-13 (19b-stale: a real stale dnscheck). Remainders: SR-21 viewer
        and vhbackup from WireGuard only (MaxAuthTries accepted; rollback timer for 01's sshd
        reload noted), SR-23 hash-locked OpenCanary venv + absolute age paths, SR-26 admin-key
        warning, SR-27 accepted rest, SR-29 Twisted 26.10.0 (OpenCanary's ==26.4.0 pin
        overridden by the --no-deps hashed install).
      - **defcon 0.7.0 released** (4486dea, sha256
        a811c44cbf1cad05c4291dcaf2fde121277705abb685f45c82c6ccfb917dbfd5, pinned as
        `defcon-0.7.0`); new rules incl. fix-rollback; CRON and polkitd in ignore_programs.
      - Production fix sets (nothing applied, irc untouched, `clustersnap` not run: it logs in
        to irc; staleness checked against the 2026-12-01 snapshot):
        `2026-12-01-canary-defcon` part 5 now installs **defcon 0.6.0** (was 0.4.5; its
        defcon.toml re-rendered, disk/updates overdue 0, no aide key, CRON/polkitd ignored, a
        rename-guard pre-check); new `2026-12-04-security` after it: 5 parts (rsyslog
        sshd-session + logmon local, viewer scripts, Caddy apex log, sshd SR-21 with a 5-min
        rollback timer, nftables with a 3-min rollback timer), sha256 refusal, backups, undo,
        `--dry-run`; lab dry runs and negative tests pass (README "Lab dry runs").
      - Lab (defcon 0.7.0 on snapshot `10-selftest` + every changed phase): coverage every row as expected twice in a row (63 passed, 0 failed, 3 skipped; security-review.md §1.3), passive 115 / 0;
        test-integrity 17/17; redteam 14 passed / 2 skipped; test-09-viewers 24; test-backup 42;
        install.sh re-run 0 changed (01-09); defcon unit 50, digest 22, backup 28, render
        variants 34; security gate 6/6 (pip-audit: only the filed SR-30 advisories; the Twisted ones dropped from the accepted list).
    Open: SR-10 (the dead-man on the puller box; defcon now scores a stopped defcon when it
    returns), SR-08's OOM/module/AppArmor rules, a production fix set for 14-integrity and for
    the honey/canary venv (Twisted), MaxAuthTries after 01's rollback timer.
21a. **Done (2026-12-09/10, `.prompts/code.md` "Wednesday 2026-12-09"):**
    - **Fix-set sequencing bug** (`~/cluster_docs/fixes/2026-12-01-canary-defcon`, not in git):
      on irc parts 1-3 were applied 2026-12-04 and part 4 refused because part 2 had changed
      `nftables-isolate.nft`. Each part now accepts the snapshot state *or* the exact state
      the earlier parts of the set leave (`files/allowed.sha256`: `snapshot|after-N`), and the
      security set's `before.sha256` is the state canary-defcon leaves; both generated by
      `make-hashes.py` from the same edit modules the parts run (`files/edits/*.py`).
      Backups tagged per part, undo requires its own part's result (`undo_check`), the
      security set's restore refuses a file it didn't install; two SIGPIPE races fixed. Lab
      from a production-like state (the 2026-12-04 snapshot mapped onto the lab VM, defcon
      0.4.0, parts 1-3 applied as on irc): canary 1->5 then security 1->5 then every undo in
      reverse: 28/28, 28/28, 30/30 (README "Lab test from a production-like state").
      **canary-defcon stays on defcon 0.6.0** (the tested binary and defcon.toml; 0.7.x needs
      14-integrity's event sources and config, a separate fix set). irc untouched.
    - **neon's verification** (`docs/security-fix-verification.md`, merged 7493ae4): defcon
      **0.7.1** (ad2eaec, sha256 53fc412a…152f, pinned as `defcon-0.7.1`): SR-01 allowlist,
      SR-06/07 (su -l, gpasswd -M/-A/password, privileged GIDs, usermod -g/-U/-L, chsh, exact
      nologin shells), SR-33 (`self_name`, `host:program` ignores), SR-34 (IPv6 from a
      container bridge); SR-18 (ND on the uplink only, canary IPv6 by fixed MAC
      `[roles.canary].hwaddr`); SR-35 (`lib/sshkeys.py`); SR-36 (rsync -e paths); SR-37;
      SR-32 was already fixed (4486dea); SR-28's status cell corrected; forged lines in
      lab/test-08-defcon.sh and lab/test-defcon-050.sh replaced with a real login and real
      useradd. security-review.md §7 has the table.
    - Lab (defcon 0.7.1, clean install.sh from `10-selftest`, snapshot `r9-installed`):
      install.sh re-run 0 changed; passive 129/0; coverage every row as expected (74 passed,
      0 failed, 3 skipped; new rows 2b-su-l, 3b-usermod-gid/-unlock, 3b-chsh,
      3c-gpasswd-M/-A, 3c-groupadd-gid, 18-v6-ula-lateral, 18-v6-ula-host, 21-rename-guard,
      21-own-www); redteam 16/0; test-08-defcon 19; test-defcon-050 81; test-09-viewers 24;
      test-backup 42; defcon unit 52, clusterwatch 3, backup 29, digest 23, sshkeys 9, render
      variants 37. Test fixes found on the way: 10-firewall's CANARY-OUT count (IPv4 + IPv6),
      test-08's out_dir mode (SR-17), coverage 15c (allowlist: 2), 18-v6-canary (a static
      neighbour: ND is dropped now), 21-own-www's pattern; test-coverage.sh now proves the
      outside events reached logmon before the rows look.
    - Merged: neon/ircbot-design (incl. role-template-design; docs only, check-private
      clean). neon/security-static was already in v0.1.
21b. **In progress (2026-12-10): role framework, migration step 0 + the operator's policies**
    (docs/design/role-template.md; every change since: docs/design/role-framework-changes.md, which neon
    reconciles docs/role-developer-guide.md from). Step 0 (fcfb9b0): lib/roles.py, roles/_template,
    tools/new-role, 65-roles, render's roles-check.json, defcon 0.8.0 rules (pin-stale, pin-ok,
    bot-egress), backnet stop-dns-rebind, vh-ct-update pin ages + digest pin lines, gate role checks.
    Policies (7da220e): rule `samples` required and replayed through defcon in the gate
    (tools/role-rule-samples.py, positive control), default-deny egress (`internet` needs a reason and
    keeps deny_private), no NAT on private bridges, every non-decoy role backs up, 65-roles checks
    every running container for database ports beyond loopback. Offline: test-roles 82, test_digest
    40, defcon 53 unit tests, render variants 37, test-new-config 10 (it failed 5 on origin/v0.1:
    52security-only carried comments into containers; fixed), shellcheck clean. defcon **0.8.0**
    built (fcfb9b0, sha256 fc8481ec…5b61) and pinned in private.toml. New coverage rows:
    22-pin-stale, 22-pin-ok, 22-dns-rebind (a fake upstream answering a private address).
    test-08's canary-hit failure (2026-12-09) was the test's fixed Content-Length (fixed, 8aeaee6).
    Addendum (2a4038c): default-deny by default: `network.egress.mode` defaults to "none", the
    template has no allow, and Decision #1 is revised: security updates come through 12-updates
    (apt_proxy or backnet NAT), so apt "auto" needs no role egress; only `updates.self_fetch` does.
    test-roles 85; lab/test-role-updates.sh (a new-role container with no egress gets its updates
    through a proxy and the real vh-ct-update, and logs FAILED stage=update when the path is gone).
    Found on the way: vh-ct-update treated a failed fetch as success (apt-get update exits 0 on
    fetch errors: now `APT::Update::Error-Mode=any`, 14e2282); coverage 6-wg's random failures were
    the key regex (`${PK//[+/=]/.}` never escaped "+": a key with "+" never matched itself);
    65-roles' nesting check misread "unset"; 85-disk was stale after a lab restore's clock jump
    (vbox-lab runs vh-diskcheck after the jump). Coverage rows now wait up to 70 s and report a late
    line (one 9-incus miss in round 2: delay or loss, unknown). Lab (r12-step0b: r10-installed +
    defcon 0.8.0 + 05/08/12 re-applied): selftest 132/0, coverage 77/0 in 4 of 5 runs since the 6-wg fix (the fifth: 9-incus),
    test-role-updates 6/6, red team 16/0, test-08 20, test-defcon-050 81, gate 10/10.
    Since built: 21d.
21c. **Done (2026-12-10): neon's clusterwatch/digest branches merged** (clusterwatch-windows dbd7cf3,
    clusterwatch-reconnect 90dcb49, clusterwatch-digest-tab e5c0153, digest-styles 90a51d5; check-private
    clean). Conflicts: clusterwatch's SR-36 path check (now only where rsync runs: never on Windows, whose
    key paths have backslashes, and only with a heartbeat_remote); test_digest's counts (40). clusterwatch
    **0.1.11**, `rust-version = "1.88"` (the digest hash's `slice::as_chunks`; Debian 13's rustc can't
    build it: rustup stable; the `sha2` switch is queued for neon). Tests: clusterwatch 22, clippy clean
    on Linux and `cargo xwin` (x86_64-pc-windows-msvc), Windows release build OK; test_digest 40.
21d. **Done (2026-12-10): a two-container role builds end to end in the lab** (aba5f35 and the
    commit after it; every change: docs/design/role-framework-changes.md). **The ircbot build goes to neon.**
    - Item 0 (operator decision): a container with internet egress gets one SNAT rule for its own
      address, out of the uplink only, next to its BOT-OUT rules; private bridges never NAT (roles.py
      still refuses nat=true); logmon, the backnet and other bridges are never translated. The other
      five interface questions are decided in role-framework-changes.md ("Interface decisions").
    - Item 1: lib/mroles.py (plan, nft, install steps), 05-incus private bridges (vhp<label>,
      ipv4.nat=false, no IPv6, stop-dns-rebind), the isolate table (SR-27 bridge isolation, pair rules),
      egress rendering incl. SNAT, render's manifest units, 07-roles' manifest driver, 65-roles per container.
    - Addendum 2: neon/role-dev-guide 2cf822b and neon/clusterwatch-sha2 4fc6abd merged (check-private
      clean; toml_edit re-resolved, yanked crates updated); B1 an empty `ss` is a pass (lab case: vcpair-spare);
      B2 forged variants for every role rule sample, multi-line samples for bursts; B3 neutral naming
      (apparmor `usr.local.bin.<role>`, Description = the role); B4 secrets 0600 to the role's service
      account by default, world-readable refused; B5 the NAT refusal text names the SNAT path.
    - **defcon 0.8.0 released** from aba5f35 (sha256 56caef32…1685, pinned): kernel (firewall) lines
      accepted only from host_name, so a container's `logger -t kernel` can't raise FWD-DROP/BOT-OUT/...
      with a forged SRC. Fix sets stay on 0.6.0 (nothing under fixes/ changed; no labtest rerun).
    - Found and reported (not changed): the backnet has Incus bridge NAT (bridge-wide masquerade,
      production too, [backnet].nat=true), contradicting "updates leave via uplink-only SNAT"; the
      image's lxc systemd generator sets NoNewPrivileges=no (and more) for every service in every
      container incl. production's defcon and znc (manifest roles get a zzzz-sandbox.conf drop-in and a
      /proc NoNewPrivs check); defcon raises honey-internal and dns-axfr-denied from opencanary/named
      lines sent by any container.
    - Tests: test-roles 106, render variants 37, test-new-config 10, test_digest 40, defcon 53 unit
      tests, role-rule-samples (control + forged variants), shellcheck clean, example render byte-identical.
      Lab (snapshot **r13-defcon080b**: r12-step0b + defcon 0.8.0 + 07/08 re-applied): selftest 132/0,
      coverage 77/0 on the second run (the first: 3c-gpasswd-A late and 16-defcon-stop's
      "Only running operations" right after restore), red team 16/0, test-08 20, test-defcon-050 81,
      lab/test-roles-pair.sh 16/16 (first try: spare's apt-get update failed upstream; rerun clean),
      test-role-updates 6/6 (it ran the snapshot's pre-Error-Mode vh-ct-update; now uploads the repo's),
      gate 10/10 with pip-audit in the lab.
21e. **In progress (2026-12-10): source binding, licence, docs merge** (third code list + addenda 3, 5, 6).
    - **defcon 0.8.1** (0d60f98, e8232fc, cefc36d; pushed): trusted program names bound to their
      senders (`[program_sources]`, `defcon --programs` prints `bound PROG SENDERS`): host programs
      to the host, opencanary to honey+canary, named to ns, caddy-access to www, znc to znc. A forged
      line raises none of that program's rules; 50-defcon FAILs on one; red team F3; forged variants
      in role-rule-samples. **defcon 0.8.2** (19ee116): such a line, and every honey quarantine line
      (`honey-untrusted`, no longer ignored), is `log-forgery` (DEFCON 2); `canary_name`. Production
      stays on 0.6.0 (the applied fix sets).
    - **nasLogin** (production finding, 2026-12-10): OpenCanary 0.9.10's `basicLogin` skin has no
      redirect.html, so every GET / of the canary was a 500. The example, every profile and the lab use
      nasLogin; `lib/config.py check` refuses other skins; test-07 fetches the page and expects 200.
      The canary-defcon fix set's README notes the live change on irc.
    - `defconlog -N`/`--no-follow` (vh-view takes the lowercase form); logmon has no heartbeat by design
      (defcon-heartbeat is its dead-man): collect-remote.sh's logmon heartbeat grab is a proposal for irc.
    - **R3 decided: Apache-2.0 OR MIT** (28b659b, 2e1e293: LICENSE-APACHE, LICENSE-MIT, Cargo
      `license`, SPDX lines in 102 scripts; templates/ not swept: installed files are golden-diffed).
      Dependency scan: nothing copyleft; webpki-roots (defcon) is CDLA-Permissive-2.0 (Mozilla's CA
      list), epaint_default_fonts (clusterwatch) adds OFL-1.1 and the Ubuntu font licence; nothing vendored.
    - **neon/docs merged** (8e96b8f): install/troubleshooting/migration caught up; docs/security.md,
      docs/architecture.md, CONTRIBUTING, SECURITY (security contact still TODO: the operator's), CHANGELOG.
    - install.sh runs 10-selftest last (not renumbered: state files, docs, fix sets); M1 acceptance not rerun yet.
    - Lab round 9 (r15-defcon082): selftest 133/0, red team 21/0, test-09 26, test-roles-pair 18/18 twice,
      coverage 77/0, gate 10/10. test-07 FAILED: the page checks wanted 200 but nasLogin answers 302 to its
      page; znc.conf content (the test predated SR-03's adminlog line); refresh-canary rc=1 (its fixed MAC
      got the canary's old .230 lease back, where CANARY-OUT drops apt). All three fixed.
    - **Lab round 10 (r15-defcon082), green:** selftest 133/0, red team passed, test-07 all 9 cases (62),
      test-09 26, test-roles-pair 18 twice, coverage 77/0, gate 10/10. v0.1 pushed, main fast-forwarded.
    - **Round 11 (local v0.1, NOT pushed; stopped 2026-12-10):** merged code/ircbot-merge (defcon 0.8.3
      pinned) and code/nnp (zzzz-sandbox.conf for defcon.service and znc.service; 60-services checks
      /proc NoNewPrivs); artefact arch keys fixed (addendum 8 bug 1). Results: test-roles 108/0;
      test-log-loss 16/16 (nothing lost, 13 s late after a logmon restart: 3c-gpasswd-A was most
      likely late, not lost); **test-backnet-snat FAIL** (Incus still masquerades with nat = false);
      ircbot lab stopped at its config check (bot_channels a list, fixed, not rerun); **M1 FAIL** at
      14-integrity (`systemctl enable --now auditd.service`). Snapshot r16-defcon083 was taken after
      the M1 failure: invalid. Fix sets 2026-12-10-nnp, -dhcp-range, -backnet-snat drafted in
      ~/cluster_docs/fixes, not lab-tested. Branches: code/panel (CSR flow, defcon 0.8.4, peers_key),
      code/r11 (addendum 8 bugs 2-4). Report: .prompts/reports/code-2026-12-10-round10-merges.md.
    - **Round 12 (2026-12-10):** M1 **ACCEPTED** (6 checks, all 14 phases; auditd's failure didn't recur
      and couldn't be reproduced: unit_enable_now now FAILs with systemctl's output, the unit state and
      its journal, and goes on if the unit ends enabled and active). test-backnet-snat: the
      "masquerade" was Incus's forward hairpin rules and the observer a nat chain (test fixes); then 3
      FAILs, all fixed in 4f9c7a6: ns is SNAT'd to its own address (the NOTIFY rule; test), replies
      counted as "elsewhere" (test), and a product bug: refresh-canary/honey reinstall restarted the
      decoy on a DHCP-pool address with OpenCanary enabled (opencanary lines from an unbound sender:
      log-forgery on defcon >= 0.8.2): now disabled while provisioning. ircbot lab: no apt proxy behind
      the [updates].apt_proxy it sets (a stand-in now, 1e45521).
    - **Round 13:** test-backnet-snat green (23). ircbot lab: ircbot.service SIGSYS (tokio runtime built
      after the strict seccomp filter: epoll_create1; fixed 650c6be, measured in the VM). ircbot backup.sh:
      6 FAIL (sealed-count/meta.tsv, restore mode 0600 vs 0640, test path/count), fixed 78096a3. M1 FAIL:
      unattended-upgrade held the dpkg lock and pkg_install (called under `|| true`) reported the failed
      apt as "installed" (fixed 5d507e1: lock wait, exit checks, verification; containers too).
    - **Round 14:** M1 **ACCEPTED** with those fixes. The ircbot lab still ran a stale binary (it built only
      when missing; fixed 0a446af). Rerun with the fresh binary: the bot runs (seccomp fixed), the restore
      leaves both units active; NOT green yet: the test's `incus list ircbot` matches ircbot-fetch too
      (state 'RUNNING\nRUNNING'), passive.sh flags systemd-resolved's 127.0.0.53 stub in the ircbot
      container (allow or disable: a policy call), backup.sh's plaintext positive control greps bot.db while
      the row is likely still in the WAL, and one restore check doesn't print (8 of 9). v0.1 NOT pushed.
    - **Rounds 16-21 (2026-12-11, operator decisions):** manifest role containers run no
      systemd-resolved (static resolv.conf; none without allow_dns_host); NoNewPrivileges drop-ins for
      caddy, named and rsyslog in every container; anti-spoofing on every container NIC (Incus MAC and
      IPv4 filtering; IPv6: bridge isolate's first rule drops all of it, since Incus's ipv6_filtering
      needs br_netfilter, which would send bridged traffic through the inet chains); the pair policy
      amended (mTLS across a trust boundary); tarssh pinned at v0.7.6-vh.1 (tools/build-tarssh.sh,
      reproducible). Lab: M1 ACCEPTED (af0a15d), ircbot lab 18/18, ircbot backup 22/22,
      lab/test-antispoof.sh 16/16 (forged IPv4, MAC, ARP arrive with the filters off, none with them on).
    - **v0.1 pushed** at this commit (was cb25867).
    - Branches: code/rsyslog-resume (forward action resumeInterval 2 s, max 30 s; uncommitted, lab
      numbers pending); code/tarpit (neon/tarpit merged; firewall half, random-seed rotation, logmon spool
      export, security.md section, log cap, roles/tarpit/tests/lab.sh; up to date with v0.1; NOT
      lab-run); code/panel (neon/panel 68444f0 merged after review, its hook seeded a wrongly named
      revocation file: replaced by seeding from the host's lists; up to date with v0.1; panel lab not run).
    - NNP measured: Debian's caddy and named units don't set NoNewPrivileges; rsyslog's does, but the lxc
      generator overrides it; all run with NoNewPrivs 0 (decision for the operator).
    - Fix sets: 2026-12-10-honeynet-dns drafted (honeynet DNS off; canary IPv6 MAC rules + uplink-only
      ND, MAC pinned); backnet-snat accepts its file as a base (either order). Production-copy harness
      for the four 2026-12-10 sets: scratchpad labsim12/ (not run yet).
    - New fix sets (not lab-tested): 2026-12-10-tarpit (4 parts: logmon quarantine for the tarpit,
      the container, the firewall under a 3-minute rollback, optional rotation) and 2026-12-10-defcon08
      (0.8.3 with a dry run listing unknown programs, unbound senders and quarantined lines, each an
      alert after the upgrade). honeynet-dns and backnet-snat keep the tarpit's include line; backnet-snat's
      undo accepted only one of its two files (fixed). labsim12 now runs the tarpit set too (with
      crash-side outside checks); not run yet. Integrity set: not built (needs lab measurements).
    - Branch `code/ircbot-merge` (worktree, not merged into v0.1, not lab-tested): neon/role-dev-guide-2,
      neon/ircbot with defcon 0.8.3 (manifest programs bound via logging.programs[].containers), TOML
      role keys, ircbot-fetch DNS hardening + seccomp bind fix (addendum 4); DHCP pools on every bridge
      (addendum 7 item 3); [backnet].nat = false with per-address uplink SNAT + lab/test-backnet-snat.sh
      (third list item 4). defcon 0.8.3 not built or pinned.
    - Still open: the lost coverage line (3c-gpasswd-A), NoNewPrivileges vs the lxc generator (+ fix set
      2026-12-10-nnp), fix sets dhcp-range and backnet-snat (after nnp), labtest rerun for the canary
      README, addendum 4 lab run, addendum 7 items 1-2 (neon's panel round 2 report not in yet).
22. Next: P1 (the pilot customer) per docs/ROADMAP.md; the production fix sets are waiting to be applied.
23. After P1: **P2, customer console** (added to `docs/ROADMAP.md` 2026-11-30). A restricted
   viewer user (`restrict,command="vh-view"`; the dispatcher allows only
   `weblog -w -n N`, `attackcheck N`, `dnscheck`, `status`, with validated arguments;
   sudoers limited to those scripts), WireGuard viewer peers firewalled to host SSH only,
   clusterwatch `operator`/`customer` profiles with the customer profile set by the
   server, heartbeat over SSH instead of rsync on every platform, a Windows build
   (cross-compiled on crash or on a GitHub Actions runner) whose WireGuard button only
   opens the WireGuard app, distribution via GitHub Releases. Code signing: R10. Every script stays
   shellcheck-clean (`shellcheck` on bash, `-s sh` for sh parts) before it's committed.

## Open questions

From `docs/ROADMAP.md` ("Decisions needed from the operator"). Each row gives the
roadmap's suggested default; none is decided yet.

| # | Question | Suggested default | Blocks |
|---|----------|-------------------|--------|
| R2 | defcon/clusterwatch: move into this repo or submodules | **decided and done: `components/`** (defcon 2026-12-03, clusterwatch 2026-12-02; `~/Rust/*` frozen) | M1 phase 08-defcon, release track. Note: defcon 0.4's built-in `trusted` default holds the real home IP; scrub it before it enters this repo |
| R3 | License | **decided 2026-12-10: Apache-2.0 OR MIT** (LICENSE-APACHE, LICENSE-MIT, SPDX headers) | nothing (visibility stays the operator's decision) |
| R4 | CMS admin access path for WireGuard clients: split-horizon DNS in ns, or hosts entries | split-horizon view in BIND for 10.20.0.0/24 | M3 |
| R5 | Default passive FTP range size | 50 ports | M2e ftp role |
| R6 | Do customer sites get their own Incus project (separate quotas/limits) | not in v0.2; revisit with M3 | M2c / M3 |
| R7 | Pilot site: static + form handler, or WordPress | decide with the customer | P1 |
| R8 | Off-box backup tool/target for customer installs | restic to object storage | P1 |
| R9 | Pilot server: address block or single IP | check before ordering | P1 (single IP pulls M2b in) |
| R10 | Code signing for the Windows clusterwatch build | unsigned + `SHA256SUMS` for the pilot; decide before wider distribution | P2 distribution |
