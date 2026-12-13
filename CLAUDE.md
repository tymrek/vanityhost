# vanityhost

An installer that turns one config file into a hardened, observable host for small
("vanity") websites on old hardware: the example.com cluster, made reproducible.
Owner: see `AUTHORS`. Use standard technical terms; don't simplify.
Real names, addresses and paths for the production cluster: git-ignored `private.toml` and
`docs/private/production.md`.

## Where things live (authoritative doc map)

Read `docs/STATUS.md` first at the start of every session.

| File | Authoritative for |
|---|---|
| `CLAUDE.md` | Session entry point, safety rules, gotchas, and doc map |
| `docs/STATUS.md` | Current one-page handoff: state, live branches/worktrees, open items, next steps (update after every change) |
| `docs/DECISIONS.md` | Append-only decision log (1–50+, `R1`–`R10`); supersede by number, never edit past entries |
| `docs/HISTORY.md` | Chronological round-by-round narrative of completed work (archive of old `STATUS.md`) |
| `docs/ROADMAP.md` | Core finish line and milestones (`M0`–`M3`, `P1`–`P2`, release track) |
| `docs/runbook.md` | Alert-by-alert response procedures (anchor targets for every `defcon` alert and rollback event) |
| `docs/security.md` · `docs/security-review.md` · `docs/security-review-results.md` | Threat model, security layers, pre-go-live review plan, and verification results (`SR-01`–`SR-37`) |
| `docs/role-developer-guide.md` | Packaging and hardening single- and multi-container manifest roles (`roles/`) |
| `docs/install.md` · `docs/sysop.md` · `docs/config-reference.md` · `docs/cheatsheet.md` | Operator install, day-to-day operations, full config schema, and everyday commands |
| `.prompts/parking-lot.md` | Parked work and out-of-scope ideas (not touched until promoted by the operator) |

## Reference: the as-built system this generalises

- `~/cluster_docs/` — the source of truth for how things are actually built:
  - `configs/<date>/configs/` — live config snapshot pulled from irc (nftables, rsyslog,
    Caddy, BIND, OpenCanary, defcon, units, viewer scripts) + `STATE.txt`
    (Incus containers, forwards, snapshots, live ruleset).
  - `fixes/2026-11-29-*` — every hardening change, with install scripts. Each is a lesson:
    log-spoofing (source-IP naming + honeypot quarantine), lateral (bridge-family
    isolation), deadman, host-silence (heartbeats), log-management (caps, DNS flood),
    viewers, clusterwatch.
  - `CHEATSHEET.md` and the reference PDF (file name in `docs/private/`) — operations reference incl. gotchas.
- Components already written (Rust): defcon 0.8.8 (`components/defcon` in this repo since
  2026-12-03; 0.4 added the dnscheck
  rules, 0.4.1 the DEFCON doctrine and no built-in trusted list, 0.4.2 runbook anchors in
  every alert, 0.4.3 rate-limited `counted` lines for repeats that page nobody, 0.4.4 the backup rules, 0.4.5 Debian 13's `sshd-session` (before it, real logins on Debian 13 raised nothing), 0.5.0 persistent tail positions, expected accounts and disk alerting with self-clearing disk incidents (13-disk), 0.5.1 the container-update rules (12-updates); 0.6.0 the security-review rules (groups, passwords, su, unexpected sudo, vh-view, HONEY-IN, the rename guard `unknown-log-program`); 0.7.0 file integrity and SR-08 (auditd records, change windows, AIDE, systemd/Incus/WireGuard/segfault/clock rules, backup-pull exit status); 0.7.1 the 2026-12-09 verification fixes (vh-view allowlist, su -l, gpasswd -M/-A, privileged GIDs, chsh, host-scoped ignores, IPv6 from a container bridge); 0.8.0 the role framework's rules (`pin-stale` from vh-ct-update's PIN-STALE, `bot-egress` from `BOT-OUT:`) and kernel (firewall) lines accepted only from the host (released 2026-12-10, aba5f35); 0.8.1–0.8.3 `[program_sources]` sender bindings and `log-forgery` (DEFCON 2); 0.8.6 SYN-only TCP `FWD-DROP` classification (`internal-stale` / `internal-stale-burst`) and `serde` 1.0.230 (0.8.4 and 0.8.5 are parked builds on `neon/integration` not contained in 0.8.6); 0.8.7 `tarssh` source-bound `tarpit-activity` (DEFCON 5) + `tarpit.service` watch (DEFCON 3); 0.8.8 `honey-log-throttled` / `web-log-throttled` (DEFCON 3) + trusted SSH `Failed publickey`→`Accepted` correlation; production still runs 0.4.0 until the canary-defcon fix set is applied),
  YaLt (formerly `clusterwatch`, moved to standalone `tymrek/YaLt` v0.2.0 in `tools/install-yalt.sh`, `components/clusterwatch` removed with history kept in git); Python: `logmon-digest`, `logmon-deadman`; bash viewers incl.
  `dnscheck` (`fixes/2026-11-30-*`). Every source tarball is kept in `~/cluster_docs`.
- `~/Rust/defcon` and `~/Rust/clusterwatch` are local git repositories (no remote), their
  history rebuilt from those tarballs, one tagged commit per release; both are now frozen:
  the current defcon source is `components/defcon` here (subtree import with scrubbed history),
  and the viewer client moved to `tymrek/YaLt`. Build defcon with `tools/build-defcon.sh`
  (from a clean commit; pins the sha256 in private.toml). Update scripts must not move or
  delete the source directory: that would take `.git` with it.
- Snapshots: `clustersnap` on crash writes `~/cluster_docs/configs/<date>/`; use the newest
  one as the golden-diff reference.

## Decisions so far

- **License (R3, 2026-12-10): Apache-2.0 OR MIT**, the licensee's choice (`LICENSE-APACHE`,
  `LICENSE-MIT`). Every contribution is dual licensed the same way, with no other terms. New
  `Cargo.toml`s get `license = "MIT OR Apache-2.0"`; new Python and shell entry points an
  `SPDX-License-Identifier: MIT OR Apache-2.0` line in their header comment. Nothing copied in
  may carry an incompatible licence (no GPL code linked or vendored).
- **Docs are part of done.** A phase, role or feature is not done until its docs are: every
  change updates the relevant guide, the config reference and the cheat sheet in the same
  commit, and every alert, page and lockdown event names its runbook entry (the alert text
  carries the doc anchor, e.g. see docs/runbook.md#<event>).
- Host OS: **Debian stable (13) only for v1**, x86_64 and arm64. Containers are Debian
  regardless. Preflight checks are written distro-agnostic so Ubuntu LTS is a later add.
- Shape: Incus system containers (dir storage) on one host; nftables `inet` + `bridge`
  tables; WireGuard-only admin; per-service containers (www Caddy, ns BIND hidden primary,
  logmon rsyslog+defcon, optional honey OpenCanary on an isolated no-NAT bridge, optional ZNC).
- Installer: shell scripts first (idempotent, `set -euo pipefail`, shellcheck-clean), a
  Rust CLI may come later.
- v0.1 goal: a lab VM comes out matching the example.com snapshot from one config file.
- **Security first, in documented layers** (operator, 2026-12-11): "Lean towards security. Even
  if it means more complexity, I want anyone trying to break in thinking this is absolutely
  labyrinthine, with golden documentation of exactly how." Every layer is tested (selftest,
  red team or lab) and documented where an operator will find it; each fix set and role
  names its layers in its README. Same-host pairs: topology only when both sides have the
  same trust; **mTLS on top** when one side handles untrusted input or faces the internet.
  Every container NIC is anti-spoofing filtered (MAC, IPv4, IPv6).
- **Tests never pass by not looking** (2026-12-03): a test that ran zero checks, or fewer
  than it expects, is a FAIL; every loop over checks has an expected-count assertion; a
  swallowed error is a FAIL; a check that passes on absence proves the looking happened
  (sentinel, positive control, `remote_absent`). See docs/developer.md#tests-never-pass-by-not-looking.

## Plan (in order)

1. `config.example.toml` — every hard-coded value in the snapshot becomes a setting
   (domain, IP block/gateway/NIC, per-role IPs, home IP, WG peers, DNS secondaries,
   alert channels, roles on/off).
2. `preflight.sh` — read-only, pass/fail table, changes nothing (kernel features, ports,
   IPs, reachability, admin SSH key present before lockdown, disk, RAM, clock).
3. Lab: VirtualBox VM on crash (`lab/vbox-lab.sh`) with a fake /29 on a host-only
   network (198.51.100.216/29); snapshot `clean` before every phase test.
4. `phases/01-harden … 10-selftest`, one at a time, templated from the snapshot.
   Firewall and WireGuard phases early: mistakes there lock people out.
5. `tests/` — the 2026-11-29 red-team checks as an automated final phase.

## Repo layout

```
config.example.toml  preflight.sh  phases/  templates/  components/  tests/  docs/  lab/  lib/
```

## Safety rules (hard)

- **Never touch production without explicit approval in the same message**: no `ssh irc`,
  no commands against the production /29 (real addresses: git-ignored `private.toml` and
  `docs/private/production.md`), logmon, or the live containers. Reading `~/cluster_docs`
  is fine.
- **No real infrastructure values in tracked files.** Use the 198.51.100.216/29
  placeholders (same last octets), and keep real values in `private.toml` or
  `docs/private/`. The pre-commit, commit-msg and pre-push hooks (`.githooks/`) enforce
  this.
- Never print or commit secrets: WireGuard private keys, Discord token/webhook, ntfy topic,
  ZNC passwords. Templates use placeholders.
- `sudo` on crash, the operator's WireGuard tunnel on crash (`[admin].workstation_wg_interface`,
  default `wg0`; real name in `docs/private/production.md`) and system files on crash: ask first.
- The lab VM is disposable: test there, restore its snapshot freely.

## Gotchas learned the hard way

- zsh on the operator's machines: quote remote globs; long sequences go in bash scripts.
- Debian 13's OpenSSH 10 logs logins and auth failures as `sshd-session` (and `sshd-auth`), only
  the listener as `sshd`. defcon < 0.4.5 matched `sshd` only and was blind to real logins; the
  red team didn't notice because it forged `logger -t sshd` lines. Test detections with real
  events (a real login, a real pull), and parse with verbatim lines from the target distro.
- `eval "$(ssh-agent -s)"` starts a second, empty agent; programs started from that shell
  lose the operator's keys. Use `ssh-add` with the existing agent.
- named.conf changes need `rndc reconfig`; a restart before that serves the old config
  (production sent NOTIFYs to the transfer server for 7 minutes on 2026-11-29).
- Running binaries: upload as `.new` and `mv` over (else "text file busy").
- Incus bridges NAT by default (breaks source-IP trust); same-bridge traffic skips the
  `inet` forward chain and Incus bridge ACLs — use a `bridge` family table.
- Incus dir-storage snapshots freeze and copy whole containers: keep logs capped.
- `wg syncconf <(wg-quick strip …)` drops a PostUp-loaded key and kills the tunnel.
- An authoritative-only DNS host open to the world gets used for reflection: firewall it to
  its secondaries, and don't log every query.
- Prebuilt Rust binaries from newer distros may need a newer glibc than the target has.
- Uncommitted work in a `/tmp` scratchpad worktree is lost when the worktree goes; commit to a branch before leaving a session (`code/rsyslog-resume`'s `resumeInterval`, lost 2026-12).
