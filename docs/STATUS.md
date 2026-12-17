# vanityhost — status

Last updated: 2026-12-17T00:58-05:00.
Entry point & doc map: `CLAUDE.md`. Append-only decisions: `docs/DECISIONS.md`. Round-by-round log: `docs/HISTORY.md`. Milestones: `docs/ROADMAP.md`. Reference snapshot: `~/cluster_docs/` (`configs/2026-11-29`, `STATE.txt` 2026-11-30T03:33Z).

## Current state

- **`v0.1` local (fast-forwarded to `7022d94`, then this docs commit on top): core step 2 + the pre-merge security fixes MERGED LOCALLY, READY TO PUSH (operator go-ahead)** (`2026-12-17T00:58-05:00`, Decisions 68–70, report `.prompts/reports/code-2026-12-17-merge.md`, local). Fast-forward of `code/core-2-fixes` (22 commits over `7434ab9`: `neon/core-2`'s 7 and the fixes' 15, no merge commits). On `v0.1`: every offline suite passes (render-variants 54, backup-untar 78, test-roles 109, …), shellcheck 92 scripts clean, security gate **10/0**; no lab rerun (product code identical to the lab-verified `54a69a0`; only DECISIONS/HISTORY/STATUS differ). **`origin/v0.1` is still `7434ab9`: nothing pushed.** The push and the `v0.1` advisory (Decision 65) go together, on the operator's word.
- **Core step 1: DONE & PUSHED** (`origin/v0.1` == `7434ab9`, operator pushed `2026-12-13T01:05-05:00`, Decision 62).
- **Core step 2: COMPLETE, merged locally into `v0.1` on 2026-12-17 (see above):**
  - **Decisions 59–62 recorded** (`docs/DECISIONS.md`, `CONTRIBUTING.md`): Option B global `NoNewPrivileges=yes`, repo public since `2026-12-10` with no PRs accepted `"until we are into creating containers"`, step 4 recovery proofs wait for the operator's YubiKey (in the mail), and Decision 62 amending Decision 56 (in-depth `logmon` review closes the `v0.1` **release**, no longer blocking pushes).
  - **NoNewPrivileges Option B implemented:** global `/etc/systemd/system/service.d/zzzz-nnp.conf` (`NoNewPrivileges=yes`) in every container with one-time `ct_baseline` restart, per-unit `vh-tarpit-spool.service.d/zzzz-sandbox.conf` (`PrivateNetwork=yes`), fail-closed empty-allowlist proof check in `tests/passive/30-containers.sh` (`66/66` services on default 6 containers, `75/75` services on tarpit 7 containers), 3 `while read`/`incus exec`/`ssh` stdin-swallowing fixes (`30-containers.sh`, `lab/test-backup.sh`, `phases/restore.sh`), and updated `docs/security.md`, `docs/runbook.md#nonewprivileges-selftest`, `docs/cheatsheet.md`.
  - **Tarpit provisioning OOM fixed (release blocker):** reproduced `1/12` OOM-kills (`rc=137`, `Memory cgroup out of memory: Killed process ... (apt-get)`) and `12/12` pids fork rejections under `128MiB`/`64` (`apt-get` peaks at `~240 MiB`); fixed `mrole_unit`, `role_honey`, and `role_canary` in `phases/07-roles.sh` + `ct_verify_memory_limit` in `phases/ct.sh` + live cgroup `memory.max` check in `tests/passive/65-roles.sh` so limits apply strictly after provisioning and before any service starts/exposes (`12/12` fresh runs with `0` OOMs, `0` fork rejects, `memory.max = 134217728`).
  - **`honey` & `www` log-flood bypass fixed (`defcon 0.8.8`):** both used unbounded `imfile` bypassing `journald`/`imuxsock` (measured `898 lines/s` / `3.31 MiB` in 10 s on `honey`, `9,163 lines/s` / `61.6 MiB` in 10 s on `www`). Bounded with pure rsyslog RainerScript (`600 lines/min` + `2 MiB/min` on `honey`, `1,200 lines/min` + `4 MiB/min` on `www`), local `RotatingFileHandler` (`4 × 50 MiB`) on `honey`, and neutral counted `RATE-LIMIT status=engaged/summary suppressed=N` summaries alerting `defcon 0.8.8` (`DEFCON 3` `honey-log-throttled`, `web-log-throttled`, runbook anchors added, `0` quarantine lines).
  - **`attackcheck` & `defcon 0.8.8` SSH refused-then-accepted false alarm fixed:** both now correlate per connection (`(ip, port)` / PID) so a trusted client offering a refused key before an accepted key yields `0` failures (`attackcheck` offline `7/7` + live lab `0` vs `1` positive control; `defcon 0.8.8` `61/61` unit tests + `cargo audit` clean, SHA-256 `c00b0bf26c4b175916cc4880dbccdb9ae7eff82c41881d7350d2c2afafb41e1d`). Untrusted IPs still alert `DEFCON 2` immediately.
  - **`3c-gpasswd-A` proved late, not lost:** 5 steady-state lab trials delivered in `212–1,306 ms` + post-`logmon`-`rsyslog`-restart trial delivered in `201 ms` (`0/6` lost; `coverage.sh`'s `70 s` timeout + `resume_interval_s = 2` hold).
  - **End-to-end verification of `neon/core-2` from `clean`:**
    - Default `lab/lab.toml`: M1 **ACCEPTED (6/6)**, passive `172/0/3`, red-team `36/0/1`, idempotent (`0 changed`), Option B `66/66`, `test-antispoof.sh` **52/52**.
    - Tarpit-enabled config: M1 **ACCEPTED (6/6)**, passive `195/0/2`, red-team `36/0/1`, idempotent (`0 changed`), Option B `75/75` + `vh-tarpit-spool` `PrivateNetwork=yes`, `tarpit` `memory.max=134217728` + `0` OOMs, `test-antispoof.sh` **62/62**.
- **Core step 2 pre-merge fixes, finish (`2026-12-17T00:35-05:00`, report `.prompts/reports/code-2026-12-16-core2-lab.md` § Finish): STOPPED on the anti-spoof flake rule** (Part 3 "only the branch flakes"):
  - Tarpit from `clean` at head: M1 ACCEPTED, passive 198/0/2, red team **52/0/1** (keyed F4), idempotent; antispoof 62/62 ×3.
  - Control `a84dc9d` (scratch worktree, removed): M1 ACCEPTED, 36/0/1, 195/0/2; antispoof **6/6 clean** (3 fresh, 3 after 2 red-team rounds).
  - Branch after 2 red-team rounds: **3/3 clean** with F4, **3/3 clean** with F4 skipped (VM copy only; re-push verified, `redteam.sh` sha256 `c58319b1…` = committed). Branch total 15 runs, 2 failed, both on the one 2026-12-16 install; that install ran the **same product code** as the passing ones. Per-run state (conntrack, neigh, fdb, isolate counters) captured before runs 7–18: nothing unusual.
  - **Operator decision needed:** accept the harness diagnosis (then: v0.1 **release blocker**, harness reliability, since the log-transport mTLS exception rests on it) or instrument `lab/antispoof-vm.py` to catch the flake with its state.
  - Security gate **10/0** (pip-audit installed by the operator): 8 advisories in the OpenCanary pins, all the filed SR-30 set. **SR-30 reachability (lab, import + call trace of the real opencanaryd, one real client per enabled decoy):** pyasn1 is **loaded** (via `service_identity`) and urllib3 (via `requests`), **neither reached** (0 calls after startup). Proposed SR-30 wording: "loaded, not reached"; no severity change.
  - Decision 67: `private.toml` pins defcon 0.8.8; agents ask before editing `private.toml`.
- **Earlier entry: core step 2 pre-merge fixes, LAB VERIFIED with two gaps (`2026-12-16T22:28-05:00`, report `.prompts/reports/code-2026-12-16-core2-lab.md`, local)** on `code/core-2-fixes` (HEAD after this entry; unmerged, unpushed). **Stopped and reported** on an anti-spoof harness flake (out of scope):
  - Default `lab/lab.toml` from `clean`: M1 **ACCEPTED (6)**, passive **175/0/3**, red team **36/0/2**, idempotent (0 changed), antispoof **52/52**, `lab/test-backup.sh all` **57/57** (case 7 restore incl. the site's symlinks via `site-links.tsv`, `25fb967`); apex 301 carries HSTS, nosniff, Referrer-Policy, no Server (live `curl -sI`).
  - Tarpit config from `clean` (F4 at `884bbfc`): M1 **ACCEPTED (6)**, passive **198/0/2**, red team **51/0/1**, idempotent. F4's alert check was satisfied by an unrelated www alert (my mistake); fixed in `6082ee9` (keyed per source, expect 16) and rerun on the same install: **52/0/1**, DEFCON 2 `internal-blocked` for honey and for the tarpit. Antispoof **61/62, 58/62, 62/62** (3 runs): only filters-off positive controls failed, no filters-on failure, no harness frame dropped by the new rules (kernel log) → parked as a harness flake.
  - Lab fix: `private.toml` pinned defcon 0.8.7 while core-2's `lab/lab.toml` had 0.8.8; `mkconfig.py` reverted it. `private.toml` now pins 0.8.8 (`c00b0bf…`), old pin kept as a comment.
  - **Not verified:** tarpit run from `clean` at `6082ee9`; preseed install (reworded file; `clean` predates it); the 7-column `meta.tsv` and role symlinks in the lab (no role backs anything up in either lab config; offline only); backup on the tarpit config (`test-backup.sh` has no config option); pip-audit (`pipx` missing).
- **Earlier entry: core step 2 pre-merge fixes, CODE DONE on `code/core-2-fixes` (off `neon/core-2` `a84dc9d`; unmerged, unpushed), LAB NOT YET RUN** (`2026-12-16T21:15-05:00`, Decision 63, neon's 2026-12-13 review):
  - Finding 1 (CRITICAL) + 4 (HIGH), `7817436`: new `vh-untar` (bounded, validated tar extraction from a container: byte cap, member names, no host symlinks, `O_NOFOLLOW|O_EXCL` under `dir_fd`, hardlinks/devices/FIFOs skipped and counted); `vh-backup-roles` and `vh-backup-export` use it; every container stream capped (`[backup].max_stream_mib`, default 1024); manifest hashes regular files only; exact-name `incus list` everywhere (7 call sites); `phases/restore.sh` refuses symlinks in sealed parts. Offline `tools/test-backup-untar.py` 78/78 (31/78 on `a84dc9d`: reproduces findings 1 and 4).
  - Finding 3 (HIGH) + 6 (MEDIUM), `3a047d8`: `bridge isolate` default deny on every non-backnet bridge (honeynet: ARP only, rest `FWD-DROP`); apex 301 imports `(security_headers)`. `884bbfc`: red-team F4 (honey ↔ tarpit, expect 15).
  - License hygiene, `22ddf9f`: SPDX on 5 tarpit scripts; preseed header.
  - Offline: every suite in CONTRIBUTING passes (render-variants 54, backup-untar 78, test_backup 29, digest 44, test-roles 109, …); shellcheck 92 scripts clean; security-gate 9/1 (the 1 = `pip-audit` not installed on crash, unchanged).
  - **Expected lab deltas vs the core-2 baseline:** passive +3 in both configs (80-backup +2, 60-services apex +1) → `175/0/3` and `198/0/2`; red-team default `36/0/2` (F4 skip), tarpit `51/0/1` (F4 +15). Report: `.prompts/reports/code-2026-12-16-core2-fixes.md` (local).
- **Production (`irc`):** untouched by lab runs. Still runs `defcon 0.4.0` + canary-defcon parts 1–3.

## Live branches & worktrees

| Worktree / Branch | Commit | Base / Ancestry | State | Notes |
|---|---|---|---|---|
| `~/vanityhost` (`v0.1`, local) | ff to `7022d94` + the merge-docs commit | ff of `code/core-2-fixes` over `7434ab9` | **ready to push (operator go-ahead)** | Core step 1 + step 2 + pre-merge fixes (Decisions 63–70) |
| `origin/v0.1` | `7434ab9` | pushed `2026-12-13` | public, unchanged | Core step 1 (Decision 62); the fix isn't public yet |
| `code/core-2-fixes` | `7022d94` | off `neon/core-2` | **merged** into `v0.1` (local, 2026-12-17T00:58-05:00) | Retained (do not delete) |
| `neon/core-2` | `a84dc9d` | off `7434ab9` | **merged** into `v0.1` (local, 2026-12-17T00:58-05:00) | Retained (do not delete) |
| `main` | `b41f445` | `origin/main` | behind `v0.1`, untouched | Fast-forward after final core acceptance & release |
| `neon/nnp-options` | `1a6b531` | off `7434ab9` | superseded by `neon/core-2` | Option A/B/C prototype record (Decision 59 accepted Option B) |
| `neon/tarpit` | `f1439db` | merged into `v0.1` (`1ba8903`) | **merged** | Retained (do not delete); core + tarpit + `defcon 0.8.7` |
| `neon/core-1` | `0d80190` | merged into `v0.1` via `neon/tarpit` (`1ba8903`) | **merged** | Retained (do not delete); core-only step 1 |
| `neon/status-split` | `a47f485` | merged into `v0.1` (`79a7503`) | **merged** | Retained (do not delete) |
| `~/vanityhost-neon` (`neon/integration`) | `fb6ea69` | `8fe31a6` | **frozen record of parked work**, untouched | Parked `code/panel`, `neon/ircbot-mtls`, `vh-role-ca`/`lib/ca.sh`, `08724d9` |
| `code/tarpit` | `a50e35f` | merged via `neon/tarpit` (`b8b93b8`) | **read-only**, untouched | Original tarpit branch |
| `code/r16` | `cd0d26f` | ahead 1 of `8fe31a6` | unmerged | `antispoof-vm.py` positive-control retry (superseded by `0d80190`) |
| `code/wip-labsim12` | `0039da0` | ahead 18 of `8fe31a6` | WIP, unmerged | Production fix-set simulation harness (out of scope for core) |
| `code/panel` | `9880159` | diverged | **parked** | Parked until core is done (Decision 50) |

## Open items (core)

- **Push `v0.1` + publish the advisory (Decisions 65, 70):** needs the operator's go-ahead; draft `.prompts/reports/advisory-draft-2026-12-16-v0.1-backup.md` (untracked; fill in the patched commit when pushing).
- **RELEASE BLOCKER: anti-spoofing harness reliability (Decision 69):** instrument `lab/antispoof-vm.py` (NIC state between `set_filters(False)` and the send; wait for the re-plug, not a fixed 2 s), then N consecutive clean runs. The log-transport mTLS deferral rests on it. (Moved from the parking-lot row of 2026-12-16T22:25-05:00.)
- **RELEASE GATE: docs sweep, hands-on install and operate (Decision 71, ROADMAP "v0.1 release gates"):** includes neon's docs audit, the preseed rewrite (Decision 66) and the runbook walk-through with real alerts.
- **`v0.1` advisory (Decision 65, operator 2026-12-16T21:22-05:00):** yes, a GitHub security advisory + the CHANGELOG `### Security` entry once the fix is pushed. Draft: `.prompts/reports/advisory-draft-2026-12-16-v0.1-backup.md` (untracked). **Publishing needs a separate go-ahead.**
- **Preseed rewrite (Decision 66):** rewrite `lab/vbox/debian13-preseed.cfg` from Debian's sources only (no lines from VirtualBox's GPLv3 template), in the **pre-release docs sweep**.
- **`pip-audit`:** installed by the operator (2026-12-16T22:38-05:00); security gate 10/0.
- **Anti-spoof flake:** not attributed to the branch (Decision 68); its fix is the release blocker above.
- **SR-30 wording:** "loaded, not reached" with the 2026-12-17 lab evidence, at the next SR-30 change.
- **Step 3 — Integrity (AIDE) installer side:** after lab measurements.
- **Step 4 — Recovery proofs (waits for YubiKey, Decision 61):** DEFCON 1 rebuild (case 8), YubiKey & paper-key restores, and `age-plugin-yubikey` `0.6.x` re-evaluation (after `2026-12-17`).
- **Production fix sets (already in `v0.1` / `neon/core-2`, only live rollout remains):** `dhcp-range` and `backnet-snat` (do not depend on `NoNewPrivileges`), `2026-12-10-nnp`, and the `canary-defcon` / `2026-12-04-security` README `labtest/` re-run in `~/cluster_docs/fixes/`.
- **SR-10 (off-box dead-man on puller box):** open, design only (`docs/security-review.md:850`); requires always-on puller hardware + independent off-box ntfy/Discord credentials (not lab-only).
- **`tarssh v0.7.6-vh.2` (`--version` mismatch):** `v0.7.6-vh.1` prints `0.7.5-vh.1` on `--version`; push fork tag and re-pin (needs operator go-ahead).
- **Closing task before `v0.1` release (Decision 62, amending Decision 56):** in-depth independent `logmon` security review (`.prompts/parking-lot.md`).
- **Open roadmap decisions (`R4`–`R10`):** tracked in `docs/DECISIONS.md`.

## Schedule (operator, 2026-12-16T22:28-05:00)

- **Saturday 2026-12-19, evening:** neon's independent **logmon security review** (Decisions 56, 62); Claude writes its task file before then (scope: the parking-lot row of 2026-12-12T20:28-05:00).
- **Tuesday 2026-12-22:** the YubiKey should arrive.
- **Wednesday 2026-12-23:** YubiKey setup → **step 4**, the recovery proofs (Decision 61); reminder in the chat for 20:10 EST.
- **Docs sweep:** after core; hands-on (Decision 71).

## Next (in order)

1. **Push `v0.1` and publish the advisory** *(needs explicit operator go-ahead; Decisions 65, 70)*.
2. **Step 3:** AIDE installer side.
3. **Step 4:** Recovery proofs *(waits for the operator's YubiKey, Decision 61; `age-plugin-yubikey` re-evaluation after `2026-12-17`)*.
4. **Step 5:** Final M1 acceptance from `clean` (plus idempotency second run).
5. **Closing:** In-depth independent `logmon` security review (Decision 62).
6. **Push & release:** Push final `v0.1` / fast-forward `main`, tag, and announce `v0.1` *(needs explicit operator go-ahead)*.
