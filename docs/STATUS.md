# vanityhost — status

Last updated: 2026-12-12T23:20:00-05:00.
Entry point & doc map: `CLAUDE.md`. Append-only decisions: `docs/DECISIONS.md`. Round-by-round log: `docs/HISTORY.md`. Milestones: `docs/ROADMAP.md`. Reference snapshot: `~/cluster_docs/` (`configs/2026-11-29`, `STATE.txt` 2026-11-30T03:33Z).

## Current state

- **Core step 1: DONE** (`2026-12-12T23:19:25-05:00`, Decision 58).
- **`v0.1` (local, unpushed; merge `1ba8903` + this docs commit):** Merged `neon/tarpit` (`f1439db`, containing `neon/core-1` `0d80190`) into `v0.1` (`79a7503` → `1ba8903`) with operator go-ahead (`2026-12-12T23:18-05:00`). `git diff --stat f1439db 1ba8903` is empty (byte-identical to the lab-verified tree); `origin/v0.1` remains at `8fe31a6`. Carries: rsyslog resume settings (`2 s` / max `30 s`), `defcon 0.8.7` (`59/59` tests, SYN-only `FWD-DROP` split, source-bound `tarssh` + `tarpit.service` watch), strict `65-roles` resolver check (live verified on `tarpit`), YaLt `v0.2.0` handover, `tools/new-config` `--avoid` `node_id` fix + `--seed` (0/1,000 failures), per-container anti-spoofing & syslog hostname-forgery proof (`test-antispoof.sh` **52/52**, redteam **36/0/1**), and hardened `roles/tarpit` (`tarpit-lab` **24/24**, M1 with tarpit **ACCEPTED 6/6**, idempotent, flood test verified with `ForwardToSyslog=no` + `imjournal` rate limit). `ircbot` stays dormant (off by default, Decision 54).
- **Decisions settled (`2026-12-12`, Decisions 53–58):**
  1. `neon/status-split` merged into `v0.1` (`79a7503`, Decision 53).
  2. `ircbot` stays dormant in `v0.1` until core is done (Decision 54).
  3. Log transport Option C: dated `v0.1` exception (plaintext TCP + anti-spoofed source IP; Part 4 anti-spoofing checks passed `52/52` + `36/0/1`; mTLS for logs deferred to `v0.2` behind Role CA gate, Decision 55).
  4. In-depth independent `logmon` security review is the **closing task before `v0.1` is pushed** (Decision 56).
  5. `defcon 0.8.7` pinned for source-bound `tarssh` handling and `tarpit.service` watch (Decision 57).
  6. Core step 1 (`neon/core-1` + `neon/tarpit`) merged into local `v0.1` (`1ba8903`, Decision 58).
- **Review history (2026-12-12):** `neon/integration` `fb6ea69` was neon's self-review; the first independent review is Claude's report (`.prompts/reports/claude-2026-12-12-role-ca-review.md`, findings 1–5 parked).
- **Production (`irc`):** untouched by lab runs. Still runs `defcon 0.4.0` + canary-defcon parts 1–3.

## Live branches & worktrees

| Worktree / Branch | Commit | Base / Ancestry | State | Notes |
|---|---|---|---|---|
| `~/vanityhost` (`v0.1`) | *(HEAD)* | ahead of `origin/v0.1` (`8fe31a6`) | local merge (`1ba8903` + docs), unpushed | Core step 1 merged (go-ahead 2026-12-12T23:18-05:00) |
| `main` | `b41f445` | `origin/main` | behind `v0.1`, untouched | Fast-forward after final core acceptance & push |
| `neon/tarpit` | `f1439db` | merged into `v0.1` (`1ba8903`) | **merged** | Retained (do not delete); core + tarpit + `defcon 0.8.7` |
| `neon/core-1` | `0d80190` | merged into `v0.1` via `neon/tarpit` (`1ba8903`) | **merged** | Retained (do not delete); core-only step 1 |
| `neon/status-split` | `a47f485` | merged into `v0.1` (`79a7503`) | **merged** | Retained (do not delete) |
| `~/vanityhost-neon` (`neon/integration`) | `fb6ea69` | `8fe31a6` | **frozen record of parked work**, untouched | Parked `code/panel`, `neon/ircbot-mtls`, `vh-role-ca`/`lib/ca.sh`, `08724d9` |
| `code/tarpit` | `a50e35f` | merged via `neon/tarpit` (`b8b93b8`) | **read-only**, untouched | Original tarpit branch |
| `code/r16` | `cd0d26f` | ahead 1 of `8fe31a6` | unmerged | `antispoof-vm.py` positive-control retry (superseded by `0d80190`) |
| `code/wip-labsim12` | `0039da0` | ahead 18 of `8fe31a6` | WIP, unmerged | Production fix-set simulation harness (out of scope for core) |
| `code/panel` | `9880159` | diverged | **parked** | Parked until core is done (Decision 50) |

## Open items (core)

- **Honeypot (and other internet-driven containers) log-flood check:** same class as tarpit Finding 2 (`ForwardToSyslog=yes` bypassing journald `LogRateLimitBurst`); mechanism may differ (`opencanary` may not log via journald). Not yet checked.
- **`tarssh v0.7.6-vh.2` (`--version` mismatch):** `v0.7.6-vh.1` prints `0.7.5-vh.1` on `--version`; push the fork tag and re-pin (needs operator go-ahead).
- **`NoNewPrivileges` vs LXC generator decision:** pending operator decision (blocks `dhcp-range` and `backnet-snat` fix sets).
- **Remaining core work:** lost coverage line `3c-gpasswd-A`; `dhcp-range` and `backnet-snat` fix sets; canary README lab rerun; SR-10; AIDE installer side; recovery proofs (`age-plugin-yubikey` re-evaluation after `2026-12-17`).
- **Closing task before `v0.1` push (Decision 56):** in-depth independent `logmon` security review (`.prompts/parking-lot.md`).
- **Open roadmap decisions (`R4`–`R10`):** tracked in `docs/DECISIONS.md`.

## Next (in order)

1. **Core step 2:** lost `3c-gpasswd-A` line; `NoNewPrivileges` vs LXC generator decision (**operator, pending**); `dhcp-range` and `backnet-snat` fix sets after it; canary README lab rerun; SR-10.
2. **Step 3:** AIDE installer side.
3. **Step 4:** Recovery proofs (`age-plugin-yubikey` re-evaluation after `2026-12-17`).
4. **Step 5:** Final M1 acceptance from `clean` (plus idempotency second run).
5. **Closing:** In-depth independent `logmon` security review (Decision 56).
6. **Push:** Push `v0.1` *(needs explicit operator go-ahead)*.
