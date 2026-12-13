# vanityhost — status

Last updated: 2026-12-12T22:53:00-05:00.
Entry point & doc map: `CLAUDE.md`. Append-only decisions: `docs/DECISIONS.md`. Round-by-round log: `docs/HISTORY.md`. Milestones: `docs/ROADMAP.md`. Reference snapshot: `~/cluster_docs/` (`configs/2026-11-29`, `STATE.txt` 2026-11-30T03:33Z).

## Current state

- **`v0.1` (`79a7503`, local, unpushed):** Merged `neon/status-split` (`a47f485`) with operator go-ahead (`2026-12-12T20:31-05:00`, Decision 53); `origin/v0.1` remains at `8fe31a6`. `ircbot` stays dormant in `v0.1` (off by default, Decision 54). `roles/tarpit` is not in `v0.1` yet.
- **`neon/core-1` (`0d80190`, ready for review/merge):** Merged `v0.1` (`79a7503`); carries rsyslog resume settings (`2 s` / max `30 s`, 66 s outage proof), `defcon 0.8.6` (M1 **ACCEPTED 6/6**, idempotent), strict `65-roles` resolver check (Debian 13 glibc 2.41 verified), YaLt `v0.2.0` handover (`test-09-viewers.sh` **26/26**), `tools/new-config` `--avoid` `node_id` fix + `--seed` (0/1,000 seed failures; fixed seeds `134`, `183`, `958`), per-container anti-spoofing & syslog hostname-forgery proof across all 5 default non-logmon containers (`test-antispoof.sh` **52/52**, redteam **36/0/1** incl. 15 `F1b` checks), core-only docs, and operator Decisions 53–56.
- **`neon/tarpit` (branched off `neon/core-1` `0d80190`, ready for review/merge):** Merged `code/tarpit` (`a50e35f`) cleanly (1 conflict resolved in `tools/test-render-variants.py`, 52/52); verified `code/r11` (`6363199`) has zero dependency on the pending `NoNewPrivileges` decision; bumped **`defcon 0.8.7`** (`59/59` tests, 0 clippy/audit warnings, Decision 57) for source-bound `tarssh` (`tarpit-activity` DEFCON 5 / `log-forgery` DEFCON 2) and `tarpit.service` watch (DEFCON 3); hardened `tarpit` (`roles/tarpit/README.md`, `MemoryMax=96M`/`TasksMax=32`, `ForwardToSyslog=no` + `imjournal` + `ACCEPT` drop so `LogRateLimitBurst=100/10s` genuinely caps `logmon`, isolated decoy provisioning `mrole_provision_net`, `03-firewall` rotation idempotency, bounded `vh-tarpit-rotate` / `vh-tarpit-spool`). Lab-verified: `roles/tarpit/tests/lab.sh` **24/24** (`landlock=FullyEnforced seccomp=kill`), M1 acceptance from `clean` with `tarpit` enabled **ACCEPTED (6/6)** (passive **173/0/2** incl. `65-roles` live resolver row & 4/4 `passive.sh`, redteam **36/0/1**, second `install.sh` **0 changed, 0 newer files**), and flood test (`1,200` concurrent + `760` churn → `1024` cap held, `tarssh` ~5.0–9.0 MiB / container `26.59 MiB`, host SSH `0.699s`, `www` `0.074s`, `ns` `0.023s`, `defcon` real-time DEFCON 2 positive control in `5.30s`, `Suppressed 749 messages`, `275` `CLOSE` lines / `116K` on `logmon`).
- **Decisions settled (`2026-12-12T20:20–21:13-05:00`, Decisions 53–57):**
  1. `neon/status-split` merged into `v0.1` (`79a7503`).
  2. `ircbot` stays dormant in `v0.1` until core is done.
  3. Log transport Option C: dated `v0.1` exception (plaintext TCP + anti-spoofed source IP; Part 4 anti-spoofing checks passed `52/52` + `36/0/1`; mTLS for logs deferred to `v0.2` behind Role CA gate).
  4. In-depth independent `logmon` security review is the **closing task before `v0.1` is pushed**.
  5. `defcon 0.8.7` pinned for `tarssh` source-bound handling and `tarpit.service` watch.
- **Review history (2026-12-12):** `neon/integration` `fb6ea69` was neon's self-review; the first independent review is Claude's report (`.prompts/reports/claude-2026-12-12-role-ca-review.md`, findings 1–5 parked).
- **Production (`irc`):** untouched by lab runs. Still runs `defcon 0.4.0` + canary-defcon parts 1–3.

## Live branches & worktrees

| Worktree / Branch | Commit | Base / Ancestry | State | Notes |
|---|---|---|---|---|
| `~/vanityhost` (`v0.1`) | `79a7503` | ahead 1 merge of `origin/v0.1` (`8fe31a6`) | local merge, unpushed | Merged `neon/status-split` (go-ahead 2026-12-12T20:31-05:00) |
| `main` | `b41f445` | `origin/main` | behind `v0.1` | Untouched; fast-forward after final core acceptance & push |
| `neon/core-1` | `0d80190` | ahead of `v0.1` (`79a7503`) | **M1 ACCEPTED + anti-spoof 52/52 + 0/1,000 seeds**, unmerged | Clean core-only branch (Parts 1–4 complete) |
| `neon/tarpit` | *(HEAD)* | off `neon/core-1` (`0d80190`) + `code/tarpit` (`a50e35f`) | **tarpit-lab 24/24 + M1 ACCEPTED 6/6 + flood verified**, unmerged | Core + `roles/tarpit` + `defcon 0.8.7` (Parts 5–7 complete) |
| `neon/status-split` | `a47f485` | merged into `v0.1` (`79a7503`) | merged | Safe to prune once `v0.1` is pushed |
| `~/vanityhost-neon` (`neon/integration`) | `fb6ea69` | `8fe31a6` | **frozen record of parked work**, untouched | Parked `code/panel`, `neon/ircbot-mtls`, `vh-role-ca`/`lib/ca.sh`, `08724d9` |
| `code/tarpit` | `a50e35f` | diverged from `v0.1` (14 ahead, 12 behind `8fe31a6`) | **read-only**, untouched | Merged into `neon/tarpit` (`b8b93b8`) |
| `code/r16` | `cd0d26f` | ahead 1 of `8fe31a6` | unmerged | `antispoof-vm.py` positive-control retry (superseded by `neon/core-1` `0d80190`) |
| `code/wip-labsim12` | `0039da0` | ahead 18 of `8fe31a6` | WIP, unmerged | Production fix-set simulation harness (out of scope for core) |
| `code/panel` | `9880159` | diverged | **parked** | Parked until core is done (Decision 50) |

## Open items (core)

- **Merge review:** operator review + explicit go-ahead to merge `neon/core-1` (`0d80190`) and `neon/tarpit` into `v0.1`.
- **Lost coverage line:** `3c-gpasswd-A`; **`NoNewPrivileges` vs LXC generator** operator decision; `dhcp-range`/`backnet-snat` fix sets; canary README lab rerun; SR-10; AIDE installer side; recovery proofs (lab case 8, YubiKey/paper-key restores, `age-plugin-yubikey` `0.6.x` after `2026-12-17`).
- **Closing task before `v0.1` push (Decision 56):** in-depth independent `logmon` security review (`.prompts/parking-lot.md`).
- **Open roadmap decisions (`R4`–`R10`):** tracked in `docs/DECISIONS.md`.

## Next (in order)

1. Operator review & merge of `neon/core-1` (`0d80190`) and `neon/tarpit` into `v0.1` *(needs explicit operator go-ahead)*.
2. Final M1 acceptance from `clean` on `v0.1` plus idempotency second run.
3. In-depth independent `logmon` security review (closing task, Decision 56).
4. Push `v0.1` *(needs explicit operator go-ahead)*.
