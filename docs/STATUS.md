# vanityhost — status

Last updated: 2026-12-12T20:34:00-05:00.
Entry point & doc map: `CLAUDE.md`. Append-only decisions: `docs/DECISIONS.md`. Round-by-round log: `docs/HISTORY.md`. Milestones: `docs/ROADMAP.md`. Reference snapshot: `~/cluster_docs/` (`configs/2026-11-29`, `STATE.txt` 2026-11-30T03:33Z).

## Current state

- **`v0.1` (`79a7503`, local, unpushed):** Merged `neon/status-split` (`a47f485`) with operator go-ahead (`2026-12-12T20:31-05:00`, Decision 53); `origin/v0.1` remains at `8fe31a6`. `ircbot` stays dormant in `v0.1` (off by default, Decision 54). `roles/tarpit` is not in `v0.1` yet.
- **`neon/core-1` (ready for review/merge):** Merged `v0.1` (`79a7503`); carries rsyslog resume settings (`2 s` / max `30 s`, 66 s outage proof), `defcon 0.8.6` (M1 **ACCEPTED 6/6**, idempotent), strict `65-roles` resolver check (Debian 13 glibc 2.41 verified), YaLt `v0.2.0` handover (`test-09-viewers.sh` **26/26**), `tools/new-config` `--avoid` `node_id` fix + `--seed` (0/1,000 seed failures), per-container anti-spoofing & syslog hostname-forgery proof across all 5 non-logmon containers (`test-antispoof.sh` **52/52**, redteam **36/0/1** incl. 15 `F1b` checks), core-only docs, and operator Decisions 53–56.
- **Decisions settled (`2026-12-12T20:20–20:31-05:00`, Decisions 53–56):**
  1. `neon/status-split` merged into `v0.1` (`79a7503`).
  2. `ircbot` stays dormant in `v0.1` until core is done.
  3. Log transport Option C: dated `v0.1` exception (plaintext TCP + anti-spoofed source IP; conditioned on Part 4 anti-spoofing checks passing; mTLS for logs deferred to `v0.2` behind Role CA gate).
  4. In-depth independent `logmon` security review is the **closing task before `v0.1` is pushed**.
- **Review history (2026-12-12):** `neon/integration` `fb6ea69` was neon's self-review; the first independent review is Claude's report (`.prompts/reports/claude-2026-12-12-role-ca-review.md`, findings 1–5 parked).
- **Production (`irc`):** untouched by lab runs. Still runs `defcon 0.4.0` + canary-defcon parts 1–3.

## Live branches & worktrees

| Worktree / Branch | Commit | Base / Ancestry | State | Notes |
|---|---|---|---|---|
| `~/vanityhost` (`v0.1`) | `79a7503` | ahead 1 merge of `origin/v0.1` (`8fe31a6`) | local merge, unpushed | Merged `neon/status-split` (go-ahead 2026-12-12T20:31-05:00) |
| `main` | `b41f445` | `origin/main` | behind `v0.1` | Untouched; fast-forward after final core acceptance & push |
| `neon/core-1` | *(WIP)* | ahead of `v0.1` (`79a7503`) | **M1 ACCEPTED + viewers + rsyslog proof**, unmerged | Clean core-only branch; Part 2/3/4 closing now |
| `neon/status-split` | `a47f485` | merged into `v0.1` (`79a7503`) | merged | Safe to prune once `v0.1` is pushed |
| `~/vanityhost-neon` (`neon/integration`) | `fb6ea69` | `8fe31a6` | **frozen record of parked work**, untouched | Parked `code/panel`, `neon/ircbot-mtls`, `vh-role-ca`/`lib/ca.sh`, `08724d9` |
| `code/tarpit` | `a50e35f` | diverged from `v0.1` (14 ahead, 12 behind `8fe31a6`) | **read-only**, unmerged | Core scope (Decision 48); merging onto a fresh tarpit branch off `neon/core-1` next |
| `code/r16` | `cd0d26f` | ahead 1 of `8fe31a6` | unmerged | `antispoof-vm.py` positive-control retry |
| `code/wip-labsim12` | `0039da0` | ahead 18 of `8fe31a6` | WIP, unmerged | Production fix-set simulation harness (out of scope for core) |
| `code/panel` | `9880159` | diverged | **parked** | Parked until core is done (Decision 50) |

## Open items (core)

- **Part 2/3/4 (`neon/core-1`):** `test-new-config.py` seed logging + 1,000-seed root-cause fix; test-count accounting; anti-spoofing checks toward `logmon` on every enabled container NIC.
- **`tarpit`:** merge `code/tarpit` onto branch off `neon/core-1`, verify `code/r11` DHCP vs pending `NoNewPrivileges` decision, security review, lab run + flood test.
- **Lost coverage line:** `3c-gpasswd-A`; **`NoNewPrivileges` vs LXC generator** operator decision; `dhcp-range`/`backnet-snat` fix sets; canary README lab rerun; SR-10; AIDE installer side; recovery proofs (lab case 8, YubiKey/paper-key restores, `age-plugin-yubikey` `0.6.x` after `2026-12-17`).
- **Closing task before `v0.1` push (Decision 56):** in-depth independent `logmon` security review (`.prompts/parking-lot.md`).
- **Open roadmap decisions (`R4`–`R10`):** tracked in `docs/DECISIONS.md`.

## Next (in order)

1. Part 2/3/4 items on `neon/core-1` (`test-new-config.py` root-cause fix, test-count accounting, anti-spoofing proof toward `logmon`).
2. `tarpit` catch-up, security review, and lab/flood run.
3. Merge `neon/core-1` and tarpit into `v0.1` *(needs explicit operator go-ahead)*.
4. Final M1 acceptance from `clean` on `v0.1` plus idempotency second run.
5. In-depth independent `logmon` security review (closing task, Decision 56).
6. Push `v0.1` *(needs explicit operator go-ahead)*.
