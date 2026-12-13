# vanityhost — status

Last updated: 2026-12-12T20:12:00-05:00.
Entry point & doc map: `CLAUDE.md`. Append-only decisions: `docs/DECISIONS.md`. Round-by-round log: `docs/HISTORY.md`. Milestones: `docs/ROADMAP.md`. Reference snapshot: `~/cluster_docs/` (`configs/2026-11-29`, `STATE.txt` 2026-11-30T03:33Z).

## Current state

- **`v0.1` (`8fe31a6`, pushed):** M1 accepted in the lab (rounds 16–21, `af0a15d`): all 14 phases (`01-base`–`14-integrity`, `10-selftest` last), static `resolv.conf` in manifest roles, `NoNewPrivileges` drop-ins for `caddy`/`named`/`rsyslog`, anti-spoofing on every container NIC (`lab/test-antispoof.sh` 16/16), `defcon 0.8.3` in git (`private.toml` now pins `0.8.6` with `0.8.3` preserved as comments for `neon/core-1`). `ircbot` is **OFF by default** on `v0.1` (`lib/mroles.py:41-42` defaults `roles.<name>.enabled` to `False`; absent from `config.example.toml` and `lab/lab.toml`). `roles/tarpit` is **NOT** in `v0.1`.
- **`neon/core-1` (`36512f2`, local, unmerged):** Clean core-only branch off `v0.1` carrying bounded rsyslog forward resume settings (`action.resumeInterval=2`, `action.resumeIntervalMax=30`, `queue.maxDiskSpace=100m` unchanged), `defcon 0.8.6` (SYN-only TCP `FWD-DROP` split + `serde 1.0.230` + clippy fixes + `internal_stale_per_ip_5m`, no parked panel/ircbot-mTLS rules), strict `65-roles` resolver check (`lib/resolver_check.sh`, CRLF strip, TCP+UDP `:53`, verified on Debian 13 glibc 2.41 that glibc ignores indented `nameserver` lines), YaLt `v0.2.0` handover, and core-only docs truth pass. **Lab verified (2026-12-12):** M1 acceptance from `clean` **ACCEPTED (6/6)** (passive **154/0/3**, redteam **21/0/1**, idempotent **0 changed**), `lab/test-09-viewers.sh` with YaLt `0.2.0` **26/26**, and rsyslog 66 s outage proof (**10/10** `www` + **10/10** `ns` in exact order, 2 s recovery, 0 lost/dup). `65-roles` manifest-role resolver row remains unexercised in lab because no core manifest role exists yet.
- **Goal (2026-12-12T18:06-05:00, Decision 48):** finish the *core* — M1 acceptance on `v0.1` with core work merged. **Core includes `tarpit`** (`2026-12-12T18:11-05:00`). **`ircbot` (rustybot), `panel`, and Role CA (`vh-role-ca`/`lib/ca.sh`) are parked** until core is done (Decisions 49–52; `.prompts/parking-lot.md`).
- **Review history (2026-12-12):** The adversarial review behind `neon/integration` `fb6ea69` was requested by the operator on 2026-12-12 and was neon reviewing its own code; the first independent review is Claude's report (`.prompts/reports/claude-2026-12-12-role-ca-review.md`, findings 1–5 gated in `.prompts/parking-lot.md`).
- **Production (`irc`):** untouched by lab runs. Still runs `defcon 0.4.0` + canary-defcon parts 1–3; production fix sets remain staged in `~/cluster_docs/fixes/` (out of scope for core step 1).

## Live branches & worktrees

| Worktree / Branch | Commit | Base / Ancestry | State | Notes |
|---|---|---|---|---|
| `~/vanityhost` (`v0.1`) | `8fe31a6` | `origin/v0.1` | **lab-run, pushed** | Authoritative dev tip; `ircbot` off by default; `tarpit` not merged |
| `main` | `b41f445` | `origin/main` (ancestor of `v0.1`) | behind `v0.1` | Fast-forward after final M1 core acceptance |
| `neon/core-1` | `36512f2` | ahead 6 of `v0.1` | **M1 ACCEPTED + viewers + rsyslog proof**, unmerged | Clean core-only branch (rsyslog resume, `defcon 0.8.6`, strict resolver check, YaLt `v0.2.0`, core docs); ready for operator review/merge |
| `neon/status-split` | *(docs split)* | ahead 3 of `v0.1` | docs only, unmerged | Splits `STATUS.md` → `STATUS`/`DECISIONS`/`HISTORY`, updates `CLAUDE.md`, `ROADMAP.md`, `README.md` |
| `~/vanityhost-neon` (`neon/integration`) | `fb6ea69` | `v0.1` (`8fe31a6`, merged `98ba92f`) | **frozen record of parked work**, unmerged | Kept untouched as record of parked `code/panel`, `neon/ircbot-mtls`, `vh-role-ca`/`lib/ca.sh` (Claude review findings 1–5 parked), and `08724d9` (`peers_key`/`ports.backnet`) |
| `code/tarpit` | `a50e35f` | **diverged** from `v0.1` (**14 ahead, 12 behind**) | **not lab-run**, unmerged | Core scope (Decision 48); `roles/tarpit` is NOT in `v0.1`; contains `neon/tarpit` (`99fc503`) and `code/r11` (`6363199`); merge `v0.1` & lab-run next task |
| `code/r16` | `cd0d26f` | ahead 1 of `v0.1` | unmerged | `antispoof-vm.py` positive-control retry |
| `code/wip-labsim12` | `0039da0` | ahead 18 of `v0.1` | WIP, unmerged | Production fix-set simulation harness (out of scope for core) |
| `code/rsyslog-resume` | `1c9f88c` | ancestor of `v0.1` | **merged; superseded by `neon/core-1`** | Old `wt-rs` worktree gone; `resumeInterval` re-applied and lab-proven on `neon/core-1` |
| `code/ircbot-merge` | `dd73443` | ancestor of `v0.1` | **parked** (merged in r11, off by default) | Dormant on `v0.1` unless enabled; mTLS follow-up parked on `neon/integration` (Decision 49) |
| `code/panel` | `9880159` | diverged from `v0.1` | **parked**, not lab-run | Parked until core is done (Decision 50); includes `neon/panel` (`68444f0`) |

*Unmerged feature branches NOT in `v0.1`:* `neon/defcon-syn` (`f389967`), `neon/docs-truth` (`52d695b`), `neon/yalt-handover` (`167bbf2`), `neon/ircbot-mtls` (`0d5a10c`, parked), `neon/panel` (`68444f0`, parked), `neon/tarpit` (`99fc503`), `code/r11` (`6363199`).

*Fully merged into `v0.1` (`8fe31a6`, safe to prune later):* `code/nnp`, `code/r12fix`, `code/r13fix`, `code/backup-roles`, `code/rsyslog-resume`, `code/ircbot-merge`, and 18 historical `neon/*` branches.

## Open operator decisions (do not decide without go-ahead)

1. **`neon/status-split` merge into `v0.1`** (and `neon/core-1` merge into `v0.1`).
2. **Log transport (`50-forward.conf`):** containers forward to `logmon` over plaintext TCP, trusted by anti-spoofed source IP (`srchost.json`). The 2026-12-11 decision requires mTLS on top when one side faces the internet (`www` does). Either that is a core gap to fix, or the decision needs a dated exception (see `.prompts/reports/claude-2026-12-12-role-ca-review.md`, "Core question").
3. **`ircbot` on `v0.1`:** stays in `v0.1` dormant (verified off by default in Part 0a), or comes out.

## Open items (core)

- **`code/tarpit`:** merge `v0.1` (12 behind, 14 ahead), re-pin `tarssh v0.7.6-vh.2` once pushed, and lab-run `roles/tarpit/tests/lab.sh`.
- **Lost coverage line:** `3c-gpasswd-A` (intermittent / late delivery under `test-coverage.sh`).
- **`NoNewPrivileges` vs LXC generator:** operator decision pending on `caddy`/`named`/`rsyslog` vs LXC generator override; gates `2026-12-10-nnp`, `dhcp-range`, and `backnet-snat` fix sets.
- **Canary README lab-test rerun** and **SR-10** (move external dead-man switch onto home puller box).
- **Integrity (`14-integrity` / AIDE) installer side** after lab measurements; **SR-08** remaining rules (OOM/module/AppArmor); `MaxAuthTries` after `01-base` rollback timer.
- **Recovery proofs (P1 checklist in `docs/ROADMAP.md`):** lab case 8 (DEFCON 1 rebuild), YubiKey + paper-key restores, `age-plugin-yubikey` `0.6.x` re-evaluation after `2026-12-17`.
- **Open roadmap decisions (`R4`–`R10`):** tracked in `docs/DECISIONS.md`.

## Next (core finish line)

1. Operator go-ahead on merging `neon/status-split` and `neon/core-1` into `v0.1` (plus decisions 2–3 above).
2. Next task: bring `code/tarpit` up to date with `v0.1` + `neon/core-1`, re-pin `tarssh v0.7.6-vh.2` once pushed, and lab-run `roles/tarpit/tests/lab.sh` (which will also exercise `65-roles` live on a core manifest role).
3. Close remaining core items (`3c-gpasswd-A`, `NoNewPrivileges` decision, `dhcp-range`/`backnet-snat`, canary README rerun, SR-10, AIDE installer side, recovery proofs).
4. Final M1 acceptance from `clean` on `v0.1` with all core work merged, plus idempotency second run.
