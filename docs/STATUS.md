# vanityhost — status

Last updated: 2026-12-12T18:34:00-05:00.
Entry point & doc map: `CLAUDE.md`. Append-only decisions: `docs/DECISIONS.md`. Round-by-round log: `docs/HISTORY.md`. Milestones: `docs/ROADMAP.md`. Reference snapshot: `~/cluster_docs/` (`configs/2026-11-29`, `STATE.txt` 2026-11-30T03:33Z).

## Current state

- **`v0.1` (`8fe31a6`, pushed):** M1 accepted in the lab (rounds 16–21, `af0a15d`): all 14 phases (`01-base`–`14-integrity`, `10-selftest` last), static `resolv.conf` in manifest roles, `NoNewPrivileges` drop-ins for `caddy`/`named`/`rsyslog`, anti-spoofing on every container NIC (`lab/test-antispoof.sh` 16/16), `defcon 0.8.3` built and pinned in `private.toml`, `tarssh` pinned at `v0.7.6-vh.1` (`v0.7.6-vh.2` tagged locally in `~/Rust/tarssh` to fix `--version`, pending push and re-pin).
- **Goal (2026-12-12T18:06-05:00, Decision 48):** finish the *core* — M1 acceptance on `v0.1` with core work merged. **Core includes `tarpit`** (`2026-12-12T18:11-05:00`). **`ircbot` (rustybot) and `panel` are parked** until core is done (Decisions 49–50; `.prompts/parking-lot.md`).
- **Production (`irc`):** untouched by lab runs. Still runs `defcon 0.4.0` + canary-defcon parts 1–3; production fix sets remain staged in `~/cluster_docs/fixes/` (not in scope for core step 1).

## Live branches & worktrees

| Worktree / Branch | Commit | Base | State | Notes |
|---|---|---|---|---|
| `~/vanityhost` (`v0.1`) | `8fe31a6` | `origin/v0.1` | **lab-run, pushed** | Authoritative dev tip; includes `code/ircbot-merge`, `code/nnp`, `code/r12fix`, `code/r13fix`, `code/backup-roles`, `code/rsyslog-resume` (`1c9f88c`) |
| `main` | `b41f445` | `origin/main` | behind `v0.1` | Fast-forward after final M1 core acceptance |
| `neon/status-split` | *(HEAD)* | `v0.1` (`8fe31a6`) | docs only, unmerged | Splits `STATUS.md` → `STATUS`/`DECISIONS`/`HISTORY`, updates `CLAUDE.md` & `ROADMAP.md` |
| `~/vanityhost-neon` (`neon/integration`) | `75091d7` | `v0.1` (`8fe31a6`, merged `98ba92f`) | **lab-run (M1 ACCEPTED)**, unmerged | Contains `code/panel`, `neon/ircbot-mtls`, `neon/yalt-handover`, `neon/defcon-syn` (`0.8.5`), `neon/docs-truth`, `security-gate` panel, `65-roles` whitespace resolver, `vh-role-ca` draft; M1 accepted (6/6, passive 154/0/3, redteam 21/0/1, idempotent 0 changed); not core-only (needs split/cherry-pick if `panel`/`ircbot` stay parked) |
| `code/tarpit` | `a50e35f` | `v0.1` | **not lab-run**, unmerged | Core scope (Decision 48); `neon/tarpit` merged; lab run next task |
| `code/r11` | `6363199` | `v0.1` | ahead 1, unmerged | `render`/`mroles` honeynet DHCP + addendum 8 bugs 2–4 tests |
| `code/r16` | `cd0d26f` | `v0.1` | ahead 1, unmerged | `antispoof-vm.py` positive-control retry |
| `code/wip-labsim12` | `0039da0` | `v0.1` | WIP, unmerged | Production fix-set simulation harness (out of scope for core) |
| `code/rsyslog-resume` | `1c9f88c` | `v0.1` (ancestor) | **merged, worktree gone** | `/tmp/claude-1000/.../scratchpad/wt-rs` no longer exists; `resumeInterval` change was never committed and must be re-applied |
| `code/ircbot-merge` | `dd73443` | `v0.1` (ancestor) | **parked** (merged in r11) | Already merged into `v0.1` (`ecc0306`, `defcon 0.8.3` pinned; r16–21 lab 18/18, backup 22/22); mTLS follow-up (`neon/ircbot-mtls`, `vh-role-ca`) parked until core is done (Decision 49) |
| `code/panel` | `9880159` | `v0.1` | **parked**, not lab-run | Parked until core is done (Decision 50); `neon/panel` merged; addendum 7 items 1–2 pending |

*Already merged into `v0.1` (safe to prune later):* `code/nnp` (`0c54888`), `code/r12fix` (`1e45521`), `code/r13fix` (`0a446af`), `code/backup-roles` (`658d10b`), and older merged `neon/*` branches.

## Open items (core)

- **`code/rsyslog-resume`:** `resumeInterval` (`2 s` / max `30 s`) was lost with the `wt-rs` scratchpad worktree; re-apply and test.
- **`neon/integration` core vs parked split:** separate core commits (`yalt-handover`, `65-roles` whitespace resolver, `defcon` SYN-only `internal-blocked` / `internal-stale`, `docs-truth`, `vh-role-ca` if desired) from parked `code/panel` and `neon/ircbot-mtls`.
- **Lost coverage line:** `3c-gpasswd-A` (intermittent / late delivery under `test-coverage.sh`).
- **`NoNewPrivileges` vs LXC generator:** operator decision pending on `caddy`/`named`/`rsyslog` vs LXC generator override (`NoNewPrivs: 0` measured); gates `2026-12-10-nnp`, `dhcp-range`, and `backnet-snat` fix sets.
- **Canary README lab-test rerun** and **SR-10** (move external dead-man switch onto home puller box).
- **Integrity (`14-integrity` / AIDE) installer side** after lab measurements; **SR-08** remaining rules (OOM/module/AppArmor); `MaxAuthTries` after `01-base` rollback timer.
- **Recovery proofs (P1 checklist in `docs/ROADMAP.md`):** lab case 8 (DEFCON 1 rebuild), YubiKey + paper-key restores, `age-plugin-yubikey` `0.6.x` re-evaluation after `2026-12-17`.
- **Open roadmap decisions (`R4`–`R10`):** tracked in `docs/DECISIONS.md`.

## Next (core finish line)

1. Settle core branches: `code/rsyslog-resume`, `neon/integration`, `defcon 0.8.3` *(already on `v0.1` and pinned — confirm whether `0.8.5` SYN-only rules move into core)*, `code/tarpit` (lab run, then merge; re-pin `tarssh v0.7.6-vh.2` once pushed).
2. Close the open items: lost coverage line `3c-gpasswd-A`; `NoNewPrivileges` vs the lxc generator (operator decision pending); `dhcp-range` and `backnet-snat` fix sets (after `nnp`); canary README lab-test rerun; SR-10.
3. Integrity (AIDE) installer side, after the lab measurements.
4. Prove recovery: lab case 8 (DEFCON 1 rebuild), YubiKey and paper-key restores, `age-plugin-yubikey` `0.6.x` re-evaluation (after `2026-12-17`).
5. Final M1 acceptance from `clean` on `v0.1` with all of the above, plus the idempotency second run.
