# Developer guide

How vanityhost is built, how a phase is written, and how a container role is added. The
rules in `CLAUDE.md` apply throughout (no real values in tracked files, docs are part of
done, never touch production without approval).

## Architecture

```
config.toml ──► lib/config.py ──► VH_* variables (checks: required roles, ranges, …)
     │
     └──────► lib/render.py + templates/ ──► one rendered tree per run ($RENDER/<target>/…)
                                                   │            (+ MANIFEST.tsv)
phases/NN-*.sh ── source phases/lib.sh ────────────┘
     │            (+ ct.sh for containers, revert.sh for lockout-risk changes,
     │               lib/session.sh to know who is connected)
     ▼
the host: files, packages, units, nftables, WireGuard, Incus containers
```

- **One config, one render.** `lib/config.py` validates the config and exports it as
  `VH_*` shell variables (`[roles.ns].backnet_ip` → `VH_ROLES_NS_BACKNET_IP`).
  `lib/render.py` fills every template once per phase run into `$RENDER/<target>/<path>`,
  where target is `host` or a container name, and writes `MANIFEST.tsv` (target, path,
  mode, template). Templates use `@@{name}` placeholders (stdlib `string.Template`; a line
  holding only `@@{name}` is a block that expands to several lines or disappears). All
  logic (roles on/off, lists, derived values) lives in `render.py`, none in templates.
- **Phases** (`phases/01-base.sh` … `09-viewers.sh`) install what the render produced and
  run whatever has to happen around it (packages, users, units, validators, reloads). They
  run in order, as root, on the host, and are idempotent.
- **Components** (`components/`): software built here. `components/defcon` is the log
  monitor in logmon (Rust; built by `tools/build-defcon.sh` from a committed tree,
  sha256-pinned in the config); `components/ircbot` is the two-container IRC bot workspace.
  The desktop log viewer (`clusterwatch`) moved to standalone `tymrek/YaLt` (v0.2.0,
  installed via `tools/install-yalt.sh`; git history remains in this repo).
- **Golden test** (`tools/golden-diff.py`): renders `private.toml` and diffs it against
  the newest production snapshot (`~/cluster_docs/configs/<date>/configs`). Every
  difference is either listed as accepted (with the reason) or a bug. Secret values are
  masked in its output (`tools/test-golden-diff-mask.py`).
- **Render tests** (`tools/test-render-variants.py`): role-off variants render; the
  required roles (logmon, canary) can't be removed.
- **Security gate** (`tools/security-gate.sh [--pip-audit-in-lab]`): cargo audit (defcon,
  ircbot), gitleaks over the whole history (`.gitleaksignore` for reviewed false
  positives), pip-audit of the OpenCanary freeze (new advisories beyond the filed ones FAIL),
  check-private on every commit, golden-diff masking. Part of the pre-go-live gate
  (docs/security-review.md §5); run it before a release and after a dependency change.
- **Privacy** (`tools/check-private.py`, run by the git hooks in `.githooks/`): refuses
  real addresses and names from `private.toml` in staged files, commit messages and pushed
  commits.
- **The lab** (`lab/`): a VirtualBox VM on crash with a fake /29 (198.51.100.216/29),
  configured by `lab/lab.toml` (generated: `private.toml` + `lab/lab.override.toml`, which
  moves every range and replaces every name that points at production). One snapshot per
  phase (`clean`, `01-base` … `09-viewers`); `lab/route-guard.sh` refuses any production
  target from crash.

## Writing a phase

Skeleton (see any `phases/NN-*.sh`):

```bash
#!/usr/bin/env bash
# NN-name: one line on what it manages.
#
# usage: phases/NN-name.sh [-c CONFIG] [apply|status]     (as root)
#
# apply (default)
#   what it installs, in order, and what it checks before anything is reloaded
# status
#   what it reports
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=NN-name
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
phase_init "$@"

do_apply() {
  pkg_install some-package || true
  install_file host /etc/some.conf 0644 && changed_conf=1
  …
  phase_done
}
case $ACTION in apply) do_apply ;; status) do_status ;; *) exit 2 ;; esac
```

**`phases/lib.sh`** gives every phase:

| Helper | Does |
|---|---|
| `phase_init "$@"` | `-c CONFIG`, ACTION, root check, `VH_*` from the config, the render into `$RENDER`, `$WORK` (removed on exit) |
| `install_file TARGET PATH MODE [OWNER GROUP]` | `$RENDER/TARGET/PATH` → PATH, only if content, mode or owner differ; returns 0 when it changed something |
| `install_content PATH MODE` | the same from stdin (don't feed it through a pipe: it must run in the phase's shell to count) |
| `pkg_install PKG…` | apt-get install `--no-install-recommends` of what's missing |
| `unit_enable_now UNIT` | enable + start unless already enabled and active |
| `changed` / `unchanged` / `say` / `fail` | the run's log; `fail` exits 1 |
| `phase_done` | records the phase in `/var/lib/vanityhost/state`, prints `done: N changed, M unchanged` |

**Idempotency** is the contract: a second run with the same config changes nothing — no
file rewritten, no package installed, no unit reloaded or restarted. Every action depends
on something having changed (`install_file … && restart=1`). The lab proves it with
`lab/idempotency-check.sh NN-name` (files newer than a marker, unit InvocationIDs, ssh
reloads).

**Validate before you reload, and put the previous file back on failure:** `sshd -t`,
`visudo -cf` (before the file goes in), `nft -c`, `rsyslogd -N1`, `named-checkconf`,
`caddy validate`, `defcon --replay /dev/null`. The container helpers keep the previous file
for `ct_restore`.

**Rollback for anything that can lock you out** (`phases/revert.sh`, used by 02, 03, 04):
`revert_arm` writes a restore script and arms a `systemd-run --on-active` timer under PID 1
(independent of the SSH session); `confirm`, which must come from a **new** SSH session
(`revert_require_new_session`), cancels it. Without a confirm the previous state comes back
by itself.

**Secrets** are files on the host (`[secrets].*`, `*_file` settings), never in templates or
the config; a phase never prints them and creates placeholders only where that is safe.

**Testing it in the lab:**

```bash
lab/vbox-lab.sh restore NN-1-previous     # the previous phase's snapshot
lab/vbox-lab.sh push                      # this checkout (phases, lib, templates, roles, lab.toml)
lab/vbox-lab.sh run phases/NN-name.sh -c lab/lab.toml apply
lab/idempotency-check.sh NN-name
```

then write `lab/test-NN-name.sh` (cases: normal run with behaviour checks from crash
through the route guard, idempotent second run, the failure/refusal paths, a reboot if
anything must survive one), run it, and take the snapshot: `lab/vbox-lab.sh snapshot NN-name`.
Before committing: `shellcheck -x phases/*.sh lab/*.sh tools/*.sh`, the golden diff
(accept new differences only with a reason), the render tests, and the docs (install
section, config reference, cheat sheet, runbook entries for any new event).

### Tests never pass by not looking

A test that ran no check, or fewer than it expects, is a FAIL, never a pass; so is any
swallowed error. How each kind of test enforces it:

- **Self-tests** (`tests/passive`, `tests/active`, sourcing `tests/lib.sh`): `done_` FAILs a
  test that printed no result; `mark` before a loop and `expect N WHAT` after it FAIL unless
  exactly N checks ran (N = 0, an empty list, is itself a FAIL); a test that stops early or
  never reaches `done_` FAILs (an EXIT trap). 10-selftest FAILs a test that printed no
  PASS/FAIL/SKIP line, one that exited non-zero without a FAIL line, and an empty test
  directory.
- **Lab tests** (`lab/test-*.sh`, sourcing `lab/testlib.sh`): the same `mark`/`expect`;
  `case_begin`/`case_end` FAIL a case that ran no check; `finish` FAILs a run with none.
- **Python tests** (`tools/test-*.py`, `components/digest/test_digest.py`): an exact
  expected total (`count_ok(N)` / `EXPECTED_CHECKS`); change it when you add a check.

A check that passes on **absence** ("no giveaway word", "not recorded", "can't reach",
"refused") must prove that the looking happened, because a failed command also finds
nothing:
- in the VM, use `remote_absent OK BAD CMD…` (lab): it reads CMD's own exit status as printed
  by the VM, 1 = absent, 0 = present, anything else or nothing = couldn't check (FAIL); `run`
  alone can't tell "not there" from "ssh or sudo failed" (both can be 1);
- end a scan with a sentinel (`…; echo VH-END=$?`) and require it, plus something the scan
  must always find (70-fingerprint requires `/etc/hostname` in the listing);
- `nonempty WHAT VALUE` before a negative grep on captured output;
- a **positive control** on the same path first: the pull key lists the spool before "a
  command is refused" counts; tcp/22 answers before "ping dropped" counts; www reaches
  logmon:514 before ":22 blocked" counts; `runs ROLE` before "the container can't reach X".

## Adding a container role

See [docs/role-developer-guide.md](role-developer-guide.md) for the complete specification,
operator policies, `tools/new-role` workflow, `manifest.toml` field reference,
networking/database/nesting rules, worked `ircbot` example, and merge checklist.

In brief (roles framework commit `5bea6c6`; changes logged in
[docs/design/role-framework-changes.md](design/role-framework-changes.md)): run
`tools/new-role NAME [--public] [--db sqlite|postgresql|mariadb] [--nesting podman|docker] [--apparmor]`
to scaffold `roles/<name>/` from `roles/_template/`, fill in `manifest.toml` (including
verbatim `samples` on every `[[defcon_rules]]` entry), hooks, templates, and passive/lab
tests, and validate with `python3 -I lib/roles.py check`,
`python3 -I lib/config.py check`, `python3 -I tools/role-rule-samples.py`, and
`tools/security-gate.sh`. Single- and multi-container manifest roles build end to end
through `lib/mroles.py`, `05-incus`, and `07-roles`; the six built-in roles remain
hard-coded until migration steps 1–6 move each into its manifest.

## Per-install randomisation (neutral configs)

`tools/new-config` turns the operator's input into the host's config, drawing once
everything that would fingerprint an install (`docs/config-reference.md#generated-configs-toolsnew-config`).
Three places enforce it:

- **`lib/config.py`**: `neutral_rows()` (only for configs with `[generated]`): `visible()`
  lists what an attacker can read (names, decoy identities, banners, headers); a giveaway
  word or a `SHIPPED` default there is a FAIL. `config.routed` and `config.canary` apply to
  every config.
- **`lib/render.py`**: `neutralise()` strips comment lines from every container file except
  logmon's and refuses a path or content with a giveaway word (`DECOY_SOFTWARE` exempts
  OpenCanary's own names inside the two decoys). Hand-written configs render as before, so
  the golden diff against production still holds.
- **The tests**: `tools/test-new-config.py` (offline: 20 pairs differ in every drawn item,
  checks and renders are clean, the FAIL cases), `tests/passive/70-fingerprint.sh` (in the
  installed containers), `lab/test-new-config.sh` (two installs from one input; the outside
  view from crash).

Log source names on logmon stay the role names (srchost.json keys them to source addresses),
so defcon's rules (`host == "canary"`) and the honeypot quarantine don't change. A profile is
added in `lib/profiles.toml`; keep it coherent (versions that ship together) and free of the
giveaway words (the offline test checks every value).
