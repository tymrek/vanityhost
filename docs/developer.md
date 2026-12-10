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
- **Components** (`components/`): software built here, each imported with `git subtree`
  (history kept, site values scrubbed from every commit). `components/clusterwatch` is the
  workstation viewer (Rust); `components/defcon` the log monitor in logmon (Rust; built by
  `tools/build-defcon.sh` from a committed tree, sha256-pinned in the config).
- **Golden test** (`tools/golden-diff.py`): renders `private.toml` and diffs it against
  the newest production snapshot (`~/cluster_docs/configs/<date>/configs`). Every
  difference is either listed as accepted (with the reason) or a bug. Secret values are
  masked in its output (`tools/test-golden-diff-mask.py`).
- **Render tests** (`tools/test-render-variants.py`): role-off variants render; the
  required roles (logmon, canary) can't be removed.
- **Security gate** (`tools/security-gate.sh [--pip-audit-in-lab]`): cargo audit (defcon,
  clusterwatch), gitleaks over the whole history (`.gitleaksignore` for reviewed false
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

**The role framework (2026-12-10, migration step 0 of docs/design/role-template.md §6).** A
role's contract is `roles/<name>/manifest.toml`; `lib/roles.py check` validates every manifest
(unknown keys refused, the cross-field rules, the doc anchors); `tools/new-role NAME [--public]
[--db sqlite|postgresql|mariadb] [--nesting podman|docker] [--apparmor]` copies the skeleton
`roles/_template/` (a hardened unit, an AppArmor stub, hooks, passive and lab tests, doc stubs)
and prints the TODO list; render validates the manifests and writes `roles-check.json`, from
which `tests/passive/65-roles.sh` checks each enabled role (nesting, database sockets, ports,
units, limits, accounts, the sandbox); `tools/security-gate.sh` checks the manifests, runs
shellcheck on role hooks and tests, and refuses unpinned downloads in hooks. The six existing
roles are still hard-coded (below) until migration steps 1-6 move each into its manifest with a
zero-diff golden guard; `tools/test-roles.py` covers the validator and new-role. Every `[[defcon_rules]]` entry carries `samples` (verbatim stored lines) that `tools/role-rule-samples.py` replays through defcon in the security gate. Framework changes are logged in `docs/design/role-framework-changes.md`. Until then
a new role needs both: the manifest, and the steps below.

As things stand (07-roles), using **ns** as the example — a container with rendered
config files, a validator, a reload, and a public forward:

1. **Config.** Add `[roles.<name>]` (`enabled`, `backnet_ip`, and `public_ip` if it is
   reachable from outside) to `config.example.toml` and `private.toml`, plus a
   `[<name>]` section for its own settings. In `lib/config.py` add it to `ROLES` (and to
   `PUBLIC_ROLES` if it has a public address).
2. **Templates.** Put its files under `templates/<name>/<path>` (ns:
   `templates/ns/etc/bind/named.conf.options`, `named.conf.local`, `var/lib/bind/db.zone`).
3. **Render.** In `lib/render.py`: the context values its templates need (ns: `zone_file`,
   `transfer_acl`, `ns_ip` and the rest under `# ---- ns`), and in `manifest()` one `add("<name>", PATH,
   TEMPLATE)` per file plus `common("<name>")` (log forwarding, heartbeat, caps, the
   container baseline). The role is then automatically in srchost.json (logmon names it
   by its address) and in defcon's `expect_hosts` (heartbeat watched).
4. **Firewall.** In the `# ---- nftables` block: its `define` (from `back_defs`), what may
   reach it (a `ct status dnat … accept` for a public forward, an `fwd_wg` line for
   WireGuard), and nothing else — containers can't reach each other unless
   `bridge isolate` allows it.
5. **The phase.** In `phases/07-roles.sh` a `role_<name>` function, as `role_ns`. The
   container is `$VH_CT_<NAME>` (`[roles.<name>].name`, drawn by new-config), never the
   literal role; the render target is the role:
   ```bash
   local c=$VH_CT_NS
   ct_ensure "$c" "$VH_BACKNET_BRIDGE" "$VH_ROLES_NS_BACKNET_IP"   # create/start, static address
   ct_pkg "$c" bind9 bind9-utils || true
   common_ct "$c" ns                                               # forwarding, heartbeat, caps, baseline
   ct_install_file "$c" ns /etc/bind/named.conf.options && conf=1
   … validator (named-checkconf / named-checkzone), ct_restore on failure …
   … reload only what changed (rndc reconfig / rndc reload) …
   … a functional check (dig the SOA, expect the rendered serial) …
   ```
   call it from `do_apply` (`on ns && role_ns`), and add its public forward to
   `forwards()` (`forward <bridge> <public_ip> <backnet_ip> tcp:53 udp:53`).
6. **Golden diff.** New files production doesn't have yet go in `RENDER_ONLY` with the
   reason; changed production files get `ACCEPTED` hunks (placeholders like
   `@@{admin_user}` for real names) — or, better, match production.
7. **Tests.** Extend `lab/test-07-roles.sh` (behaviour from crash through the route guard;
   idempotency; reboot) and `tools/test-render-variants.py` if it can be switched off.
8. **Neutral.** Nothing the role installs in its container may say honey, canary, logmon or
   vanityhost (comments are stripped in a generated config; any other occurrence makes
   render.py refuse). Host-side scripts reach it as `@@{ct_<name>}`, tests as `ct <name>`
   (tests/lib.sh maps role -> container). If it has values that would make installs look
   alike (banners, names, ports), draw them in `tools/new-config` from `lib/profiles.toml`,
   add them to `drawn()` in `tools/test-new-config.py`, and to `visible()` in lib/config.py.
9. **Docs** in the same commit: install.md (07 section), config-reference.md (its keys),
   cheatsheet.md, runbook.md for any new alert.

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
