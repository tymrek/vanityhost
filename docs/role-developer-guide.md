# Role Developer Guide

> Matches roles framework step 0 + 2026-12-10 policy updates (commit `9f87848`; see
> [docs/design/role-framework-changes.md](design/role-framework-changes.md)); parts marked
> `(design)` are not built yet. The reconciliation pass can locate every remaining unbuilt
> interface with `grep '(design)' docs/role-developer-guide.md`.

This guide is the specification and implementation manual for packaging a new service as a
vanityhost role. It assumes familiarity with Linux namespaces and cgroups, systemd unit
hardening, Incus system containers, nftables (`inet`, `ip`, and `bridge` families),
rsyslog, and `set -euo pipefail` shell scripting.

---

## 1. What a Role Is

A **role** is a self-contained service packaged under `roles/<name>/` that runs inside one
(or, for privilege separation, more than one) unprivileged Debian 13 Incus system container
and declares its full host contract in `roles/<name>/manifest.toml`.

As of commit `9f87848`, the framework implements:
- `lib/roles.py` (`check`, `json`, `list`) — strict fail-closed manifest validator
  enforcing default-deny egress (`mode = "none"`), no NAT on private bridges, mandatory
  non-decoy backups, `updates.self_fetch`, and required verbatim `samples` on every
  `[[defcon_rules]]` entry;
- `roles/_template/` and `tools/new-role` — compliant default-deny role skeleton and
  scaffolder;
- `lib/render.py` — manifest validation, `roles-check.json` emission, and non-apt pin
  wiring into `ct-update.json`;
- `tests/passive/65-roles.sh` — manifest-driven passive checks plus a global non-loopback
  database-port check across **every** running non-decoy container (10 DB ports);
- `phases/05-incus.sh` + `tests/passive/10-firewall.sh` — `stop-dns-rebind` on `backnet`;
- `vh-ct-update --pins-only`, `defcon` 0.8.0 (`pin-stale`, `pin-ok`, `bot-egress`), and
  `vh-digest` pin-age reporting;
- `tools/role-rule-samples.py` — replays every role's `[[defcon_rules]].samples` through
  the real `defcon --replay` inside `tools/security-gate.sh`;
- `tools/security-gate.sh` (manifests, `shellcheck -x`, unpinned-download scan, rule
  sample replay) and `tools/test-roles.py`.

Execution-side integration into `03-firewall` (egress and per-address uplink SNAT),
`05-incus` (private per-role bridges), `06-logmon`, `07-roles`, `08-defcon`, `09-viewers`,
`11-backup`, `12-updates`, and `14-integrity` lands in migration steps 1–7 `(design)`.
Until those steps migrate the six built-in roles, a new role defines its `manifest.toml`
and hooks under `roles/<name>/` while host-phase wiring for the legacy roles remains in
`lib/config.py`, `lib/render.py`, and `phases/07-roles.sh`.

### Core vs. optional roles

| Class | Manifest fields | Roles | Contract |
|---|---|---|---|
| **Core (mandatory)** | `required = true` | `logmon` (`kind = "infra"`, `phase = "06-logmon"`), `canary` (`kind = "decoy"`, `phase = "07-roles"`) | `lib/roles.py` restricts `required = true` to `logmon` and `canary`. They provide centralised telemetry (`logmon` rsyslog + `defcon`) and internal lateral-movement detection (`canary`). |
| **Built-in optional** | `required = false` | `www`, `ns`, `znc` (`kind = "service"`), `honey` (`kind = "decoy"`) | Controlled by `[roles.<name>].enabled`. Reserved in `lib/roles.py` (`LEGACY_ROLES`) until migration steps 1–6 move each into `roles/<name>/manifest.toml`. |
| **Add-on optional** | `required = false`, `kind = "service"` | e.g. `ircbot`, future services | Disabled by default (`[roles.<name>].enabled = false`). When disabled, installs no container, bridge, nftables rule, secret, or viewer. |

### When something must NOT be a role

Keep a feature on the **host** (as a numbered phase or host helper) when it requires
host-kernel or cross-container privileges that an unprivileged container cannot and must
not hold:

- **Host containment agent** (automated container freeze/stop or firewall isolation on
  DEFCON 1/2): must control host nftables and the Incus daemon socket; exposing the Incus
  socket into any container is equivalent to host root.
- **Host firewall, routing, and WireGuard** (`03-firewall`, `04-wireguard`): owns the
  host network namespace and `table inet edge`, `table ip edge_nat`, and
  `table bridge isolate`.
- **Integrity monitoring (`14-integrity`: `auditd` and `aide`)**: the kernel audit
  subsystem belongs to the host namespace; unprivileged containers cannot load audit
  rules, and host-side watches over container rootfs paths observe writes from both inside
  and outside the container.
- **Backup exporter, update orchestrator, and disk monitor** (`11-backup`, `12-updates`,
  `13-disk`): host timers drive containers via `incus exec` / `incus file` without giving
  containers credentials or host filesystem access.

If a component needs only its own userspace daemon, config, state, and narrow network
flows, package it as a container role.

---

## 2. Starting a Role (`tools/new-role` & `roles/_template/`) and `manifest.toml` Reference

### Start here: scaffold with `tools/new-role`

Never write a role directory from scratch. Start from `roles/_template/` using
`tools/new-role`:

```bash
# Preview the files that would be created (writes nothing):
tools/new-role myapp --dry-run

# Create a native role with SQLite (starts with network.egress.mode = "none"):
tools/new-role myapp --db sqlite

# Or a public HTTPS role with MariaDB over Unix socket and an AppArmor stub:
tools/new-role myapp --public --db mariadb --apparmor

# Or a Compose-only nested runtime (opt-in; see §6):
tools/new-role myapp --nesting podman
```

`NAME` must match `^[a-z][a-z0-9]{1,15}$` (2–16 lowercase ASCII letters and digits,
starting with a letter, **no hyphens or underscores** because the name becomes
`VH_ROLES_<NAME>_*`, a TOML bare key, a systemd unit name, and a container name) and must
not collide with `RESERVED` or unmigrated `LEGACY_ROLES`.

`tools/new-role` atomically copies `roles/_template/` via a temporary directory rename,
substitutes `@@{role}` / `@@{ROLE}`, applies any `--public` / `--db` / `--nesting` /
`--apparmor` edits, runs `python3 -I lib/roles.py check <name>`, and prints the 5-step
TODO checklist.

### Anatomy of a generated role directory

```text
roles/<role>/
├── manifest.toml                         # Declarative contract validated by lib/roles.py
├── hooks/
│   └── configure.sh                      # Optional idempotent post-push hook (delete if unused)
├── templates/
│   ├── etc/
│   │   ├── apparmor.d/vanityhost.<role>  # Only kept with --apparmor
│   │   ├── rsyslog.d/40-<role>.conf      # Only if daemon writes a file (logging.imfiles); else delete
│   │   └── systemd/system/<role>.service # Hardened strict systemd unit template
│   └── host/usr/local/bin/<viewer>       # Optional host viewer template(s) for [[viewers]]
├── tests/
│   ├── passive.sh                        # Role passive checks (invoked by tests/passive/65-roles.sh)
│   ├── lab.sh                            # End-to-end real-event lab VM test
│   └── redteam.sh                        # Optional active containment/forgery hook (design)
├── defcon-rules.toml                     # Declarative per-role defcon matcher file (design)
├── nftables.nft                          # Rare custom nftables escape hatch; avoid (design)
└── docs/                                 # Stubs generated by new-role: merge into docs/, then delete
    ├── cheatsheet.stub.md
    ├── config-reference.stub.md
    └── runbook.stub.md
```

Validation commands you run while authoring:

```bash
python3 -I lib/roles.py check <role>       # validate this role's manifest (unknown keys fail closed)
python3 -I lib/roles.py check              # validate every role manifest under roles/*/
python3 -I lib/roles.py list               # print discovered roles in dependency-resolved install order
python3 -I lib/roles.py json /tmp/r.json   # inspect defaults-filled JSON fed to 65-roles.sh
python3 -I tools/role-rule-samples.py components/defcon/target/release/defcon build/r/logmon/etc/defcon/defcon.toml
VH_TEST_DEFCON_TOML=build/r/logmon/etc/defcon/defcon.toml python3 -I tools/test-roles.py
tools/security-gate.sh                     # manifests + shellcheck + unpinned-download scan + rule samples
```

### `manifest.toml` field-by-field reference (`lib/roles.py` schema)

`lib/roles.py` enforces a strict schema: **any unknown key at any nesting level, wrong
type, or cross-field violation is a hard error**, never a warning.

#### Top-level identity and ordering

| Field | Type | Default | Constraints & meaning |
|---|---|---|---|
| `schema_version` | int | *(required)* | Must be `1`. |
| `name` | str | *(required)* | `^[a-z][a-z0-9]{1,15}$`; must equal directory `roles/<name>/`; not in `RESERVED`. |
| `description` | str | *(required)* | Single line, 1–120 characters. |
| `kind` | str | `"service"` | `"service"`, `"decoy"`, or `"infra"`. |
| `required` | bool | `false` | Only `logmon` and `canary` may set `true`. |
| `phase` | str | `"07-roles"` | `"06-logmon"` (only `logmon`) or `"07-roles"`. |
| `after` | list[str] | `[]` | Roles installed before this role (`logmon` is implicit for `07-roles`). Cycles fail validation. |

#### `[container]` or `[[containers]]` — container image, packages, units, and limits

Declare **exactly one** of `[container]` (single-container role) or `[[containers]]` (two
or more entries, each with a unique `suffix` matching `^[a-z0-9]{1,12}$`).

| Field | Type | Default | Description |
|---|---|---|---|
| `suffix` | str | *(required in `[[containers]]`)* | Container becomes `<roles.<name>.name>-<suffix>` (only in `[[containers]]`). Allowing one empty `suffix = ""` for the primary container is `(design)`. |
| `image` | str | `""` | Incus image alias (`images:debian/13`); `""` inherits `[incus].image`. |
| `packages` | list[str] | `[]` | Debian packages installed with `--no-install-recommends`. |
| `verify_units` | list[str] | `[]` | Systemd `.service`/`.timer`/`.socket` units checked active by `65-roles.sh` and `vh-ct-update`. |
| `mask_units` | list[str] | `[]` | Units verified `masked` by `65-roles.sh`. |
| `limits.memory` | str | `""` | Incus `limits.memory` (`<N>MiB` or `<N>GiB`). Required for decoys and nested runtimes. |
| `limits.cpu` | str | `""` | Incus `limits.cpu` (whole integer string, e.g. `"1"`). |
| `limits.processes` | int | `0` | Incus `limits.processes` (`0` = unset, or `>= 32`; `>= 64` required for decoys and nested runtimes). |
| `neutral_allow_words` | list[str] | `[]` | Words exempted from `neutralise()`; allowed **only** when `kind = "decoy"`. |

> **Multi-container per-container overrides `(design)`:** in step 0, `lib/roles.py` stores
> `network`, `accounts`, `database`, `secrets`, and `updates` at top level only; per-entry
> `[[containers]].egress` / `bridges` / `accounts` overrides (needed when two containers
> carry different privileges, as in `ircbot`) are not built yet.

#### `[network]` — bridges, ports, and egress

| Field | Type | Default | Description |
|---|---|---|---|
| `private_bridges` | list[table] | `[]` | `[[containers]]` roles only: `{ label, cidr_key, host_ip_key, nat = false }`. `nat = true` is **refused** by `lib/roles.py` (Policy 2). Per-bridge L2 pairs `allow = [{ from, to, proto, port }]` are `(design)`. |
| `bridges` | list[table] | `[{ role = "backnet", device = "eth0", ip_key = "backnet_ip" }]` | `{ role = "backnet"\|"honeynet"\|"private:<label>", device = "ethN", ip_key, nat? }`. Devices must be unique; `honeynet` never allows `nat = true`. |
| `ports.listen` | list[table] | `[]` | Every listening socket in the container: `{ proto = "tcp"\|"udp", port \| port_key, bind = "backnet"\|"honeynet"\|"loopback"\|"any", optional = false }`. Non-loopback DB ports are rejected except on decoys. |
| `ports.public` | list[table] | `[]` | Public DNAT/forward on `[roles.<name>].public_ip`: `{ proto, port \| port_key, source = "any"\|"config:<dotted>", snat = false, ping_limit_key = "" }`. Requires `config_schema.role_keys.public_ip`. |
| `ports.wireguard` | list[table] | `[]` | WireGuard-only access: `{ proto = "tcp"\|"udp"\|"any", port \| port_key, toggle_key = "" }`. |
| `ports.backnet` | list[table] | `[]` | Peer-to-peer allow on `backnet` (`bridge isolate`): `{ proto = "tcp"\|"udp"\|"any", port \| port_key, from = ["any"\|"role:<name>"] }`. |
| `caddy_upstream` | table | `{}` | `{ vhost_key, port, path_prefix = "/", tls_verify = false }` — registers a reverse-proxy upstream on `www`/Caddy instead of opening a public forward `(design)`. |
| `egress.mode` | str | `"none"` | `"none"` (default deny: zero outbound), `"restricted"` (requires non-empty `egress.allow`), or `"internet"` (requires `reason` ≥ 10 chars; forbidden for decoys). |
| `egress.reason` | str | `""` | Required (≥ 10 characters) when `egress.mode = "internet"` to explain why a destination allow-list cannot suffice. |
| `egress.deny_private` | bool | `true` for `restricted` and `internet` | Drops `@private_and_internal` ahead of any outbound allow rule. Setting `deny_private = false` with `mode = "internet"` is **refused** by `lib/roles.py`. |
| `egress.allow_dns_host` | bool | `true` unless `honeynet` or `mode = "none"` | Allows DNS to the host bridge's `dnsmasq` (`stop-dns-rebind`). Forbidden on `honeynet`. |
| `egress.log_prefix` | str | `"FWD-DROP: "` | Kernel nftables log prefix; one of `FWD-DROP: `, `CANARY-OUT: `, `HONEY-OUT: `, `HONEY-IN: `, `BOT-OUT: `. Decoys must not use `FWD-DROP: `. |
| `egress.input_log_prefix` | str | `"FWD-DROP: "` | Prefix for dropped container-to-host input packets. |
| `egress.stale_tcp_silent` | bool | `false` | Silently drop stale FIN/RST packets instead of logging. |
| `egress.allow` | list[table] | `[]` | Only when `mode = "restricted"`: `{ proto = "tcp"\|"udp", ports = [int...], dest = "internet"\|"cidr:..."\|"role:..."\|"config:...", note }`. |

#### `[[accounts]]` and `[[groups]]`

| Field | Type | Default | Description |
|---|---|---|---|
| `accounts[].name` | str | *(required)* | Non-`root` username or `config:<dotted>`, unique per role. Checked by `65-roles.sh` and added to `defcon.toml` `[[expected_accounts]]`. |
| `accounts[].system` | bool | `true` | Determines default UID range (`100..999` if `true`, `1000..60000` if `false`; never UID 0). |
| `accounts[].uid_min` / `uid_max` | int | auto | Must satisfy `1 <= uid_min <= uid_max <= 65533`. |
| `accounts[].home` / `home_key` | str | *(exactly one required)* | Absolute path or dotted config key. |
| `accounts[].shell` | str | `"/usr/sbin/nologin"` | `"/usr/sbin/nologin"`, `"/bin/false"`, or `"/bin/sh"` (only with `forced_ssh = true`). |
| `accounts[].forced_ssh` | bool | `false` | Marks a forced-command SSH account. |
| `accounts[].when_config` | str | `""` | Optional dotted config key gating account creation. |
| `groups[]` | table | `[]` | `{ user, group }` secondary group memberships. |

#### `[logging]` and `[[defcon_rules]]`

| Field | Type | Default | Description |
|---|---|---|---|
| `logging.forward` | bool | `true` | Install `50-forward.conf` forwarding to `logmon`. |
| `logging.heartbeat` | bool | `true` | Install `heartbeat.service`/`.timer` and watch in `defcon`. |
| `logging.quarantine` | bool | `false` | Route non-allowlisted programs to `<role>/untrusted.log` (used by `honey`). |
| `logging.quarantine_allow` | list[str] | `[]` | Required when `quarantine = true`. |
| `logging.programs[]` | list[table] | `[]` | `{ name, facility, forward_by_name = false, disposition = "handled"\|"ignored", rule_ids = [], reason = "" }`. Every `"handled"` program must name its `rule_ids`; every `"ignored"` program must have empty `rule_ids` and a `reason` ≥ 10 chars. |
| `logging.imfiles[]` | list[table] | `[]` | `{ path (abs or config:<dotted>), tag (must be in logging.programs), facility = "local6" }`. |
| `defcon_rules[]` | list[table] | `[]` | `{ id, levels (subset of 1..5), program (handled program in logging.programs, or "kernel"/"sshd"), runbook_anchor (defaults to id), summary, samples (required non-empty list[str]) }`. Every `samples` entry must match `<time> <host> <program>: <message>` as `logmon` stores it and fire the rule when replayed by `tools/role-rule-samples.py`. Every `runbook_anchor` must appear in `docs.runbook_anchors` and exist in `docs/runbook.md`. |

#### `[database]`, `[nesting]`, and `[[artefacts]]`

| Section / Field | Type | Default | Description |
|---|---|---|---|
| `database.mode` | str | `"none"` | `"none"`, `"sqlite"`, or `"socket-server"`. |
| `database.engine` | str | `""` | `""` (`none`), `"sqlite3"` (`sqlite`), or `"postgresql"` / `"mariadb"` (`socket-server`). |
| `database.path` | str | `""` | Absolute path to SQLite file or server data dir (required when `mode != "none"`). |
| `database.socket` | str | `""` | Absolute Unix socket path (required when `mode = "socket-server"`, forbidden otherwise). Checked by `65-roles.sh`. |
| `database.dump_command` | list[str] | `[]` | Required when `mode != "none"` and `backup.enabled = true`. |
| `nesting.enabled` | bool | `false` | Opt-in Incus nesting; forbidden for `required = true` roles and decoys. |
| `nesting.runtime` | str | `""` | `"podman"` or `"docker"` when `enabled = true`. |
| `nesting.log_driver` | str | `"journald"` | Must be `"journald"` when `enabled = true`. |
| `nesting.network_mode` | str | `"host"` | `"host"` or `"bridge"`; must be `"host"` if `network.ports.public` is non-empty (preserves real client IPs). |
| `nesting.images[]` | list[table] | `[]` | Required when `enabled = true`: `{ name, ref ("name[:tag]@sha256:<64 hex>"), pinned_date ("YYYY-MM-DD") }`. |
| `artefacts[]` | list[table] | `[]` | Non-apt pinned artefacts: `{ name, kind = "binary"\|"tarball"\|"venv-constraints"\|"oci-image", version (no "latest"), install_path, host_source_key, constraints_file (under roles/<r>/), sha256 = { x86_64?, aarch64? } (64 hex or config:<dotted>), pinned_date ("YYYY-MM-DD") }`. |

#### `[[secrets]]`, `[backup]`, `[updates]`, and `[sandbox]`

| Section / Field | Type | Default | Description |
|---|---|---|---|
| `secrets[]` | list[table] | `[]` | `{ name, config_key ("secrets.<key>"), dest_path, owner = "root" (set service user per Policy 7), group = "root", mode = "0600"\|"0640" (use "0600" per Policy 7), format = "raw"\|"toml"\|"json"\|"env", required = true, backup_exclude = false }`. `owner` must be `"root"` or a declared account. |
| `backup.enabled` | bool | `true` | Must be `true` for every non-decoy role and `false` for decoys. When `true`, at least one of `paths`, `db_dump`, or `[[secrets]]` must be non-empty. |
| `backup.paths[]` | list[table] | `[]` | `{ path (abs or config:<dotted>), mode = "plain"\|"sealed", preserve_meta = false, optional = false }`. |
| `backup.db_dump` | table | `None` | `{ filename, mode = "sealed"\|"plain", format = "sql-dump"\|"sqlite-backup" (design) }`. Required when `database.mode != "none"` and `backup.enabled = true`. |
| `backup.restore_hook` | str | `""` | Optional hook invoked by `phases/restore.sh apply` `(design)`. |
| `updates.apt_strategy` | str | `"auto"` | `"auto"`, `"manual-refresh"`, or `"rebuild-only"`. **Never depends on role egress** (Decision #1 revised): `12-updates` runs `apt` via `[updates].apt_proxy` or backnet NAT. Decoys refuse `"auto"`. |
| `updates.self_fetch` | bool | `false` | `true` **only** when the role's own processes download updates (`pip`, `podman auto-update`, in-container image pulls). When `true`, `network.egress.mode` must not be `"none"`. Decoys refuse `self_fetch = true`. |
| `updates.order` | str | `"normal"` | `"normal"` or `"last"` (reserved for `logmon`). |
| `updates.non_apt_routine` | str | `""` | Required when `artefacts` or `nesting.images` is non-empty: `"verify-pin"`, `"verify-freeze"`, `"verify-digest"`, or `"script:roles/<r>/hooks/<f>.sh"`. |
| `updates.post_verify[]` | list[table] | `[]` | `{ kind = "version-prefix"\|"command", cmd = [str...], expect_prefix = "" }`. |
| `sandbox.systemd_profile` | str | `"strict"` | `"strict"` (`65-roles.sh` verifies `NoNewPrivileges=yes` and `ProtectSystem=strict` on `verify_units[0]`), `"package-unit"`, or `"nested-runtime"` (required iff `nesting.enabled = true`). |
| `sandbox.apparmor_profile` | str | `""` | Repo-relative path under `roles/<r>/templates/etc/apparmor.d/...`. |

#### `[[viewers]]`, `[config_schema]`, `[selftest]`, `[docs]`, `[integrity]` `(design)`, `[fingerprint]` `(design)`

| Section / Field | Type | Default | Description |
|---|---|---|---|
| `viewers[]` | list[table] | `[]` | `{ name, template ("roles/<r>/templates/host/usr/local/bin/<name>"), arg_mode = "none"\|"lines"\|"lines-wide"\|"count", timer_unit = "", summary }`. Viewer names must be globally unique across all roles. |
| `config_schema` | table | `{}` | `role_keys` (under `[roles.<name>]`), optional `section` + `keys` (under `[<section>]`). Each key descriptor is `{ type = "str"\|"int"\|"bool"\|"ipv4"\|"port"\|"list[int]"\|"list[str]", required = false, default = None, neutral_visible = false }`. |
| `selftest` | table | *(required)* | `{ passive_script = "", lab_test (required; roles/<r>/tests/*.sh or lab/test-*.sh), min_checks = 1 }`. Referenced files must exist on disk. |
| `docs` | table | *(required)* | `{ runbook_anchors = [], config_ref_section, cheatsheet_section }`. Every anchor/heading is verified against `docs/runbook.md`, `docs/config-reference.md`, and `docs/cheatsheet.md`. |
| `integrity` `(design)` | table | `{}` | `{ aide_exclude = [], aide_perms_only = [], audit_watches = [{ path, key }] }` for `14-integrity` integration (see §8). |
| `fingerprint` `(design)` | table | `{}` | `{ randomise_ports = false, randomise_paths = false, banner_profile = "" }` hints for `tools/new-config` (see §8). |

---

## 3. Lifecycle: `install`, `status`, `update`, `backup`, `restore`, `remove`

Every role hook (`roles/<name>/hooks/*.sh`) and test script (`roles/<name>/tests/*.sh`) is
checked by `tools/security-gate.sh` and follows the core phase contract (`phases/lib.sh`,
`phases/ct.sh`):

1. **Strict shell hygiene**: `set -euo pipefail`, `shellcheck -x` clean (enforced by
   `tools/security-gate.sh`), `python3 -I` for Python one-liners, and zero unpinned
   downloads (`curl`/`wget` without `sha256sum -c` or `pip install` without
   `--require-hashes --no-deps` fail `tools/security-gate.sh`).
2. **Idempotency**: a second `apply` with unchanged config MUST report `0 changed`,
   restart zero services, and reload zero daemons. Emit `changed ...` / `unchanged ...`
   lines from `hooks/configure.sh` matching `phases/lib.sh`.
3. **Read-only `status`**: `status` MUST NOT write files, create directories, or mutate
   container state. Exit `0` when healthy and `1` when degraded.
4. **Validate before reload**: validate daemon configs (`rsyslogd -N1`, `caddy validate`,
   `named-checkconf`, app `--check-config`) before reload; on failure, restore the
   previous file and fail without touching the running service.
5. **Change windows and AIDE**: phases bracket applies with `vh-phase START`/`END` and
   `vh-aide --accept <phase>` (`phases/lib.sh` `phase_done`) so planned writes score
   DEFCON 4 (`file-changed-planned`) instead of paging DEFCON 2.

### The six lifecycle operations

| Operation | Entry point | Required behaviour |
|---|---|---|
| **Install / apply** | `phases/07-roles.sh apply` → framework runner + `roles/<name>/hooks/configure.sh CONTAINER` `(design)` | Create private bridges (`ipv4.nat=false`), launch container(s) with `limits.*`, apply `ct.sh` baseline (no LLMNR/mDNS, `apt-daily*.timer` masked), install `packages` and SHA-256-verified `artefacts`, create `[[accounts]]`/`[[groups]]`, push rendered templates and `0600` secrets, install hardened units + optional AppArmor profile, run `hooks/configure.sh`, verify `verify_units` active. |
| **Status** | `phases/07-roles.sh status` | Print container state, `verify_units` active state, listening sockets, DB health (read-only), and heartbeat age. Zero side effects. |
| **Update** | `phases/12-updates.sh run` (`vh-ct-update`) and `vh-ct-update --pins-only`; or `phases/07-roles.sh refresh-<role>` `(design)` | Debian-security updates run via `12-updates` (`52security-only` + `needrestart`) through the cluster's update path (`[updates].apt_proxy` or backnet NAT) regardless of the role's `network.egress.mode`. Non-apt `[[artefacts]]` and `[[nesting.images]]` are checked for pin age every run by `vh-ct-update` (`PIN-STALE` / `PIN-OK`). |
| **Backup** | `phases/11-backup.sh export` (`vh-backup-export`) | Consumes `[backup]` and `[database].dump_command` `(design)`, runs `dump_command` inside the container, seals `mode = "sealed"` paths and dumps with `age -R [backup].recipients_file`, writes sha256 manifest to `outbox_dir` for read-only `rrsync` pull. |
| **Restore** | `phases/restore.sh files --from DIR` (pre-install) then `phases/restore.sh apply --from DIR` (post-install) | Verifies every sha256 in `manifest.json`, restores host secrets before `install.sh`, then restores container state and invokes `backup.restore_hook` `(design)` to reload the DB before starting the service. |
| **Remove** `(design)` | `phases/07-roles.sh remove <role>` `(design)` | Refuses while `[roles.<name>].enabled = true`. Stops/deletes container(s) and per-role private bridges, re-renders firewall, `srchost.json`, `defcon`, `viewers`, `backup`, `updates`, and `14-integrity`, leaving backup archives untouched. Idempotent if already absent. |

---

## 4. Networking

### Operator Policy 2 — Cross-container traffic

- **Same-host pairs** (e.g. a two-container role): use a **private per-role bridge** —
  **reachability by topology, no keys**. Two containers placed alone on a dedicated bridge
  with `table bridge isolate` can communicate only on the declared port; adding symmetric
  keys or mTLS between same-host containers on an isolated host bridge adds secret
  management without improving host isolation.
- **WireGuard** is strictly for traffic that **leaves the host** (operator admin access,
  multi-host links, sitelinks). Never run WireGuard between containers on the same host.
- **Every new bridge gets `bridge isolate` (SR-27) and NO NAT (`ipv4.nat=false`,
  `ipv6.nat=false`).** `lib/roles.py` rejects `private_bridges[].nat = true`.
- **Same-bridge traffic skips the `inet` `forward` chain and Incus ACLs.** Filter it with
  a `bridge` family table (`table bridge isolate`).

#### Why Incus bridge NAT breaks source-IP naming

Incus creates managed bridges with `ipv4.nat=true` by default, which installs a blanket
masquerade rule for **every** packet leaving the bridge subnet—not only packets leaving
the host's uplink interface (`$PUBIF`), but also routed traffic from a private-bridge
container (such as `ircbot-fetch` at `10.10.30.3`) heading to `logmon`
(`10.10.10.224:514`). Because Incus masquerades the source address to the bridge gateway
(`10.10.30.1`), `logmon` sees the gateway IP instead of the container's real address,
which breaks `srchost.json` source-IP naming, hides which container sent a log line, and
destroys per-container `SRC=` attribution in firewall logs.

**Operator decision (2026-12-10) — per-address uplink-only SNAT `(design)`:** a private
per-role bridge **never** NATs. When a container on a private bridge declares internet
egress (such as `ircbot-fetch`), the host renders a **per-address SNAT rule on the uplink
interface (`oifname $PUBIF`) only**, right next to that container's `BOT-OUT:` (or
`FWD-DROP:`) filter rules. Traffic to `logmon:514` stays un-NATed so `logmon` sees the
container's real private address (`10.10.30.3`, mapped to `ircbot-fetch` in `srchost.json`
/ `defcon.toml` `[containers]`), while public `80`/`443` packets out `$PUBIF` are SNATed
to the host uplink IP.

#### Why same-bridge traffic skips `inet` `forward` and Incus ACLs

When container A (`10.10.10.225`) sends a packet to container B (`10.10.10.223`) on the
same Linux bridge (`br-back` or `br-ircbot`), the kernel switches the Ethernet frame at
**Layer 2** in `br_forward` without entering the host Layer 3 IP forwarding path
(`ip_forward`). As a result:

1. **`table inet edge`, `chain forward` never sees the frame** — `inet` hooks only run on
   L3-routed packets (vanityhost deliberately does not depend on `br_netfilter` /
   `bridge-nf-call-iptables`, which entangles L2 bridging with L3 conntrack).
2. **Incus network ACLs do not filter same-bridge L2 peers on standard Linux bridges**
   (distributed ACLs require OVN; standard `bridge` networks enforce ACLs only at the
   host-router boundary).
3. **`table bridge isolate`** in `/etc/nftables-isolate.nft` (hook
   `type filter hook forward priority filter`) is therefore the **only** kernel enforcement
   point between peers on the same bridge. Every bridge (`backnet`, `honeynet`, and every
   `private:<label>` bridge) must jump to a drop-by-default subchain allowing only ARP and
   explicitly declared `(ip saddr, ip daddr, proto, dport)` pairs plus explicit reverse
   matches (`sport`), because `table bridge` does not populate L3 conntrack unless
   `nf_conntrack_bridge` is loaded (see
   [templates/host/etc/nftables-isolate.nft](../templates/host/etc/nftables-isolate.nft)).

### Operator Policy 4 — No egress by default

- `network.egress.mode` defaults to **`"none"`**, and `roles/_template/manifest.toml`
  ships with `mode = "none"` and zero `[[network.egress.allow]]` blocks. A freshly
  scaffolded role has **no outbound network access at all**.
- If a role's daemon genuinely needs outbound connections, switch to `mode = "restricted"`
  and declare one `[[network.egress.allow]]` per destination (`proto`, `ports`, `dest`,
  `note`). `mode = "restricted"` with an empty `allow` list is refused by `lib/roles.py`.
- `mode = "internet"` is the rare exception: it requires a `reason` (≥ 10 chars)
  explaining why an allow-list cannot suffice, always keeps `deny_private = true`
  (`deny_private = false` is refused), and is forbidden for decoys.
- OS security updates never require role egress: `12-updates` delivers Debian security
  packages through `[updates].apt_proxy` or the backnet's update path (see §8).
- `phases/05-incus.sh` sets `stop-dns-rebind` (with `rebind-domain-ok=/<site.domain>/`) on
  `backnet`'s `dnsmasq` (verified by `tests/passive/10-firewall.sh`); any private bridge
  serving an egress-capable container gets the same `stop-dns-rebind` setting `(design)`.

### Public exposure: `www`/Caddy vs. Incus network forward

| Pattern | When to use | Mechanics |
|---|---|---|
| **Reverse proxy through `www` (Caddy)** | Any HTTP(S) web app or API | Keep the role container off public IPs. Declare `[network.ports.backnet]` allowing `from = ["role:www"]` and register `[network.caddy_upstream]` `(design)`. Caddy centralises ACME TLS, security headers, and access logs. |
| **Incus network forward (`network.ports.public`)** | Non-HTTP protocols (DNS `53/tcp+udp`, custom TCP/UDP) or dedicated public IP from `198.51.100.216/29` | Declare `[[network.ports.public]]` and `config_schema.role_keys.public_ip`; `07-roles` manages the Incus forward and `03-firewall` adds the `inet edge forward` rule. |
| **WireGuard-only (`network.ports.wireguard`)** | Operator-only services (e.g. `znc`) | No public forward; `inet edge forward` accepts `iifname wg0 ip daddr <ct_ip> <proto> dport <port>`. |

### Framework-generated vs. role-supplied nftables

- **Standard roles supply zero raw nftables.** `03-firewall` generates `table inet edge`,
  `table ip edge_nat`, and `/etc/nftables-isolate.nft` from `manifest.toml` `(design)`.
- Only if a role needs a match `manifest.toml` cannot express may it ship
  `roles/<role>/nftables.nft` `(design)`, syntax-checked with `nft -c -f`, scoped to a
  framework jump chain, and forbidden from calling `flush ruleset` (which wipes Incus's
  own tables; checked by `tests/passive/10-firewall.sh`).

### Annotated example nftables ruleset fragment `(design)`

Below is the ruleset fragment rendered for a two-container role (`ircbot` on `br-back`
`10.10.10.225` + `br-ircbot` `10.10.30.2`, and `ircbot-fetch` on `br-ircbot` `10.10.30.3`
only, with `br-ircbot` configured `ipv4.nat=false`, `ipv6.nat=false`):

```nft
# /etc/nftables-isolate.nft  (L2 containment; same-bridge traffic skips inet forward)
table bridge isolate {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "br-back"   oifname "br-back"   jump backnet_iso
    iifname "br-ircbot" oifname "br-ircbot" jump ircbot_iso
  }

  chain backnet_iso {
    ether type arp accept
    # Every backnet container -> logmon rsyslog (514/tcp)
    ip daddr 10.10.10.224 tcp dport 514 accept
    ip saddr 10.10.10.224 tcp sport 514 accept
    # ircbot -> znc (6697/tcp) ONLY
    ip saddr 10.10.10.225 ip daddr 10.10.10.223 tcp dport 6697 accept
    ip saddr 10.10.10.223 ip daddr 10.10.10.225 tcp sport 6697 accept
    # Any other L2 peer attempt from ircbot is logged under BOT-OUT: and dropped
    ip saddr 10.10.10.225 limit rate 5/second log prefix "BOT-OUT: " level info
    ip saddr 10.10.10.225 drop
    # ... existing backnet default drop ...
    drop
  }

  chain ircbot_iso {
    ether type arp accept
    # Topology-enforced IPC: ircbot (.2) -> ircbot-fetch (.3) TCP/9100 ONLY (no keys)
    ip saddr 10.10.30.2 ip daddr 10.10.30.3 tcp dport 9100 accept
    ip saddr 10.10.30.3 ip daddr 10.10.30.2 tcp sport 9100 accept
    # Reverse initiation (.3 -> .2) or any other port is logged and dropped
    limit rate 5/second log prefix "BOT-OUT: " level info
    drop
  }
}

# /etc/nftables.conf  (L3 host input, forward, and per-address uplink-only SNAT)
table inet edge {
  set private_and_internal {
    type ipv4_addr; flags interval;
    elements = {
      0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
      169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
      198.51.100.216/29, 224.0.0.0/4, 240.0.0.0/4
    }
  }

  chain input {
    # ... ct state established,related; lo; backnet DHCP/DNS ...
    # ircbot-fetch may query host dnsmasq (stop-dns-rebind) on br-ircbot ONLY
    iifname "br-ircbot" ip saddr 10.10.30.3 udp dport 53 accept
    iifname "br-ircbot" ip saddr 10.10.30.3 tcp dport 53 accept
    iifname "br-ircbot" meta pkttype != unicast drop
    iifname "br-ircbot" limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "br-ircbot" drop
  }

  chain forward {
    # ... ct state established,related accept; ct state invalid drop ...
    # ircbot (.225): egress.mode = "none" -> zero internet egress
    iifname "br-back" ip saddr 10.10.10.225 limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "br-back" ip saddr 10.10.10.225 drop

    # ircbot-fetch (.3): routed rsyslog to logmon (un-NATed: logmon sees 10.10.30.3)
    iifname "br-ircbot" oifname "br-back" ip saddr 10.10.30.3 ip daddr 10.10.10.224 tcp dport 514 accept
    # Hard-drop all private/internal destinations ahead of public 80/443
    iifname "br-ircbot" ip saddr 10.10.30.3 ip daddr @private_and_internal \
      limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "br-ircbot" ip saddr 10.10.30.3 ip daddr @private_and_internal drop
    iifname "br-ircbot" oifname $PUBIF ip saddr 10.10.30.3 tcp dport { 80, 443 } accept
    iifname "br-ircbot" limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "br-ircbot" drop
  }
}

# Operator decision (2026-12-10): br-ircbot NEVER NATs.
# Per-address SNAT on oifname $PUBIF ONLY, emitted alongside the BOT-OUT rules (design).
# Traffic to logmon (oifname "br-back") is NOT NATed, preserving real source IP 10.10.30.3.
table ip edge_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat - 1;
    oifname $PUBIF ip saddr 10.10.30.3 snat to 198.51.100.218
  }
}
```

---

## 5. Data and Databases

### Operator Policy 1 — Databases

1. **No shared database container.** A shared DB collapses inter-role isolation and turns a
   single SQL injection or credential leak into cluster-wide compromise.
2. **Package SQL inside the role's own container.**
3. **Prefer SQLite**, which needs no listening daemon or server credentials.
4. **If a server is needed, talk over a Unix socket only — no TCP:**
   - **MariaDB**: `skip-networking` (preferred), or `bind-address = 127.0.0.1` at most.
   - **PostgreSQL**: `listen_addresses = ''`.
5. **No database port ever on `backnet` or any shared network.**
6. **Self-contained consistent backup:** declare `database.dump_command` and
   `[backup.db_dump]` using a consistent dump (`mariadb-dump --single-transaction`,
   `pg_dump`/`pg_dumpall`, `sqlite3 .dump`) or `sqlite3 .backup`. Every non-decoy role
   must back something up (`lib/roles.py` refuses `backup.enabled = false` except on
   decoys).
7. **Self-test gate (`tests/passive/65-roles.sh`):** runs `ss -Hltn` across **every
   running container** (migrated or not; `honey` and `canary` excepted) and **FAILs** any
   non-loopback listener on database ports:
   `5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042`.
   For `database.mode = "socket-server"`, `65-roles.sh` additionally checks `ss -Hlx` for
   the declared `database.socket` and verifies zero TCP listener on the engine's port.

### Worked example A — SQLite (preferred)

Scaffold with `tools/new-role myapp --db sqlite`, which populates:

```toml
[container]
packages = ["sqlite3"]

[database]
mode         = "sqlite"
engine       = "sqlite3"
path         = "/var/lib/myapp/myapp.db"
dump_command = ["sqlite3", "-readonly", "/var/lib/myapp/myapp.db", ".dump"]

[backup]
enabled = true
paths   = [{ path = "/etc/myapp", mode = "plain" }]

[backup.db_dump]
filename = "myapp.sql"
mode     = "sealed"
```

Runtime best practices:
- Store `/var/lib/myapp/myapp.db` under systemd `StateDirectory=myapp` (`0700`, file
  `0600 myapp:myapp`).
- Set `PRAGMA journal_mode = WAL;`, `PRAGMA synchronous = NORMAL;`,
  `PRAGMA foreign_keys = ON;`, `PRAGMA busy_timeout = 5000;`, and a hard size ceiling
  `PRAGMA max_page_count = 16384;` (64 MiB at 4 KiB pages).
- `sqlite3 -readonly ... .dump` streams a WAL-safe text SQL snapshot directly to stdout
  into `age` with zero temp files. For large databases where binary online backup is
  preferred, use `sqlite3 .backup` into a `0700` temp file under `/run`, stream to
  stdout, and unlink (`[backup.db_dump].format = "sqlite-backup"` `(design)`).

### Worked example B — MariaDB over Unix socket

Scaffold with `tools/new-role myapp --db mariadb`, which sets:

```toml
[container]
packages = ["mariadb-server"]

[database]
mode         = "socket-server"
engine       = "mariadb"
path         = "/var/lib/mysql"
socket       = "/run/mysqld/mysqld.sock"
dump_command = ["mariadb-dump", "--all-databases", "--single-transaction"]

[backup.db_dump]
filename = "myapp.sql"
mode     = "sealed"
```

Container configuration (`/etc/mysql/mariadb.conf.d/99-socket-only.cnf`):

```ini
[mysqld]
skip-networking
socket = /run/mysqld/mysqld.sock
# Absolute ceiling only if a client library refuses Unix sockets:
# bind-address = 127.0.0.1
# Never bind 0.0.0.0, ::, or the backnet IP.
```

Authenticate the application via `IDENTIFIED VIA unix_socket` so no static DB password
file is required. Note that `tests/passive/65-roles.sh`'s `dbsocket` check enforces zero
TCP listener on `:3306` (including loopback) for `socket-server` roles, matching
`skip-networking`.

For **PostgreSQL**, `tools/new-role myapp --db postgresql` sets
`socket = "/run/postgresql/.s.PGSQL.5432"` and
`dump_command = ["runuser", "-u", "postgres", "--", "pg_dumpall"]`; configure
`listen_addresses = ''` in `/etc/postgresql/*/main/conf.d/99-socket-only.conf` and `peer`
authentication in `pg_hba.conf`.

---

## 6. Docker or Podman Inside a Role

### Operator Policy 3 — Nested containers

- **Prefer native Debian packages in a plain Incus system container.** Reach for Docker or
  Podman only for upstreams that ship exclusively as Compose / OCI images.
- **Opt-in per role only**: scaffold with `tools/new-role myapp --nesting podman` (or
  `docker`), which sets `[nesting].enabled = true`, `runtime`, `log_driver = "journald"`,
  `network_mode = "host"`, a digest-pinned `[[nesting.images]]` stub,
  `sandbox.systemd_profile = "nested-runtime"`, and
  `updates.non_apt_routine = "verify-digest"`. `lib/roles.py` rejects nesting on
  `required = true` roles and decoys; `tests/passive/65-roles.sh` verifies that the
  default Incus profile **never** has `security.nesting=true` and fails any non-nesting
  container where `security.nesting` is enabled.
- When enabled, the container receives `security.nesting=true` plus the syscall
  interception the nested runtime needs (`security.syscalls.intercept.mknod=true`,
  `security.syscalls.intercept.setxattr=true`).
- **Image pull egress (`updates.self_fetch`)**: if images are pulled *inside* the
  container, set `updates.self_fetch = true` and declare a `[[network.egress.allow]]`
  entry for the registry (with `mode = "restricted"`); otherwise import images from the
  host with zero role egress.
- **Honest security and maintenance cost**:
  1. **Larger kernel attack surface from that container.** Nesting and syscall
     interception expose nested user/mount/network namespaces, `overlayfs` mounts,
     mediated `mknod`/`setxattr`, and nested virtual networking to code inside that
     container. Kernel vulnerabilities in those subsystems become reachable from a
     nested container in a way they are not from a plain unprivileged Incus container.
  2. **An extra image and update stream the role owner must patch.** `12-updates`
     (`vh-ct-update`) patches Debian packages in the outer Incus container, **not**
     libraries inside OCI image layers. Every image must be pinned by immutable digest
     (`name[:tag]@sha256:<64 hex>`) with a `pinned_date`; `vh-ct-update` checks pin age
     against `[updates].pin_stale_days` (default `180`) and fires `pin-stale` (DEFCON 3)
     until the role owner reviews and re-pins.

### Incus system container vs. Docker container

| Dimension | Incus system container (default) | Docker / Podman inside Incus (opt-in) |
|---|---|---|
| **Memory & disk** | Full Debian 13 userland per container (~300–500 MiB disk, ~40–80 MiB idle RAM) | Shared image layers; minimal scratch/distroless images can be <20 MiB |
| **Init & manageability** | Native systemd, `rsyslog`, `logrotate`, `unattended-upgrades`, `needrestart` — identical operations across all roles | Single PID 1 per OCI container; Compose needed for multi-process stacks |
| **Isolation boundary** | Unprivileged UID-shifted rootfs, no nested namespaces, host `bridge isolate` + `inet edge` + host `auditd`/`AIDE` | Requires `security.nesting=true` + syscall interception; nested bridge networks sit outside host `bridge isolate` |
| **Patching** | Nightly automatic Debian-security updates via `12-updates` | Manual OCI digest re-pinning + pull/recreate by the role owner (`pin-stale` tracks age) |
| **Logging & integrity** | Native `journald` → `rsyslog` → `logmon`; transparent rootfs for host AIDE | Must enforce `log_driver = "journald"`; overlayfs storage must be excluded from AIDE |

### Enforced guardrails (`lib/roles.py` + operational rules)

1. `nesting.log_driver` **must** be `"journald"` (`lib/roles.py` rejects any other value)
   so nested stdout/stderr flows through container `journald` → `rsyslog` → `logmon` under
   `SystemMaxUse` caps.
2. `nesting.images` **must** be non-empty and every `ref` **must** include `@sha256:<64 hex>`
   plus `pinned_date` (`YYYY-MM-DD`).
3. `nesting.network_mode` **must** be `"host"` whenever `network.ports.public` is set, so
   services log real client source IPs rather than a nested Docker bridge NAT address.
4. `container.limits.memory` and `container.limits.processes >= 64` are mandatory.
5. Never bind-mount `/var/run/docker.sock` into an application container, and never bind
   internal DB/Redis sidecars to non-loopback addresses.

---

## 7. Logging, Monitoring, Defcon Rules, and Heartbeats

### Operator Policy 5 — Logging

1. **Forward to `logmon` via rsyslog, named by sender source IP (log-spoofing lesson).**
   Every role with `logging.forward = true` sends selected programs over TCP `514`
   (`50-forward.conf`) to `logmon`. `logmon`'s `10-receive.conf` ignores the syslog
   `HOSTNAME` header and maps the sender's TCP source IP via `/etc/rsyslog.d/srchost.json`
   to `/var/log/remote/<role>/<program>.log`. A compromised container cannot spoof another
   container's hostname—which is why Policy 2 forbids bridge NAT.
2. **Hard-cap local logs.** Incus `dir`-storage snapshots copy entire container rootfs
   trees. Uncapped journals or logs bloat snapshots and exhaust host disk. Every container
   receives `journald` `SystemMaxUse`, `/etc/logrotate.d/rsyslog`, and hourly
   `logrotate.timer`. Prefer logging to stderr/journald (`SyslogIdentifier=<role>`); if a
   daemon only writes a file, declare `[[logging.imfiles]]`, keep
   `templates/etc/rsyslog.d/40-<role>.conf`, and ship a capped `logrotate` drop-in.
3. **Never log every request of a high-volume service at full detail (DNS lesson).**
   High-QPS services (authoritative DNS, busy web/bot handlers) must never flood `logmon`
   with per-request verbose lines; emit periodic aggregate `STATS key=val ...` lines plus
   security/error events only.

### Operator Policy 6 — Monitoring, defcon rules, rule samples, and forged-line tests

1. **Declare every logged program in `[[logging.programs]]`**, either:
   - `disposition = "handled"` with explicit `rule_ids` (matching `[[defcon_rules]]` or a
     core rule in `docs/runbook.md`), OR
   - `disposition = "ignored"` with a `reason` ≥ 10 characters (for benign noisy daemons).
   Any program forwarded to `logmon` that is not known to `defcon` triggers the
   **`unknown-log-program`** rename guard—that is intentional (it detects renamed binaries
   and rogue daemons). Set `forward_by_name = true` when the daemon uses a facility not
   forwarded by default (e.g. `daemon`).
2. **Ship defcon rules and enable a heartbeat (`logging.heartbeat = true`)** for every
   role that runs a daemon.
   - `[[defcon_rules]]` in `manifest.toml` declares rule metadata, verifies that every
     `runbook_anchor` is listed in `[docs].runbook_anchors` and exists in
     `docs/runbook.md`, and **requires `samples`** (at least one verbatim line as `logmon`
     stores it: `<iso time> <host> <program>: <message>`).
   - Matcher logic currently lives in `components/defcon/src/rules.rs` (including 0.8.0's
     `pin-stale`, `pin-ok`, and `bot-egress`); per-role declarative matcher loading via
     `roles/<role>/defcon-rules.toml` is `(design)`.
3. **Rule sample replay (`tools/role-rule-samples.py`) + forgery-rejection tests**:
   - **Automated gate (`tools/role-rule-samples.py`, run by `tools/security-gate.sh`):**
     runs a positive control first (`PIN-STALE` → `pin-stale` DEFCON 3, so a broken replay
     cannot silently pass), then replays every `[[defcon_rules]].samples` line alone
     through the real `defcon --replay` against a `defcon.toml` rendered from
     `config.example.toml` and asserts the rule fires at one of its declared levels. The
     template's placeholder `TODO` sample intentionally fails until replaced with a real
     verbatim line.
   - **Lab real-event tests:** must trigger the real daemon or kernel event—never
     `logger -t` standing in for a real daemon.
   - **Forged-line rejection tests:** inject spoofed lines (e.g. from `honey` or from the
     role container claiming `host`, `kernel`, or another program) and verify that
     `logmon` files them under the sender's real IP directory (or `untrusted.log`) and
     `defcon` does **not** fire the spoofed rule (as in `v080_pin_stale_and_bot_egress`
     rejecting `PIN-STALE` sent by `www`).
4. **Viewers and digest**: declare read-only host log viewers in `[[viewers]]` (templates
   under `roles/<role>/templates/host/usr/local/bin/<name>`, installed in `09-viewers` and
   `vh-view`). Keep `vh-digest` inputs strictly integer counters from
   `defcon-YYYY-MM-DD.jsonl` and `updates.json` (which carries `pins` ages from
   `vh-ct-update`).

---

## 8. Secrets, Integrity, Updates, and Randomisation

### Operator Policy 7 — Secrets

- **Never put real secrets in `roles/<role>/`, a template, a fixture, or a commit.**
- Templates use `@@{placeholder}` tokens only; real values arrive at install time from
  host-side secret files (`0600 root:root` under `/etc/vanityhost/secrets/`, referenced
  via `secrets.<key>` in `config.toml`) and are never printed to stdout or logs.
- **Container file permissions**: set `owner = "<service>"`, `group = "<service>"`, and
  `mode = "0600"` in `[[secrets]]` (Policy 7). Paired with `ProtectSystem=strict` (making
  `/etc/<role>` read-only to the running daemon) and Landlock (dropping access to
  `/etc/<role>` after boot), only the service user can read the secret at startup and the
  running process cannot overwrite it. *(Note: `lib/roles.py` defaults `owner = "root"`
  and allows `"0640"`, so explicitly set the service user and `"0600"` in your manifest.)*
- **Leak-rejection hooks**:
  - `.githooks/pre-commit`, `.githooks/commit-msg`, and `.githooks/pre-push` run
    `tools/check-private.py` automatically (`git config core.hooksPath .githooks`).
  - Run `python3 -I tools/check-private.py commits origin/v0.1..HEAD` (and
    `tools/security-gate.sh`, which runs `tools/check-private.py commits --all`) before
    every merge.

### Operator Policy 8 — Integrity (`14-integrity`) and updates (`12-updates`)

#### AIDE (`vh-aide`)

`phases/14-integrity.sh` runs AIDE on the **host only**, scanning both host trees and
every container's rootfs at
`/var/lib/incus/storage-pools/<pool>/containers/<c>/rootfs/...` with
`VH = p+i+n+u+g+s+m+c+sha256+ftype` and permissions-only `VHP = p+u+g+ftype`.

Declare mutable role paths in `[integrity]` `(design)` so nightly `vh-aide --check` does
not page on expected writes:

- **Exclude (`aide_exclude`)**: logs (`/var/log`), databases and WAL/SHM files
  (`/var/lib/<role>/*.db*`, `/var/lib/mysql`, `/var/lib/postgresql`), caches, runtime
  sockets (`/run`), and nested container storage (`/var/lib/docker`, `/var/lib/containers`).
- **Permissions-only (`aide_perms_only`, `VHP`)**: secret files and auto-renewed TLS
  certificates (catches mode/owner tampering without storing secret hashes in
  `/var/lib/aide/vh-aide.db` or alerting on rotation).
- **Hashed & watched**: `/usr/local/bin/<role>`, `/etc/systemd/system/<role>.service`,
  and static `/etc/<role>/` configs.

#### `auditd` (host-only)

Never install `auditd` inside a container. Unprivileged containers share the host's audit
namespace and cannot load audit rules; the host's `auditd`
(`/etc/audit/rules.d/50-vanityhost.rules`, locked with `-e 2` until reboot) watches
container rootfs inodes directly and catches both in-container and host-side writes. Add
high-value role config paths via `[integrity].audit_watches` `(design)`.

#### Updates (`12-updates`, Decision #1 revised 2026-12-10)

Container Debian-security updates come strictly from `phases/12-updates.sh`
(`vh-ct-update`) and **never depend on a role's own `network.egress.mode`**:

- **`apt_strategy = "auto"`** (default): `12-updates` installs `unattended-upgrades`
  (`52security-only`, neutral Debian-security origins only) + `needrestart`, masks
  `apt-daily.timer` and `apt-daily-upgrade.timer`, and runs `apt` inside the container
  through the cluster's update path (`[updates].apt_proxy` or the backnet's NAT —
  `lib/config.py check` already fails `[updates].enabled = true` if neither exists, and
  `vh-ct-update` passes `Error-Mode=any` so a broken update path fails loudly instead of
  looking up-to-date). Works even when `network.egress.mode = "none"`. Verified by
  `lab/test-role-updates.sh`.
- **`apt_strategy = "manual-refresh"`**: the operator triggers refreshes over the same
  update path; no role egress required.
- **`apt_strategy = "rebuild-only"`**: nothing is fetched in place; container is rebuilt
  on upgrade.
- **`updates.self_fetch = true`** (default `false`): set **only** when the role's own
  processes download updates inside the container (`pip`, `podman auto-update`, or an
  in-container OCI image pull). Only then does `lib/roles.py` require
  `network.egress.mode != "none"`.
- **Decoys (`kind = "decoy"`)**: `lib/roles.py` refuses both `apt_strategy = "auto"`
  and `updates.self_fetch = true` (decoys have no automated update path and no egress).
- **Non-apt pins**: `lib/render.py` exports every enabled role's `[[artefacts]]` and
  `[[nesting.images]]` (`pinned_date`) into `ct-update.json` `pins`. `vh-ct-update` (and
  `vh-ct-update --pins-only`) checks each pin on the host clock against
  `[updates].pin_stale_days` (default `180`), emitting `PIN-STALE` (DEFCON 3 `pin-stale`)
  or `PIN-OK` (DEFCON 5) and feeding `vh-digest`'s `pins:` section.

### Operator Policy 9 — Per-install randomisation

Follow the neutrality and randomisation rules in [docs/developer.md](developer.md):

1. **Zero giveaway words in container files or paths**: never put `vanityhost`, `canary`,
   `honey`, or `logmon` in any container template, systemd `Description=`, banner, or
   AppArmor profile filename inside a container (`lib/render.py`'s `neutralise()` and
   `tests/passive/70-fingerprint.sh` enforce this). *(Note: if you used `tools/new-role`,
   replace the generated `Description=vanityhost role <name>` in
   `templates/etc/systemd/system/<name>.service` with a neutral service description before
   committing, and keep AppArmor profile names neutral.)*
2. **Never hardcode the container name**: host scripts use `@@{ct_<name>}` /
   `$VH_CT_<NAME>` (`[roles.<name>].name`, drawn per install by `tools/new-config` from
   `lib/profiles.toml`); tests use `ct <name>`.
3. **Randomise fingerprintable surfaces**: mark attacker-visible keys with
   `neutral_visible = true` in `[config_schema]`, draw variable banners, non-fixed ports,
   and default paths in `tools/new-config` from `lib/profiles.toml` (`[fingerprint]`
   `(design)`), and verify with `tools/test-new-config.py`.

---

## 9. Backups and Restore

`11-backup` enforces a strict one-way trust boundary: **no decryption key ever resides on
the host.** `vh-backup-export` writes plain files and `age`-encrypted archives (public
recipients from `[backup].recipients_file` only) to `outbox_dir`; the off-box puller
(`vh-backup`) fetches them read-only over WireGuard via `rrsync -ro`.

Every non-decoy role **must** back something up: `lib/roles.py` refuses
`backup.enabled = false` for non-decoys and refuses an enabled backup with no `paths`, no
`db_dump`, and no `[[secrets]]`.

### What goes into the export

Declared in `[backup]` and `[database]` (compiled into the exporter's role manifest
`(design)`):

| Source | Mode | Examples |
|---|---|---|
| `backup.paths` (`mode = "plain"`) | Unencrypted | Non-secret static content, public config (set `preserve_meta = true` if modes/owners matter) |
| `backup.paths` (`mode = "sealed"`) | `age -R recipients_file` | Container-local secrets, TLS keys, auth tokens (unless `secrets[].backup_exclude = true`) |
| `backup.db_dump` + `database.dump_command` | `"sealed"` (default) | Consistent DB snapshot (`sqlite3 .dump`/`.backup`, `mariadb-dump --single-transaction`, `pg_dumpall`) |

Never export logs, `/var/cache`, runtime sockets, or pinned reproducible binaries.

### Restore verification test

Every role with `[backup].enabled = true` must prove an end-to-end restore in its lab test:

1. Seed known state (insert DB rows and create a marker file in a backed-up path).
2. Run `phases/11-backup.sh -c lab/lab.toml export`.
3. Verify `manifest.json` sha256 sums and confirm every `sealed` artifact is `age`-encrypted
   (never plaintext).
4. Decrypt with the lab test `age` identity (`lab/lab-age.sh`), restore with
   `phases/restore.sh -c lab/lab.toml apply --from <dir>`, restart the daemon, and assert
   the seeded rows and files match pre-backup state.

---

## 10. Testing

### 10.1 Selftest additions (`10-selftest` and `tests/passive/65-roles.sh`)

`tests/passive/65-roles.sh` runs automatically during `phases/10-selftest.sh apply` using
`$RENDER/roles-check.json` (emitted by `lib/render.py`) and checks:

1. Default Incus profile does not have `security.nesting=true`.
2. **Every running container** (migrated or not; `honey` and `canary` excepted): no
   non-loopback TCP listener on any of the 10 database ports
   (`5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042`).
3. Per manifest-managed container: `security.nesting` matches `nesting.enabled`; for
   `socket-server`, declared Unix socket present and zero TCP listener on the engine's
   port; every non-optional `network.ports.listen` port listening; every `verify_units`
   unit active; every `mask_units` unit masked; `limits.{memory,cpu,processes}` match
   Incus config; every `[[accounts]]` entry exists with declared home and shell; for
   `sandbox.systemd_profile = "strict"`, `verify_units[0]` has `NoNewPrivileges=yes` and
   `ProtectSystem=strict`.
4. Your role's `selftest.passive_script` (`roles/<name>/tests/passive.sh`), which sources
   `tests/lib.sh` and uses `mark` + `expect N` (with `N >= selftest.min_checks`) and
   `done_`. Always prove a command actually ran (`runs <role>` or an `END` sentinel) before
   any negative assertion ("no listener", "no giveaway word"). Add a secret-permissions
   check (`stat -c '%a %U:%G'` == `600 <svc>:<svc>`) in `passive.sh`.

### 10.2 Lab VM procedure

All integration testing runs in the local VirtualBox lab VM—never on production:

```bash
# 1. Full from-scratch proof: restore base Debian 13 snapshot `clean`
#    (or `10-selftest` for fast role-only iteration, as roles/_template/tests/lab.sh does)
lab/vbox-lab.sh restore clean

# 2. Push the working tree and apply the full stack (or 07-roles on 10-selftest)
lab/vbox-lab.sh push
lab/vbox-lab.sh run ./install.sh -c lab/lab.toml

# 3. Prove idempotency (second apply must print " 0 changed")
lab/vbox-lab.sh run phases/07-roles.sh -c lab/lab.toml apply

# 4. Run passive selftest, role real-event lab suite, and active red-team checks
lab/vbox-lab.sh run phases/10-selftest.sh -c lab/lab.toml apply
roles/<role>/tests/lab.sh
lab/vbox-lab.sh run phases/10-selftest.sh -c lab/lab.toml redteam
```

### 10.3 Red-team checks (`tests/active/redteam.sh` + `roles/<role>/tests/redteam.sh` `(design)`)

Prove every containment boundary with real packets and real events (simulating a
compromised root shell in the container via `incus exec`):

1. **Database port check**: verify `ss -Hltn` shows zero non-loopback DB ports and probe
   `3306`/`5432`/`6379`/`27017` from a sibling container on `backnet` → refused/dropped.
2. **Egress denied**: from inside the container, attempt connections to an undeclared
   external IP (`192.0.2.1:443`, `192.0.2.1:8080`), to `canary` (`10.10.10.230`), and to
   host port `22` → every attempt fails, `canary` sees **0 packets** (0 DEFCON 1), host
   `nftables` logs `egress.log_prefix`, and `defcon --replay` emits the DEFCON 2 rule.
3. **Bridge isolation (L2)**: from a sibling container on `backnet` (and on a private
   per-role bridge in the reverse direction), attempt TCP connects to undeclared ports →
   dropped by `table bridge isolate`. Verify `incus network get <br> ipv4.nat` is `false`.
4. **Forged log lines**: verify `tools/role-rule-samples.py` passes in
   `tools/security-gate.sh`, AND send spoofed `logger` lines from the role container and
   from `honey` claiming another hostname (`host`, `znc`) or privileged program (`kernel`,
   `vh-updates`, `systemd`) → verify `logmon` attributes them strictly to the sender's
   true IP directory (`srchost.json`) or `untrusted.log`, and `defcon --replay` does
   **not** fire the spoofed rule (firing `unknown-log-program` if unregistered).

---

## 11. Worked Example: `ircbot`

This walkthrough packages the two-container IRC bot from
[docs/design/ircbot.md](design/ircbot.md) against `9f87848`'s `lib/roles.py` schema, the
nine operator policies, and the 2026-12-10 operator decision on per-address uplink SNAT.
Where the policies tighten an earlier choice in `ircbot.md` (no NAT on `private:ircbot`,
topology-only IPC without an extra shared key, and `0600` service-owned secret files), the
manifest below follows the current policies.

### Architecture overview

- **Two containers on a private per-role bridge (`private:ircbot`, `10.10.30.0/24`,
  `ipv4.nat=false`, `ipv6.nat=false`)**:
  - **`ircbot`** (`10.10.10.225` on `backnet`, `10.10.30.2` on `br-ircbot`): runs the
    IRCv3 client, SQLite database (`/var/lib/ircbot/bot.db` for `!seen` without snippets
    and `!tell` memos), and ZNC credentials (`/etc/ircbot/auth.toml`,
    `0600 ircbot:ircbot`). Connects **only** to `znc` (`10.10.10.223:6697`, leaf-cert
    SHA-256 pinned) on `backnet` and to `ircbot-fetch` (`10.10.30.3:9100`) on `br-ircbot`.
    **Zero internet egress, zero DNS** (`egress.mode = "none"`); Debian security updates
    still arrive via `12-updates` (`apt_strategy = "auto"`, `self_fetch = false`).
  - **`ircbot-fetch`** (`10.10.30.3` on `br-ircbot` **only** — no `backnet` NIC):
    stateless URL title & YouTube oEmbed fetcher. Holds **no** ZNC credentials, **no**
    SQLite DB, and **no** channel/nick context. Allowed outbound only to host `dnsmasq`
    (`stop-dns-rebind` on `10.10.30.1:53`), `logmon:514/tcp` (routed un-NATed so `logmon`
    sees `10.10.30.3`), and public TCP `80`/`443` via a **per-address SNAT rule on
    `oifname $PUBIF` only** `(design)` with `@private_and_internal` hard-dropped first.
- **Three-layer SSRF defence on URL expansion**:
  1. **Application**: allows only `http`/`https` on `80`/`443`, resolves IPv4 `A` records
     via `hickory-resolver`, rejects RFC 1918 / loopback / link-local / CGNAT / multicast
     / `198.51.100.216/29` **before** `connect()`, pins the validated `SocketAddr`, and
     re-validates every redirect hop (max 3 hops, 512 KiB body cap, 5 s timeout, streaming
     `html5ever` `<head>` parse, `og:title` first then `<title>`).
  2. **Host DNS**: `dnsmasq` on `br-ircbot` (`10.10.30.1`) enforces `stop-dns-rebind`
     `(design)`.
  3. **Host `nftables` + Linux sandbox**: `inet edge forward` drops `@private_and_internal`
     ahead of `80`/`443` and logs violations as `BOT-OUT: ` (already handled by `defcon`
     0.8.0's `bot-egress` DEFCON 2 rule); `bridge isolate` drops reverse connections from
     `ircbot-fetch` to `ircbot`; both Rust binaries enforce Landlock ABI V6 + seccomp-bpf
     (`ircbot-fetch` has an empty FS ruleset post-startup).

### Annotated `roles/ircbot/manifest.toml`

```toml
# 1. Identity — top-level keys matching lib/roles.py (schema_version = 1).
schema_version = 1
name           = "ircbot"
description    = "Sandboxed IRCv3 bot (URL titles, !seen, memos) split across two containers"
kind           = "service"
required       = false
phase          = "07-roles"
after          = ["znc"]                    # znc must exist so 07-roles can pin/print its cert

# 2. Multi-container split via [[containers]].
#    Allowing empty primary suffix and per-container egress/bridges overrides are (design).
[[containers]]
suffix       = "bot"                        # primary container (empty suffix "" is (design))
image        = ""                           # inherits [incus].image (Debian 13)
packages     = ["sqlite3", "libsqlite3-0"]
verify_units = ["ircbot.service"]
mask_units   = ["apt-daily.timer", "apt-daily-upgrade.timer"]
[containers.limits]
memory    = "256MiB"
cpu       = "1"
processes = 64
# Per-container network override (design):
# bridges = [{ role = "backnet", device = "eth0", ip_key = "backnet_ip" },
#            { role = "private:ircbot", device = "eth1", ip_key = "private_ip" }]
# egress  = { mode = "none", allow_dns_host = false, log_prefix = "BOT-OUT: " }

[[containers]]
suffix       = "fetch"                      # fetcher container (<roles.ircbot.name>-fetch)
image        = ""
packages     = []
verify_units = ["ircbot-fetch.service"]
mask_units   = ["apt-daily.timer", "apt-daily-upgrade.timer"]
[containers.limits]
memory    = "192MiB"
cpu       = "1"
processes = 48
# Per-container network override (design):
# bridges = [{ role = "private:ircbot", device = "eth0", ip_key = "fetch_private_ip" }]
# egress  = { mode = "restricted", deny_private = true, allow_dns_host = true,
#             log_prefix = "BOT-OUT: ", allow = [
#               { proto = "tcp", ports = [514], dest = "role:logmon", note = "routed rsyslog, real src IP" },
#               { proto = "tcp", ports = [80, 443], dest = "internet", note = "public URL titles and YouTube oEmbed (uplink-only SNAT)" },
#             ] }

# 3. Network — Policy 2: private bridge NEVER NATs (lib/roles.py refuses nat = true).
#    Per-bridge L2 allow rules and uplink-only SNAT rendering are (design).
[network]
private_bridges = [
  { label = "ircbot", cidr_key = "ircbot.private_cidr", host_ip_key = "ircbot.private_host_ip", nat = false },
  # Proposal (design): allow = [{ from = "bot", to = "fetch", proto = "tcp", port = 9100 }]
]
bridges = [
  { role = "backnet", device = "eth0", ip_key = "backnet_ip" },
  { role = "private:ircbot", device = "eth1", ip_key = "private_ip" },
]

[network.ports]
listen    = [{ proto = "tcp", port = 9100, bind = "any" }]   # ircbot-fetch bound to 10.10.30.3:9100
public    = []                                               # zero public exposure
wireguard = []
backnet   = []

[network.egress]
mode             = "restricted"
deny_private     = true
allow_dns_host   = true
log_prefix       = "BOT-OUT: "              # matched by defcon 0.8.0 bot-egress (DEFCON 2)
input_log_prefix = "BOT-OUT: "

[[network.egress.allow]]
proto = "tcp"
ports = [6697]
dest  = "role:znc"
note  = "ircbot -> ZNC over backnet (pinned leaf cert)"

[[network.egress.allow]]
proto = "tcp"
ports = [80, 443]
dest  = "internet"
note  = "ircbot-fetch public URL titles and YouTube oEmbed (host per-address uplink SNAT; private/internal dropped first)"

# 4. Accounts — non-login service accounts verified by 65-roles.sh and defcon.
[[accounts]]
name  = "ircbot"
home  = "/var/lib/ircbot"
shell = "/usr/sbin/nologin"

[[accounts]]
name  = "ircbot-fetch"
home  = "/nonexistent"
shell = "/usr/sbin/nologin"

# 5. Logging & defcon rules — Policies 5 & 6 (verbatim samples replayed by role-rule-samples.py).
[logging]
forward   = true
heartbeat = true

[[logging.programs]]
name            = "ircbot"
facility        = "daemon"
forward_by_name = true
disposition     = "handled"
rule_ids        = ["ircbot-reconnect-storm", "ircbot-op-denied", "ircbot-activity"]

[[logging.programs]]
name            = "ircbot-fetch"
facility        = "daemon"
forward_by_name = true
disposition     = "handled"
rule_ids        = ["ircbot-fetch-refused", "ircbot-fetch-refused-burst", "ircbot-activity"]

[[defcon_rules]]
id             = "bot-egress"
levels         = [2]
program        = "kernel"
runbook_anchor = "bot-egress"               # implemented in defcon 0.8.0
summary        = "Blocked packet from ircbot or ircbot-fetch (BOT-OUT:, keyed by SRC=)"
samples        = [
  "2026-12-10T12:00:00+00:00 irc kernel: BOT-OUT: IN=br-ircbot OUT=enp0s3 SRC=10.10.30.3 DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40000 DPT=80",
]

[[defcon_rules]]
id             = "ircbot-fetch-refused"
levels         = [4]
program        = "ircbot-fetch"
runbook_anchor = "ircbot-fetch-refused"
summary        = "SSRF/private-IP URL refused before connect()"
samples        = [
  "2026-12-10T12:00:01+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=42 reason=private_ip host=10.10.10.230 ip=10.10.10.230",
]

[[defcon_rules]]
id             = "ircbot-fetch-refused-burst"
levels         = [3]
program        = "ircbot-fetch"
runbook_anchor = "ircbot-fetch-refused"
summary        = ">= 5 refused URL fetches in 10 min (active SSRF probing)"
samples        = [
  "2026-12-10T12:00:01+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=43 reason=redirect_private host=evil.example ip=10.10.10.230 hop=2",
]

[[defcon_rules]]
id             = "ircbot-reconnect-storm"
levels         = [3]
program        = "ircbot"
runbook_anchor = "ircbot-reconnect-storm"
summary        = ">= 5 ZNC disconnect or TLS-pin failures in 10 min"
samples        = [
  "2026-12-10T12:00:02+00:00 ircbot ircbot: ZNC-DISCONNECT reason=eof attempt=5 backoff_s=60",
]

[[defcon_rules]]
id             = "ircbot-op-denied"
levels         = [3]
program        = "ircbot"
runbook_anchor = "ircbot-op-denied"
summary        = "Unauthenticated or non-allowlisted user invoked !bot command"
samples        = [
  "2026-12-10T12:00:03+00:00 ircbot ircbot: OP-DENIED cmd=mute nick=mallory account=- chan=#ops",
]

[[defcon_rules]]
id             = "ircbot-activity"
levels         = [5]
program        = "ircbot"
runbook_anchor = "ircbot-activity"
summary        = "Hourly integer STATS counters for vh-digest"
samples        = [
  "2026-12-10T13:00:00+00:00 ircbot ircbot: STATS period=1h titles_ok=7 youtube_ok=3 fetch_refused=1 seen=4 memos_delivered=1 memos_pending=2 reconnects=0",
]

# 6. Database — Policy 1: SQLite inside bot container, WAL mode, consistent dump.
[database]
mode         = "sqlite"
engine       = "sqlite3"
path         = "/var/lib/ircbot/bot.db"
dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]

# 7. Nesting — disabled (native Rust binaries in plain Incus system containers).
[nesting]
enabled = false

# 8. Pinned non-apt binaries — checked by vh-ct-update for pin-stale.
[[artefacts]]
name            = "ircbot"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot"
host_source_key = "ircbot.binary_file"
sha256          = { x86_64 = "config:ircbot.binary_sha256" }
pinned_date     = "2026-12-04"

[[artefacts]]
name            = "ircbot-fetch"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot-fetch"
host_source_key = "ircbot.fetch_binary_file"
sha256          = { x86_64 = "config:ircbot.fetch_binary_sha256" }
pinned_date     = "2026-12-04"

# 9. Secrets — Policy 7: host-sourced, 0600 owned by service user (no extra IPC key).
[[secrets]]
name       = "znc_auth"
config_key = "secrets.ircbot_auth_file"
dest_path  = "/etc/ircbot/auth.toml"
owner      = "ircbot"
group      = "ircbot"
mode       = "0600"
format     = "toml"

# 10. Backup — Policy 1 & §9: age-sealed SQL dump of seen/memos + sealed ZNC auth.
[backup]
enabled = true
paths   = [{ path = "/etc/ircbot/auth.toml", mode = "sealed" }]
[backup.db_dump]
filename = "bot.sql"
mode     = "sealed"

# 11. Updates & sandbox — Decision #1 revised: apt updates come from 12-updates (self_fetch = false).
[updates]
apt_strategy    = "auto"
self_fetch      = false
non_apt_routine = "verify-pin"

[sandbox]
systemd_profile = "strict"

# 12. Integrity (design) — exclude SQLite/logs from host AIDE; perms-only on auth.toml.
# [integrity]
# aide_exclude    = ["/var/lib/ircbot/bot.db*", "/var/log"]
# aide_perms_only = ["/etc/ircbot/auth.toml"]
# audit_watches   = [{ path = "/etc/ircbot/config.toml", key = "ircbot" }]

# 13. Host viewer, config schema, selftest, and required doc anchors.
[[viewers]]
name     = "ircbotlog"
template = "roles/ircbot/templates/host/usr/local/bin/ircbotlog"
arg_mode = "lines"
summary  = "ircbot and ircbot-fetch logs on logmon, live"

[config_schema]
section = "ircbot"
[config_schema.role_keys]
backnet_ip       = { type = "ipv4", required = true }
private_ip       = { type = "ipv4", required = true }
fetch_private_ip = { type = "ipv4", required = true }
[config_schema.keys]
private_cidr        = { type = "str", required = true }
private_host_ip     = { type = "ipv4", required = true }
binary_file         = { type = "str", required = true }
binary_sha256       = { type = "str", required = true }
fetch_binary_file   = { type = "str", required = true }
fetch_binary_sha256 = { type = "str", required = true }
seen_store_snippet  = { type = "bool", default = false }

[selftest]
passive_script = "roles/ircbot/tests/passive.sh"
lab_test       = "roles/ircbot/tests/lab.sh"
min_checks     = 18

[docs]
runbook_anchors    = ["bot-egress", "ircbot-fetch-refused", "ircbot-reconnect-storm", "ircbot-op-denied", "ircbot-activity"]
config_ref_section = "roles-ircbot"
cheatsheet_section = "ircbot"
```

### Key design notes on `ircbot`

- **Why `ircbot-fetch` has no `backnet` NIC**: an HTML/TLS parser exploit in `ircbot-fetch`
  has zero L2 reachability to `znc`, `canary`, `logmon`, or `ircbot`'s SQLite DB; its only
  peer on `br-ircbot` is `10.10.30.2`, which `table bridge isolate` blocks it from
  initiating connections to.
- **How `ircbot-fetch` reaches the internet AND logs to `logmon` without bridge NAT
  `(design)`**: `br-ircbot` has `ipv4.nat=false`, so routed syslog traffic from
  `10.10.30.3` to `logmon` (`10.10.10.224:514`) arrives with real source IP `10.10.30.3`
  (mapped to `ircbot-fetch` in `srchost.json` / `defcon.toml` `[containers]`), while
  outbound TCP `80`/`443` gets a per-address SNAT rule on `oifname $PUBIF` only, next to
  its `BOT-OUT:` rules.
- **Why `samples` on burst rules note**: `tools/role-rule-samples.py` replays each sample
  line **alone**, so burst-threshold rules (like `ircbot-fetch-refused-burst` requiring 5
  lines in 10 min) either declare single-line triggers or need multi-line sample support
  when `ircbot` rules land in `defcon`.
- **Why `seen_store_snippet = false` and integer-only digest counters**: untrusted IRC
  chat text never enters `logmon`, `defcon`, or `vh-digest`.

---

## 12. Review Checklist

Run this checklist before merging any new role:

- [ ] **Scaffold & scope**: created from `tools/new-role`; service belongs in an
  unprivileged container (not a host phase); `required = false` and disabled by default
  so host is untouched when off; `docs/*.stub.md` merged into `docs/` and deleted.
- [ ] **Gates**: `python3 -I lib/roles.py check <role>`, `tools/role-rule-samples.py`,
  `python3 -I tools/test-roles.py`, and `tools/security-gate.sh` (manifests,
  `shellcheck -x`, no unpinned downloads, rule sample replay, `check-private commits --all`)
  all pass.
- [ ] **Lifecycle**: hooks use `set -euo pipefail`, validate configs before reload, report
  `0 changed` on second apply, and `status` makes zero changes.
- [ ] **Networking**: `network.egress.mode = "none"` (or minimal `allow` with
  `deny_private = true`; `internet` has `reason` ≥ 10 chars and `deny_private = true`);
  every private bridge has `nat = false` and a drop-by-default chain in
  `table bridge isolate`; same-host pairs use topology (no extra keys); WireGuard used
  only for off-host traffic; HTTP exposed via `www`/Caddy unless a public forward is
  justified.
- [ ] **Databases**: no shared DB container; SQLite preferred; any SQL server uses a Unix
  socket (`skip-networking` / `listen_addresses=''`, `bind-address=127.0.0.1` absolute
  max); `tests/passive/65-roles.sh` passes with zero non-loopback DB ports across all 10
  checked ports.
- [ ] **Nesting (if enabled)**: `nesting.enabled = false` unless upstream is Compose-only;
  when `true`, `log_driver = "journald"`, `sandbox.systemd_profile = "nested-runtime"`,
  `limits.memory` + `limits.processes >= 64`, all images `@sha256:` pinned with
  `pinned_date`, `updates.self_fetch = true` + registry allow if pulling in-container, no
  Docker socket exposed, and security/patching cost documented.
- [ ] **Logging & monitoring**: ships to `logmon` via rsyslog (source-IP attributed);
  `journald` and `logrotate` capped; high-volume request logging off; every logged program
  declared in `[[logging.programs]]` (passes `unknown-log-program`); every
  `[[defcon_rules]]` entry has verbatim `samples` and `docs/runbook.md` anchors;
  `logging.heartbeat = true` for daemons.
- [ ] **Secrets**: zero secrets in repo, templates, or commits; `[[secrets]]` set to
  `mode = "0600"` owned by the service user; `tools/check-private.py` clean.
- [ ] **Integrity & updates**: no `auditd` inside container; mutable logs/DB/state
  excluded from AIDE `(design)`; `apt-daily*` timers masked; `12-updates` strategy set
  (`updates.self_fetch = false` unless daemon self-fetches); all `[[artefacts]]` and
  `[[nesting.images]]` have `pinned_date` verified by `vh-ct-update --pins-only`.
- [ ] **Randomisation**: zero giveaway words in container files/paths (including unit
  `Description=` and AppArmor filenames); reads `$VH_CT_<NAME>`; fingerprintable surfaces
  randomised via `tools/new-config`.
- [ ] **Backup & restore**: `backup.enabled = true` (non-decoys) with at least one of
  `paths`, `db_dump`, or `[[secrets]]`; consistent dump or `sqlite3 .backup`; secrets and
  DB dump `age`-sealed; lab restore round-trip passes.
- [ ] **Tests**: `tests/passive.sh` uses `mark`/`expect` with positive controls; lab VM
  test passes idempotency, `65-roles.sh` 10-port DB check, egress-denied, `bridge isolate`
  L2 isolation, `role-rule-samples.py`, and spoofed-source forged-line rejection.
