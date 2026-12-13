# Role Developer Guide

> Matches `v0.1` + `neon/core-1` (two-container roles end-to-end, `defcon` 0.8.6,
> manifest `[backup]` export/restore via `vh-backup-roles`, and
> [docs/design/role-framework-changes.md](design/role-framework-changes.md)); parts
> marked `(design)` are not built yet. Locate every remaining unbuilt interface with
> `grep '(design)' docs/role-developer-guide.md`.

This guide is the specification and implementation manual for packaging a new service as a
vanityhost role. It assumes familiarity with Linux namespaces and cgroups, systemd unit
hardening, Incus system containers, nftables (`inet`, `ip`, and `bridge` families),
rsyslog, and `set -euo pipefail` shell scripting.

---

## 1. What a Role Is

A **role** is a self-contained service packaged under `roles/<name>/` that runs inside one
(or, for privilege separation, more than one) unprivileged Debian 13 Incus system container
and declares its full host contract in `roles/<name>/manifest.toml`.

As of `v0.1`, the framework builds and runs single- and multi-container roles end to end:
- `lib/roles.py` (`check`, `json`, `list`) — fail-closed manifest validator enforcing the
  per-container `[[containers]]` schema (zero silent inheritance), default-deny egress
  (`mode = "none"`), no NAT on private bridges, mandatory non-decoy backups,
  `updates.self_fetch`, Policy 7 secret defaults (`0600`, service account), and required
  verbatim `samples` (including multi-line burst samples) on every `[[defcon_rules]]`;
- `lib/mroles.py` — joins enabled manifest roles with `config.toml` (`config.py check`
  row `config.roles-manifest`), resolves container names, NICs, private bridges, egress
  destinations, apt proxy paths, nftables rules (including per-address uplink-only SNAT),
  `srchost.json` multi-NIC mappings, and emits `roles-install.json`;
- `roles/_template/` and `tools/new-role` — compliant, neutral default-deny role skeleton
  and scaffolder (`Description=<role>`, AppArmor `usr.local.bin.<role>`);
- `phases/03-firewall.sh`, `phases/05-incus.sh`, `phases/06-logmon.sh`,
  `phases/07-roles.sh`, `phases/08-defcon.sh`, `phases/11-backup.sh`, `phases/restore.sh`,
  `phases/12-updates.sh`, `phases/13-disk.sh`
  — render and install manifest roles, create `vhp<label>` private bridges (`ipv4.nat=false`,
  `ipv6.address=none`, `raw.dnsmasq=stop-dns-rebind`), wire `srchost.json`, `defcon.toml`,
  `50-forward.conf`, `backup-roles.json` (`vh-backup-roles`), `ct-update.json`, `disk.json`,
  and `zzzz-sandbox.conf`;
- `tests/passive/65-roles.sh` — checks every running non-decoy container for 10 database
  ports (passing zero-listener containers), plus per-unit checks including live
  `/proc/<MainPID>/status` `NoNewPrivs: 1`;
- `vh-ct-update --pins-only`, `defcon` 0.8.6 (`pin-stale`, `pin-ok`, `bot-egress`,
  host-only `kernel:` firewall lines, per-container manifest `[program_sources]` bindings,
  `log-forgery` DEFCON 2, and SYN-only `FWD-DROP` classification), and `vh-digest` pin-age reporting;
- `tools/role-rule-samples.py` — replays every `[[defcon_rules]].samples` entry (and
  forged variants from other containers) through `defcon --replay` inside
  `tools/security-gate.sh`.

Remaining unbuilt pieces `(design)` (per `docs/design/role-framework-changes.md`):
migration steps 1–7 for the six hard-coded legacy roles (`znc`, `ns`, `www`, `canary`,
`honey`, `logmon`), host-side role file/viewer rendering (`roles/<r>/templates/host/`),
public/WireGuard port rendering for manifest roles, `[integrity]` AIDE/auditd manifest hooks,
and `07-roles remove`.

### Core vs. optional roles

| Class | Manifest fields | Roles | Contract |
|---|---|---|---|
| **Core (mandatory)** | `required = true` | `logmon` (`kind = "infra"`, `phase = "06-logmon"`), `canary` (`kind = "decoy"`, `phase = "07-roles"`) | `lib/roles.py` restricts `required = true` to `logmon` and `canary`. They provide centralised telemetry (`logmon` rsyslog + `defcon`) and internal lateral-movement detection (`canary`). |
| **Built-in optional** | `required = false` | `www`, `ns`, `znc` (`kind = "service"`), `honey` (`kind = "decoy"`) | Controlled by `[roles.<name>].enabled`. Reserved in `lib/roles.py` (`LEGACY_ROLES`) until migration steps 1–6 move each into `roles/<name>/manifest.toml`. |
| **Add-on optional** | `required = false`, `kind = "service"` | e.g. `ircbot`, future services | Disabled by default (`[roles.<name>].enabled = false`). When disabled, installs no container, bridge, nftables rule, secret, or viewer (zero change to rendered files). |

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
substitutes `@@{role}` / `@@{ROLE}` (setting neutral `Description=<role>` and AppArmor
profile path `templates/etc/apparmor.d/usr.local.bin.<role>`), applies any `--public` /
`--db` / `--nesting` / `--apparmor` edits, runs `python3 -I lib/roles.py check <name>`,
and prints the 5-step TODO checklist.

### Anatomy of a generated role directory

Single-container role (`[container]`):

```text
roles/<role>/
├── manifest.toml                         # Declarative contract validated by lib/roles.py
├── hooks/
│   └── configure.sh                      # Optional idempotent post-push hook (delete if unused)
├── templates/
│   ├── etc/
│   │   ├── apparmor.d/usr.local.bin.<role>  # Only kept with --apparmor (Debian binary naming)
│   │   ├── rsyslog.d/40-<role>.conf      # Only if daemon writes a file (logging.imfiles); else delete
│   │   └── systemd/system/<role>.service # Hardened strict systemd unit (Description=<role>)
│   └── host/usr/local/bin/<viewer>       # Optional host viewer template(s) for [[viewers]] (design)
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

Multi-container role (`[[containers]]`): container templates live under per-container
subdirectories `roles/<role>/templates/<suffix|primary>/<path>` (`primary` for the
container with `suffix = ""`, `<suffix>` for every other container). A role's own config
keys are exposed to its templates as `@@{<key>}` and may not shadow global template names. Values
render as TOML: a bool `true`/`false`, an int as is, a list an inline array (`channels = @@{bot_channels}`,
unquoted); a str raw (quote it yourself: `nick = "@@{bot_nick}"`).

Validation commands you run while authoring:

```bash
python3 -I lib/roles.py check <role>       # validate this role's manifest (unknown keys fail closed)
python3 -I lib/roles.py check              # validate every role manifest under roles/*/
python3 -I lib/roles.py list               # print discovered roles in dependency-resolved install order
python3 -I lib/config.py check config.toml # config.roles-manifest: validate enabled roles vs config
python3 -I lib/render.py config.toml build/r && jq . build/r/roles-install.json
python3 -I tools/role-rule-samples.py components/defcon/target/release/defcon build/r/logmon/etc/defcon/defcon.toml
VH_TEST_DEFCON_TOML=build/r/logmon/etc/defcon/defcon.toml python3 -I tools/test-roles.py
tools/security-gate.sh                     # manifests + shellcheck + unpinned-download scan + rule samples + forgeries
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

#### `[container]` vs. `[[containers]]` — per-container schema (no inheritance)

Declare **exactly one** of `[container]` (single-container role) or `[[containers]]` (two
or more entries):

- **Single-container role (`[container]`):** `network`, `accounts`, `groups`, `database`,
  `nesting`, `artefacts`, `secrets`, `updates`, and `sandbox` sit at the top level of
  `manifest.toml`.
- **Multi-container role (`[[containers]]`):** every container-scoped section (`network`
  [bridges, ports, egress], `accounts`, `groups`, `database`, `nesting`, `artefacts`,
  `secrets`, `updates`, `sandbox`) MUST be declared inside each `[[containers]]` entry.
  **There is no inheritance**: placing any of those sections at role level in a
  `[[containers]]` role is refused by `lib/roles.py` (only `[network].private_bridges`
  stays at role level). Omitted per-container sections take their schema defaults
  (including `egress.mode = "none"` and zero secrets).
- **`suffix` and reserved `"primary"`:** each `[[containers]]` entry requires a unique
  `suffix` matching `^([a-z0-9]{1,12})?$`. At most one entry may set `suffix = ""`,
  giving the primary container the unsuffixed name `<role>` (others are `<role>-<suffix>`).
  The literal suffix `"primary"` is **reserved**—it refers to the unsuffixed container in
  `dest = "container:primary"` and `roles/<role>/templates/primary/<path>`.

| Field | Type | Default | Description |
|---|---|---|---|
| `suffix` | str | *(required in `[[containers]]`)* | `""` for primary (`<role>`) or `1–12` lowercase alphanumeric (`<role>-<suffix>`); `"primary"` is reserved. |
| `image` | str | `""` | Incus image alias (`images:debian/13`); `""` inherits `[incus].image`. |
| `packages` | list[str] | `[]` | Debian packages installed with `--no-install-recommends`. |
| `verify_units` | list[str] | `[]` | Systemd `.service`/`.timer`/`.socket` units enabled, started, and checked active by `65-roles.sh` and `vh-ct-update`. |
| `mask_units` | list[str] | `[]` | Units verified `masked` by `65-roles.sh`. |
| `limits.memory` | str | `""` | Incus `limits.memory` (`<N>MiB` or `<N>GiB`). Required for decoys and nested runtimes. |
| `limits.cpu` | str | `""` | Incus `limits.cpu` (whole integer string, e.g. `"1"`). |
| `limits.processes` | int | `0` | Incus `limits.processes` (`0` = unset, or `>= 32`; `>= 64` required for decoys and nested runtimes). |
| `neutral_allow_words` | list[str] | `[]` | Words exempted from `neutralise()`; allowed **only** when `kind = "decoy"`. |

#### `[network]` — private bridges, NICs, ports, and egress

| Field | Type | Default | Description |
|---|---|---|---|
| `private_bridges` *(role-level)* | list[table] | `[]` | `[[containers]]` roles only: `{ label, cidr_key, host_ip_key, nat = false }`. `nat = true` is **refused** by `lib/roles.py`. `cidr_key` and `host_ip_key` must be `roles.<role>.<key>` declared in `config_schema.role_keys` (`cidr` and `ipv4`). Rendered by `05-incus` as bridge `vhp<label>`. |
| `bridges` | list[table] | `[{ role = "backnet", device = "eth0", ip_key = "backnet_ip" }]` | `{ role = "backnet"\|"honeynet"\|"private:<label>", device = "ethN", ip_key, nat? }`. At least one bridge; `eth0` must be first; `ip_key` must be unique across the whole role and declared in `config_schema.role_keys`. `honeynet` never allows `nat = true`. |
| `ports.listen` | list[table] | `[]` | Every listening socket in the container: `{ proto = "tcp"\|"udp", port \| port_key, bind = "backnet"\|"honeynet"\|"loopback"\|"any", optional = false }`. Non-loopback DB ports are rejected except on decoys. |
| `ports.public` | list[table] | `[]` | Public DNAT/forward on `[roles.<name>].public_ip`: `{ proto, port \| port_key, source = "any"\|"config:<dotted>", snat = false, ping_limit_key = "" }`. Requires `config_schema.role_keys.public_ip`. *(Rendering for manifest roles is `(design)`.)* |
| `ports.wireguard` | list[table] | `[]` | WireGuard-only access: `{ proto = "tcp"\|"udp"\|"any", port \| port_key, toggle_key = "" }`. *(Rendering for manifest roles is `(design)`.)* |
| `ports.backnet` | list[table] | `[]` | Peer-to-peer allow on `backnet`: `{ proto = "tcp"\|"udp"\|"any", port \| port_key, from = ["any"\|"role:<name>"] }`. |
| `caddy_upstream` | table | `{}` | `{ vhost_key, port, path_prefix = "/", tls_verify = false }` — registers a reverse-proxy upstream on `www`/Caddy instead of opening a public forward `(design)`. |
| `egress.mode` | str | `"none"` | `"none"` (default deny: zero outbound), `"restricted"` (requires non-empty `egress.allow`), or `"internet"` (requires `reason` ≥ 10 chars; forbidden for decoys). |
| `egress.reason` | str | `""` | Required (≥ 10 characters) when `egress.mode = "internet"` to explain why a destination allow-list cannot suffice. |
| `egress.deny_private` | bool | `true` for `restricted` and `internet` | Drops RFC 1918, CGNAT, loopback, link-local, multicast, `0/8`, and `[uplink].block` ahead of any internet accept. `deny_private = false` with `mode = "internet"` is **refused**. |
| `egress.allow_dns_host` | bool | `true` unless `honeynet` or `mode = "none"` | Allows TCP/UDP `53` to the host bridge's `dnsmasq` (`stop-dns-rebind`). Otherwise DNS from that container is logged and dropped. Forbidden on `honeynet`. Also decides the container's static `/etc/resolv.conf`: the bridge's `dnsmasq`, or no nameserver at all (no container runs `systemd-resolved`: [security.md](security.md#role-container-resolver)). |
| `egress.log_prefix` | str | `"FWD-DROP: "` | Kernel nftables log prefix; one of `FWD-DROP: `, `CANARY-OUT: `, `HONEY-OUT: `, `HONEY-IN: `, `BOT-OUT: `. Decoys must not use `FWD-DROP: `. |
| `egress.input_log_prefix` | str | `"FWD-DROP: "` | Prefix for dropped container-to-host input packets. |
| `egress.stale_tcp_silent` | bool | `false` | Silently drop stale FIN/RST packets instead of logging. |
| `egress.allow` | list[table] | `[]` | Only when `mode = "restricted"`: `{ proto = "tcp"\|"udp", ports = [int...], dest = "internet"\|"cidr:..."\|"role:<name>"\|"container:<suffix>"\|"config:<dotted>", note }`. Same-bridge pairs (`container:<suffix>` / `container:primary` or `role:<name>` sharing a bridge) render directly into `table bridge isolate`; cross-bridge destinations render into `inet edge forward`. |

#### `[[accounts]]` and `[[groups]]`

| Field | Type | Default | Description |
|---|---|---|---|
| `accounts[].name` | str | *(required)* | Non-`root` username or `config:<dotted>`, unique per container. First entry is the default secret owner. Checked by `65-roles.sh` and added to `defcon.toml` `[[expected_accounts]]`. |
| `accounts[].system` | bool | `true` | Default UID range (`100..999` if `true`, `1000..60000` if `false`; never UID 0). |
| `accounts[].uid_min` / `uid_max` | int | auto | Must satisfy `1 <= uid_min <= uid_max <= 65533`. |
| `accounts[].home` / `home_key` | str | *(exactly one required)* | Absolute path or dotted config key. |
| `accounts[].shell` | str | `"/usr/sbin/nologin"` | `"/usr/sbin/nologin"`, `"/bin/false"`, or `"/bin/sh"` (only with `forced_ssh = true`). |
| `accounts[].forced_ssh` | bool | `false` | Marks a forced-command SSH account. |
| `accounts[].when_config` | str | `""` | Optional dotted config key gating account creation. |
| `groups[]` | table | `[]` | `{ user, group }` secondary group memberships. |

#### `[logging]` and `[[defcon_rules]]` (role-level)

| Field | Type | Default | Description |
|---|---|---|---|
| `logging.forward` | bool | `true` | Install `50-forward.conf` forwarding to `logmon`. |
| `logging.heartbeat` | bool | `true` | Install `heartbeat.service`/`.timer` and watch every container in `defcon` `expect_hosts`. |
| `logging.quarantine` | bool | `false` | Route non-allowlisted programs to `<role>/untrusted.log` (used by `honey`). |
| `logging.quarantine_allow` | list[str] | `[]` | Required when `quarantine = true`. |
| `logging.programs[]` | list[table] | `[]` | `{ name, facility, forward_by_name = false, disposition = "handled"\|"ignored", rule_ids = [], reason = "", containers = [] }`. `containers`: the suffixes (`""` = the primary) that log under this name; defcon (≥ 0.8.3) binds the name to them, a line from any other sender is `log-forgery` (default: every container of the role). Handled programs must name `rule_ids`; ignored programs must have empty `rule_ids` and `reason` ≥ 10 chars (rendered into `defcon.toml` as `<container>:<program>`). |
| `logging.imfiles[]` | list[table] | `[]` | `{ path (abs or config:<dotted>), tag (must be in logging.programs), facility = "local6" }`. |
| `defcon_rules[]` | list[table] | `[]` | `{ id, levels (subset of 1..5), program (handled program or "kernel"/"sshd"), runbook_anchor (defaults to id), summary, samples (required non-empty list[str]) }`. Each sample is one or more `"\n"`-joined verbatim `logmon` lines (`<time> <host> <program>: <message>`). `tools/role-rule-samples.py` replays each sample AND forged variants (`vcforger`, plus the role's container for host lines) through `defcon --replay`. Every `runbook_anchor` must appear in `docs.runbook_anchors` and `docs/runbook.md`. |

#### `[database]`, `[nesting]`, and `[[artefacts]]`

| Section / Field | Type | Default | Description |
|---|---|---|---|
| `database.mode` | str | `"none"` | `"none"`, `"sqlite"`, or `"socket-server"`. At most one container per role may hold a database when `backup.enabled = true`. |
| `database.engine` | str | `""` | `""` (`none`), `"sqlite3"` (`sqlite`), or `"postgresql"` / `"mariadb"` (`socket-server`). |
| `database.path` | str | `""` | Absolute path to SQLite file or server data dir (required when `mode != "none"`). |
| `database.socket` | str | `""` | Absolute Unix socket path (required when `mode = "socket-server"`, forbidden otherwise). Checked by `65-roles.sh`. |
| `database.dump_command` | list[str] | `[]` | Required when `mode != "none"` and `backup.enabled = true`. Its stdout is the dump. |
| `database.restore_command` | list[str] | `[]` | Required with `dump_command`: reads the dump on stdin and puts the database back (the role's services are stopped around it). For SQLite: into a new file, swapped in. |
| `nesting.enabled` | bool | `false` | Opt-in Incus nesting; forbidden for `required = true` roles and decoys. |
| `nesting.runtime` | str | `""` | `"podman"` or `"docker"` when `enabled = true`. |
| `nesting.log_driver` | str | `"journald"` | Must be `"journald"` when `enabled = true`. |
| `nesting.network_mode` | str | `"host"` | `"host"` or `"bridge"`; must be `"host"` if `network.ports.public` is non-empty. |
| `nesting.images[]` | list[table] | `[]` | Required when `enabled = true`: `{ name, ref ("name[:tag]@sha256:<64 hex>"), pinned_date ("YYYY-MM-DD") }`. |
| `artefacts[]` | list[table] | `[]` | Non-apt pinned artefacts installed by `07-roles` after host-side SHA-256 verification: `{ name, kind = "binary"\|"tarball"\|"venv-constraints"\|"oci-image", version (no "latest"), install_path, host_source_key, constraints_file, sha256 = { x86_64?, aarch64? } (64 hex or config:<dotted>), pinned_date ("YYYY-MM-DD") }`. |

#### `[[secrets]]`, `[backup]`, `[updates]`, and `[sandbox]`

| Section / Field | Type | Default | Description |
|---|---|---|---|
| `secrets[]` | list[table] | `[]` | `{ name, config_key ("secrets.<key>"), dest_path, owner = "" (defaults to first [[accounts]] entry), group = "" (defaults to owner), mode = "0600", reason = "", format = "raw"\|"toml"\|"json"\|"env", required = true, backup_exclude = false }`. Any owner, group, or mode other than `(service account, service group, 0600)` requires `reason` ≥ 10 chars; any world bit (`mode[-1] != "0"`, e.g. `0604`, `0644`) is **refused** even with a reason; a container with secrets and no `[[accounts]]` / `owner` is refused. |
| `backup.enabled` *(role-level)* | bool | `true` | Must be `true` for every non-decoy role and `false` for decoys. When `true`, at least one of `paths`, `db_dump`, or any container's `[[secrets]]` must be non-empty. |
| `backup.paths[]` | list[table] | `[]` | `{ path (abs or config:<dotted>), mode = "plain"\|"sealed", preserve_meta = false, optional = false }`. |
| `backup.db_dump` | table | `None` | `{ filename, mode = "sealed"\|"plain", format = "sql-dump"\|"sqlite-backup" (design) }`. Required when any container has a database and `backup.enabled = true`. |
| `backup.restore_hook` | str | `""` | Optional hook invoked by `phases/restore.sh apply` `(design)`. |
| `updates.apt_strategy` | str | `"auto"` | `"auto"`, `"manual-refresh"`, or `"rebuild-only"`. **Never depends on role egress** (Decision #1 revised): `12-updates` runs `apt` via `[updates].apt_proxy` (enforced by `config.py check` whenever `apt_strategy` is `auto`/`manual-refresh` and `egress.mode != "internet"`). Decoys refuse `"auto"`. |
| `updates.self_fetch` | bool | `false` | `true` **only** when the role's own processes download updates (`pip`, `podman auto-update`, in-container image pulls). Requires `egress.mode != "none"`. Decoys refuse `self_fetch = true`. |
| `updates.order` | str | `"normal"` | `"normal"` or `"last"` (reserved for `logmon`). |
| `updates.non_apt_routine` | str | `""` | Required when `artefacts` or `nesting.images` is non-empty: `"verify-pin"`, `"verify-freeze"`, `"verify-digest"`, or `"script:roles/<r>/hooks/<f>.sh"`. |
| `updates.post_verify[]` | list[table] | `[]` | `{ kind = "version-prefix"\|"command", cmd = [str...], expect_prefix = "" }`. |
| `sandbox.systemd_profile` | str | `"strict"` | `"strict"` (render adds `/etc/systemd/system/<unit>.d/zzzz-sandbox.conf` setting `NoNewPrivileges=yes` after the LXC generator's drop-in, and `65-roles.sh` checks both systemd and `/proc/<MainPID>/status` `NoNewPrivs: 1`), `"package-unit"`, or `"nested-runtime"` (required iff `nesting.enabled = true`). |
| `sandbox.apparmor_profile` | str | `""` | Repo-relative path `roles/<r>/templates/etc/apparmor.d/usr.local.bin.<role>`. |

#### `[[viewers]]`, `[config_schema]`, `[selftest]`, `[docs]`, `[integrity]` `(design)`, `[fingerprint]` `(design)`

| Section / Field | Type | Default | Description |
|---|---|---|---|
| `viewers[]` | list[table] | `[]` | `{ name, template ("roles/<r>/templates/host/usr/local/bin/<name>"), arg_mode = "none"\|"lines"\|"lines-wide"\|"count", timer_unit = "", summary }`. Globally unique across roles. *(Host viewer rendering is `(design)`.)* |
| `config_schema` | table | `{}` | `role_keys` (under `[roles.<name>]`) and optional `section` + `keys` (under `[<section>]`). Key types: `"str"`, `"int"`, `"bool"`, `"ipv4"`, `"cidr"`, `"port"`, `"list[int]"`, `"list[str]"`. Every bridge `ip_key` and every `private_bridges` `cidr_key`/`host_ip_key` must be declared in `role_keys`. |
| `selftest` | table | *(required)* | `{ passive_script = "", lab_test (required; roles/<r>/tests/*.sh or lab/test-*.sh), min_checks = 1 }`. |
| `docs` | table | *(required)* | `{ runbook_anchors = [], config_ref_section, cheatsheet_section }`. Checked against `docs/` in the repo (skipped on installed trees without `docs/`). |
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
2. **Idempotency**: a second `07-roles.sh apply` with unchanged config MUST report
   `0 changed`, restart zero services, and reload zero daemons. Emit `changed ...` /
   `unchanged ...` lines from `hooks/configure.sh` matching `phases/lib.sh`.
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
| **Install / apply** | `phases/05-incus.sh apply` (private bridges) + `phases/07-roles.sh apply` (generic manifest driver from `roles-install.json` + optional `roles/<name>/hooks/configure.sh CONTAINER`) | `05-incus` creates `vhp<label>` (`ipv4.nat=false`, `ipv6.address=none`, `raw.dnsmasq=stop-dns-rebind`). `07-roles` launches each container from `image` (`eth0` via `ct_ensure`; extra NICs get a systemd-networkd file with no second default route or resolver), sets `limits.*` and `security.nesting`, writes the apt proxy drop-in before installing `packages`, applies `ct.sh` baseline, masks `apt-daily*.timer`, creates `[[accounts]]`, pushes `[[secrets]]` (never printed) and host-verified `[[artefacts]]`, pushes rendered templates (including `zzzz-sandbox.conf`), masks `mask_units`, enables/verifies `verify_units`, and runs `hooks/configure.sh` if present. |
| **Status** | `phases/07-roles.sh status` | Print container state, `verify_units` active state, listening sockets, DB health (read-only), and heartbeat age. Zero side effects. |
| **Update** | `phases/12-updates.sh run` (`vh-ct-update`) and `vh-ct-update --pins-only`; or `phases/07-roles.sh refresh-<role>` `(design)` | Debian-security updates run via `12-updates` (`52security-only` + `needrestart`) through `[updates].apt_proxy` regardless of role egress. Non-apt `[[artefacts]]` and `[[nesting.images]]` are checked for pin age every run by `vh-ct-update` (`PIN-STALE` / `PIN-OK`). |
| **Backup** | `phases/11-backup.sh export` (`vh-backup-export`) | Consumes `[backup]` and `[database].dump_command` through `/etc/vanityhost/backup-roles.json` and `vh-backup-roles`: runs `dump_command` inside the container, seals `mode = "sealed"` paths and dumps with `age -R [backup].recipients_file`, writes sha256 manifest to `outbox_dir` for read-only `rrsync` pull. |
| **Restore** | `phases/restore.sh files --from DIR` (pre-install) then `phases/restore.sh apply --from DIR` (post-install) | Verifies every sha256 in `manifest.json`, restores host secrets before `install.sh`, then restores container state; for manifest roles `vh-backup-roles restore` puts back the backup paths (owner, group, mode) and the database through `database.restore_command`, with the role's services stopped around it. |
| **Remove** `(design)` | `phases/07-roles.sh remove <role>` `(design)` | Refuses while `[roles.<name>].enabled = true`. Stops/deletes container(s) and `vhp<label>` bridges, re-renders firewall, `srchost.json`, `defcon`, `viewers`, `backup`, `updates`, and `14-integrity`, leaving backup archives untouched. Idempotent if already absent. |

---

## 4. Networking

### Operator Policy 2 — Cross-container traffic

- **Same-host pairs** (e.g. a two-container role): use a **private per-role bridge**
  (`vhp<label>`). Two containers placed on a dedicated bridge with `table bridge isolate`
  can communicate only on declared pairs, and every container NIC has Incus's MAC, IPv4 and
  IPv6 anti-spoofing filters, so a pair rule's source address can't be forged.
  - **Same-trust pairs** (neither side handles untrusted input or faces the internet):
    **topology only**, no keys.
  - **Pairs that cross a trust boundary** (one side handles untrusted input or faces the
    internet, e.g. ircbot and its URL fetcher): **mTLS on top of the topology** (operator
    decision 2026-12-11: "lean towards security, layers welcome, each one tested and
    documented"). A role-local CA; each side's key is generated in its container and never
    leaves it; certificates are issued and renewed from the host (a CSR flow); the pair rule
    in the firewall stays as it is. The role's README names both layers and the tests of each.
- **Pairs are declared as `egress.allow` entries**, not a separate pair table: set
  `dest = "container:<suffix>"` (`container:primary` for the unsuffixed container) or
  `dest = "role:<name>"` in `[[containers.network.egress.allow]]`. `lib/mroles.py`
  renders the rule into `table bridge isolate` whenever both endpoints share a bridge, and
  into `inet edge forward` when they are on different bridges.
- **WireGuard** is strictly for traffic that **leaves the host** (operator admin access,
  multi-host links, sitelinks). Never run WireGuard between containers on the same host.
- **Every new bridge gets `bridge isolate` (SR-27) and NO NAT (`ipv4.nat=false`,
  `ipv6.address=none`).** `lib/roles.py` refuses `private_bridges[].nat = true`.
- **Same-bridge traffic skips the `inet` `forward` chain and Incus ACLs.** Filter it with
  a `bridge` family table (`table bridge isolate`).

#### Why Incus bridge NAT breaks source-IP naming — and how per-address uplink SNAT works

Incus creates managed bridges with `ipv4.nat=true` by default, which installs a blanket
masquerade rule for **every** packet leaving the bridge subnet—not only packets leaving
the host's uplink interface (`$PUBIF`), but also routed traffic from a private-bridge
container (such as `ircbot-fetch` at `10.10.30.3`) heading to `logmon`
(`10.10.10.224:514`). Because Incus masquerades the source address to the bridge gateway
(`10.10.30.1`), `logmon` sees the gateway IP instead of the container's real address,
which breaks `srchost.json` source-IP naming and destroys per-container attribution.

**Implemented solution (operator decision, 2026-12-10; `lib/mroles.py`):**
1. Every private bridge (`vhp<label>`) is created by `05-incus` with `ipv4.nat=false`,
   `ipv6.address=none`, and `raw.dnsmasq=stop-dns-rebind` (no `rebind-domain-ok`, because
   private bridges serve no site names).
2. Any container whose `egress.mode = "internet"` (or that has an `egress.allow` entry
   with `dest = "internet"`) automatically receives one **per-address SNAT rule in
   `table ip edge_nat` (`priority srcnat - 1`) scoped to `oifname $PUBIF` only**:
   ```nft
   iifname "vhpircbot" ip saddr 10.10.30.3 oifname $PUBIF snat to 198.51.100.218
   ```
   (Emitted on every bridge including `backnet`, so manifest roles never depend on
   `[backnet].nat`.)
3. Routed syslog from `ircbot-fetch` (`10.10.30.3`) to `logmon:514` is allowed in
   `inet edge forward` with **zero NAT**. `lib/render.py` maps every NIC IP of every
   manifest container in `srchost.json` (`10.10.30.3` → `ircbot-fetch`) and adds private
   bridge CIDRs to `defcon.toml` `[containers]`.
4. **DNS on private bridges:** host `input` allows DHCP (`udp/67`) on `vhp<label>`, allows
   DNS (`tcp,udp/53`) **only** for containers with `allow_dns_host = true` (default `false`
   when `egress.mode = "none"`), allows `[updates].apt_proxy` for apt-managed containers,
   and logs (`input_log_prefix`) and drops everything else.

#### Why same-bridge traffic skips `inet` `forward` and Incus ACLs

When container A (`10.10.10.225`) sends a packet to container B (`10.10.10.223`) on the
same Linux bridge (`br-back` or `vhpircbot`), the kernel switches the Ethernet frame at
**Layer 2** in `br_forward` without entering the host Layer 3 IP forwarding path
(`ip_forward`). As a result:

1. **`table inet edge`, `chain forward` never sees the frame** — `inet` hooks only run on
   L3-routed packets (vanityhost deliberately does not depend on `br_netfilter` /
   `bridge-nf-call-iptables`, which entangles L2 bridging with L3 conntrack).
2. **Incus network ACLs do not filter same-bridge L2 peers on standard Linux bridges**
   (distributed ACLs require OVN; standard `bridge` networks enforce ACLs only at the
   host-router boundary).
3. **`table bridge isolate`** in `/etc/nftables-isolate.nft` is therefore the **only**
   kernel enforcement point between peers on the same bridge. For each private bridge
   `vhp<label>`, `lib/mroles.py` renders `meta ibrname "vhp<label>"` rules: ARP,
   `ct state established,related`, the declared `egress.allow` same-bridge pairs, silent
   broadcast/multicast drop, then log (`log_prefix`) and drop.

### Operator Policy 4 — No egress by default

- `network.egress.mode` defaults to **`"none"`**, and `roles/_template/manifest.toml`
  ships with `mode = "none"` and zero `[[network.egress.allow]]` blocks.
- To permit specific peers or destinations, switch to `mode = "restricted"` and declare
  one `[[network.egress.allow]]` per destination (`proto`, `ports`, `dest`, `note`).
  `mode = "restricted"` with an empty `allow` list is refused by `lib/roles.py`.
- `mode = "internet"` is the rare exception: it requires `reason` (≥ 10 chars), always
  enforces `deny_private = true` (`deny_private = false` is refused), and is forbidden
  for decoys.
- OS security updates never require role egress: `12-updates` delivers Debian security
  packages through `[updates].apt_proxy` (see §8).

### Public exposure: `www`/Caddy vs. Incus network forward

| Pattern | When to use | Mechanics |
|---|---|---|
| **Reverse proxy through `www` (Caddy)** | Any HTTP(S) web app or API | Keep the role container off public IPs. Declare `[network.ports.backnet]` allowing `from = ["role:www"]` and register `[network.caddy_upstream]` `(design)`. Caddy centralises ACME TLS, security headers, and access logs. |
| **Incus network forward (`network.ports.public`)** | Non-HTTP protocols (DNS `53/tcp+udp`, custom TCP/UDP) or dedicated public IP from `198.51.100.216/29` | Declare `[[network.ports.public]]` and `config_schema.role_keys.public_ip` *(manifest-role forward rendering is `(design)`)*. |
| **WireGuard-only (`network.ports.wireguard`)** | Operator-only services (e.g. `znc`) | No public forward; WireGuard access only *(manifest-role WG rendering is `(design)`)*. |

### Framework-generated vs. role-supplied nftables

- **Standard roles supply zero raw nftables.** `lib/mroles.py` + `lib/render.py` generate
  all `input_roles`, `forward_roles`, `nat_roles`, `isolate_roles`, and `isolate_private`
  rules directly from `manifest.toml`.
- Only if a role needs a match `manifest.toml` cannot express may it ship
  `roles/<role>/nftables.nft` `(design)`, syntax-checked with `nft -c -f`, scoped to a
  framework jump chain, and forbidden from calling `flush ruleset` (checked by
  `tests/passive/10-firewall.sh`).

### Annotated example nftables ruleset fragment (generated by `lib/mroles.py`)

Below is the exact ruleset shape `lib/mroles.py` renders for a two-container role
(`ircbot` on `br-back` `10.10.10.225` + `vhpircbot` `10.10.30.2`, and `ircbot-fetch` on
`vhpircbot` `10.10.30.3` only, with `vhpircbot` configured `ipv4.nat=false`):

```nft
# /etc/nftables-isolate.nft  (L2 containment; same-bridge traffic skips inet forward)
table bridge isolate {
  chain forward {
    type filter hook forward priority filter; policy accept;
    # backnet pairs (from ircbot's egress.allow dest = "role:znc"):
    ether type ip ip saddr 10.10.10.225 ip daddr 10.10.10.223 tcp dport 6697 accept   # ircbot -> ZNC TLS
    # private bridge vhpircbot (ARP, replies, declared pairs, drop broadcast, log + drop):
    meta ibrname "vhpircbot" ether type arp accept
    meta ibrname "vhpircbot" ct state established,related accept
    meta ibrname "vhpircbot" ether type ip ip saddr 10.10.30.2 ip daddr 10.10.30.3 tcp dport 9100 accept   # ircbot -> fetcher IPC
    meta ibrname "vhpircbot" meta pkttype { broadcast, multicast } drop
    meta ibrname "vhpircbot" limit rate 5/second log prefix "BOT-OUT: " level info
    meta ibrname "vhpircbot" drop
  }
}

# /etc/nftables.conf  (L3 host input, forward, and per-address uplink-only SNAT)
table inet edge {
  chain input {
    # ... ct state established,related; lo ...
    iifname "vhpircbot" meta nfproto ipv4 udp dport 67 accept   # ircbot: DHCP on its private bridge
    # ircbot (.225 on backnet): allow_dns_host = false -> DNS dropped and logged
    iifname "br-back" ip saddr 10.10.10.225 tcp dport 3142 accept   # ircbot eth0: the apt proxy (updates)
    iifname "br-back" ip saddr 10.10.10.225 meta l4proto { tcp, udp } th dport 53 limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "br-back" ip saddr 10.10.10.225 meta l4proto { tcp, udp } th dport 53 drop
    # ircbot-fetch (.3 on vhpircbot): DNS (stop-dns-rebind) + apt proxy ONLY
    iifname "vhpircbot" ip saddr 10.10.30.3 meta l4proto { tcp, udp } th dport 53 accept   # ircbot-fetch eth0: DNS
    iifname "vhpircbot" ip saddr 10.10.30.3 tcp dport 3142 accept   # ircbot-fetch eth0: the apt proxy (updates)
    iifname "vhpircbot" ip saddr 10.10.30.3 meta pkttype != unicast drop
    iifname "vhpircbot" ip saddr 10.10.30.3 limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "vhpircbot" ip saddr 10.10.30.3 drop
  }

  chain forward {
    # ... ct state established,related accept; ct state invalid drop ...
    # ircbot (.225 on backnet): no internet egress (only same-bridge ZNC + fetch:9100 above)
    iifname "br-back" ip saddr 10.10.10.225 limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "br-back" ip saddr 10.10.10.225 drop

    # ircbot-fetch (.3 on vhpircbot): routed syslog to logmon (un-NATed: real src IP 10.10.30.3)
    iifname "vhpircbot" ip saddr 10.10.30.3 ip daddr 10.10.10.224 tcp dport 514 accept
    # Hard-drop RFC1918 + CGNAT + loopback + link-local + multicast + 0/8 + uplink block
    iifname "vhpircbot" ip saddr 10.10.30.3 ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 198.51.100.216/29 } limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "vhpircbot" ip saddr 10.10.30.3 ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 198.51.100.216/29 } drop
    iifname "vhpircbot" ip saddr 10.10.30.3 oifname $PUBIF meta nfproto ipv4 tcp dport { 80, 443 } accept
    iifname "vhpircbot" ip saddr 10.10.30.3 limit rate 5/second log prefix "BOT-OUT: " level info
    iifname "vhpircbot" ip saddr 10.10.30.3 drop
  }
}

# Rendered by lib/mroles.py (priority srcnat - 1, before Incus's tables):
# vhpircbot NEVER NATs; only ircbot-fetch gets per-address SNAT out of $PUBIF.
table ip edge_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat - 1;
    iifname "vhpircbot" ip saddr 10.10.30.3 oifname $PUBIF snat to 198.51.100.218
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
7. **Self-test gate (`tests/passive/65-roles.sh`):** runs
   `incus exec "$c" -- sh -c 'ss -Hltn && echo END'` across **every running container**
   (migrated or not; `honey` and `canary` excepted) and **FAILs** any non-loopback
   listener on database ports:
   `5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042`.
   Because `END` is printed from inside the container only when `ss` succeeds, a hardened
   container that listens on **zero** TCP ports (such as primary `ircbot`) passes cleanly.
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
   (which `lib/render.py` populates for **every NIC** of every manifest container,
   including private-bridge addresses) to `/var/log/remote/<container>/<program>.log`. A
   compromised container cannot spoof another container's hostname—which is why Policy 2
   forbids bridge NAT.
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

### Operator Policy 6 — Monitoring, defcon rules, forged variants, and multi-line samples

1. **Declare every logged program in `[[logging.programs]]`**, either:
   - `disposition = "handled"` with explicit `rule_ids` (matching `[[defcon_rules]]` or a
     core rule in `docs/runbook.md`), OR
   - `disposition = "ignored"` with a `reason` ≥ 10 characters (rendered into `defcon.toml`
     as `<container>:<program>`).
   Any program forwarded to `logmon` that is not known to `defcon` triggers the
   **`unknown-log-program`** rename guard—that is intentional (it detects renamed binaries
   and rogue daemons). Set `forward_by_name = true` when the daemon uses a facility not
   forwarded by default (e.g. `daemon`).
2. **Ship defcon rules and enable a heartbeat (`logging.heartbeat = true`)** for every
   role that runs a daemon.
   - `[[defcon_rules]]` in `manifest.toml` declares rule metadata, verifies that every
     `runbook_anchor` is listed in `[docs].runbook_anchors` and exists in
     `docs/runbook.md`, and **requires `samples`** (non-empty list of verbatim
     `logmon`-stored lines `<iso time> <host> <program>: <message>`).
   - **Multi-line samples for burst rules:** a sample string may join multiple lines with
     `"\n"` (each line validated as `<time> <host> <program>: <message>`). Burst rules
     (e.g. `>= 5` events within 10 minutes) pass all `N` lines in one sample so they are
     replayed together and forged together.
   - Matcher logic currently lives in `components/defcon/src/rules.rs` (`defcon` 0.8.0
     ships `pin-stale`, `pin-ok`, `bot-egress`, and restricts all `kernel:` firewall
     lines strictly to `host_name`); per-role declarative matcher loading via
     `roles/<role>/defcon-rules.toml` is `(design)`.
3. **Automated positive + forged-variant gate (`tools/role-rule-samples.py`, in
   `tools/security-gate.sh`):**
   - Runs a **positive control** (`PIN-STALE` from host → `pin-stale` DEFCON 3) and a
     **forgery control** (`PIN-STALE` from `vcforger` → must NOT raise `pin-stale`).
   - Replays every `[[defcon_rules]].samples` entry through `defcon --replay` against a
     `defcon.toml` rendered from `config.example.toml` and requires the rule at one of its
     declared levels.
   - Automatically generates **forged variants** of every sample—replacing the sender
     column with `vcforger` (and, for host-originated lines such as `kernel:`, with the
     role's own container)—and **fails the gate if any forgery raises the rule at any
     level**. Every role rule must therefore bind to its trusted sender name, never solely
     to log text a different container can write!
   - **Lab real-event tests** still trigger the real daemon/kernel event (never
     `logger -t` standing in for a real daemon).
4. **Viewers and digest**: declare read-only host log viewers in `[[viewers]]`
   *(rendering into `09-viewers` is `(design)`)*. Keep `vh-digest` inputs strictly integer
   counters from `defcon-YYYY-MM-DD.jsonl` and `updates.json` (which carries `pins` ages
   from `vh-ct-update`).

---

## 8. Secrets, Integrity, Updates, Sandboxing, and Randomisation

### Operator Policy 7 — Secrets

- **Never put real secrets in `roles/<role>/`, a template, a fixture, or a commit.**
- Templates use `@@{placeholder}` tokens only; real values arrive at install time from
  host-side secret files (`0600 root:root` under `/etc/vanityhost/secrets/`, referenced
  via `secrets.<key>` in `config.toml`), pushed by `07-roles` without printing contents.
- **Container file permissions (enforced by `lib/roles.py`):**
  - `mode` defaults to **`"0600"`**, `owner` defaults to the container's **service account**
    (its first `[[accounts]]` entry), and `group` defaults to the owner's group.
  - Any owner, group, or mode deviating from `(service account, service group, 0600)`
    **requires `reason` ≥ 10 characters**.
  - Any world-readable or world-writable mode (`mode[-1] != "0"`, e.g. `0604`, `0644`) is
    **refused even with a reason**.
  - A container declaring `[[secrets]]` with no `[[accounts]]` and no explicit `owner` is
    **refused**.
  - Combined with `ProtectSystem=strict` (making `/etc/<role>` read-only to the service
    process) and `NoNewPrivileges=yes`, the service reads its own secret on startup while
    no other local user can read it and the running daemon cannot modify it.
- **Leak-rejection hooks**: `.githooks/{pre-commit,commit-msg,pre-push}` run
  `tools/check-private.py` automatically (`git config core.hooksPath .githooks`), and
  `tools/security-gate.sh` runs `tools/check-private.py commits --all`.

### Systemd sandboxing inside Incus (`zzzz-sandbox.conf` and `NoNewPrivs`)

Debian's Incus container image runs an LXC systemd generator at every boot that writes
`/run/systemd/system/service.d/zzz-lxc-service.conf` setting `NoNewPrivileges=no` (along
with `ProtectControlGroups=no`, `ProtectKernelTunables=no`, `ProcSubset=all`,
`PrivateNetwork=no`) for **every** service—silently overriding `NoNewPrivileges=yes`
inside the unit file so the running process ends up with `NoNewPrivs: 0` in
`/proc/<pid>/status`.

To defeat that override, for every manifest role with `sandbox.systemd_profile = "strict"`,
`lib/render.py` automatically emits
`/etc/systemd/system/<unit>.d/zzzz-sandbox.conf` setting `NoNewPrivileges=yes` (which
sorts lexicographically after `zzz-lxc-service.conf`). `tests/passive/65-roles.sh` checks
**both** `systemctl show -p NoNewPrivileges -p ProtectSystem` **and**
`awk '/^NoNewPrivs:/ {print $2}' /proc/<MainPID>/status` (`== 1`) on the live process.

### Operator Policy 8 — Integrity (`14-integrity`) and updates (`12-updates`)

#### AIDE (`vh-aide`) and host-only `auditd`

`phases/14-integrity.sh` runs AIDE and `auditd` on the **host only**, inspecting host
trees and every container's rootfs at
`/var/lib/incus/storage-pools/<pool>/containers/<c>/rootfs/...`. Never install `auditd`
inside a container (unprivileged containers share the host's audit namespace and cannot
load rules; host `auditd` watches container rootfs inodes directly and is locked with
`-e 2` until reboot).

Declare mutable role paths in `[integrity]` `(design)` so nightly `vh-aide --check` does
not page on expected writes:
- **Exclude (`aide_exclude`)**: logs (`/var/log`), databases and WAL/SHM files
  (`/var/lib/<role>/*.db*`, `/var/lib/mysql`, `/var/lib/postgresql`), caches, runtime
  sockets (`/run`), and nested OCI storage (`/var/lib/docker`, `/var/lib/containers`).
- **Permissions-only (`aide_perms_only`, `VHP = p+u+g+ftype`)**: secrets and auto-renewed
  TLS certificates (catches mode/owner tampering without storing secret hashes in AIDE's DB).
- **Hashed & watched**: `/usr/local/bin/<role>`, `/etc/systemd/system/<role>.service`,
  and static `/etc/<role>/` configs.

#### Updates (`12-updates`, Decision #1 revised 2026-12-10)

Container Debian-security updates come strictly from `phases/12-updates.sh`
(`vh-ct-update`) and **never depend on a role's own `network.egress.mode`**:

- **`apt_strategy = "auto"`** (default): `12-updates` installs `unattended-upgrades`
  (`52security-only`, neutral Debian-security origins only) + `needrestart`, masks
  `apt-daily.timer` and `apt-daily-upgrade.timer`, and runs `apt` inside the container
  through `[updates].apt_proxy` (which `lib/mroles.py` allows in host `input`/`forward`
  and `lib/config.py check` enforces whenever `apt_strategy` is `auto`/`manual-refresh`
  and `egress.mode != "internet"`). `vh-ct-update` passes `Error-Mode=any` so a broken
  update path fails loudly. Verified by `lab/test-role-updates.sh`.
- **`apt_strategy = "manual-refresh"`**: operator-triggered updates over the same proxy
  path; no role egress required.
- **`apt_strategy = "rebuild-only"`**: nothing fetched in place; container rebuilt on
  upgrade.
- **`updates.self_fetch = true`** (default `false`): set **only** when the role's own
  processes download updates inside the container (`pip`, `podman auto-update`, or
  in-container OCI pulls). Only then does `lib/roles.py` require `egress.mode != "none"`.
- **Decoys (`kind = "decoy"`)**: `lib/roles.py` refuses both `apt_strategy = "auto"` and
  `updates.self_fetch = true`.
- **Non-apt pins**: `lib/render.py` exports every enabled role's `[[artefacts]]` and
  `[[nesting.images]]` (`pinned_date`) into `ct-update.json` `pins`. `vh-ct-update` (and
  `vh-ct-update --pins-only`) checks pin ages on the host clock against
  `[updates].pin_stale_days` (default `180`), emitting `PIN-STALE` (DEFCON 3 `pin-stale`)
  or `PIN-OK` (DEFCON 5) and feeding `vh-digest`'s `pins:` section.

### Operator Policy 9 — Per-install randomisation

Follow the neutrality and randomisation rules in [docs/developer.md](developer.md):

1. **Zero giveaway words in container files or paths**: never put `vanityhost`, `canary`,
   `honey`, or `logmon` in any container template, systemd `Description=`, banner, or
   AppArmor profile path (`tools/new-role` now generates `Description=<role>` and
   `templates/etc/apparmor.d/usr.local.bin.<role>`, and `tools/test-roles.py`,
   `lib/render.py` `neutralise()`, and `tests/passive/70-fingerprint.sh` enforce this).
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

Declared in `[backup]` and `[database]` (compiled into `/etc/vanityhost/backup-roles.json`
and exported/restored by `/usr/local/sbin/vh-backup-roles` in `11-backup` and `restore.sh`):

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
`$RENDER/roles-check.json` (schema 2 `units`, emitted by `lib/render.py`) and checks:

1. Default Incus profile does not have `security.nesting=true`.
2. **Every running container** (migrated or not; `honey` and `canary` excepted):
   `sh -c 'ss -Hltn && echo END'` proves `ss` ran, passes zero-listener containers, and
   fails any non-loopback listener on the 10 DB ports
   (`5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042`).
3. Per container unit (read on fd 3 with `\x1f` separator so empty fields and stdin never
   corrupt rows): `security.nesting` matches `nesting.enabled`; for `socket-server`,
   declared Unix socket present (`sh -c 'ss -Hlx && echo END'`) and zero TCP listener on
   the engine's port; every non-optional `network.ports.listen` port listening; every
   `verify_units` unit active; every `mask_units` unit masked; `limits.{memory,cpu,processes}`
   match Incus config; every `[[accounts]]` entry exists with declared home and shell; for
   `sandbox.systemd_profile = "strict"`, `verify_units[0]` has `NoNewPrivileges=yes`,
   `ProtectSystem=strict`, **and** live `/proc/<MainPID>/status` `NoNewPrivs: 1`.
4. Your role's `selftest.passive_script` (`roles/<name>/tests/passive.sh`), which sources
   `tests/lib.sh` and uses `mark` + `expect N` (with `N >= selftest.min_checks`) and
   `done_`. Always prove a command actually ran (`runs <role>` or an inside-container
   `&& echo END` sentinel) before any negative assertion. Check secret permissions
   (`stat -c '%a %U %G'` == `600 <svc> <svc>`) in `passive.sh`.

### 10.2 Lab VM procedure

Model your `roles/<role>/tests/lab.sh` on [lab/test-roles-pair.sh](../lab/test-roles-pair.sh)
(the working two-container lab test using `lab/fixtures/roles/vcpair`). Never run against
production:

```bash
# 1. Restore a clean base snapshot (`clean` for full install, or `r13-defcon080b` / `10-selftest` for role iteration)
lab/vbox-lab.sh restore clean

# 2. Push the working tree and apply the stack (with [updates].apt_proxy if containers have egress != internet)
lab/vbox-lab.sh push
lab/vbox-lab.sh run ./install.sh -c lab/lab.toml

# 3. Prove idempotency (second apply must report 0 changed for the role's containers)
lab/vbox-lab.sh run phases/07-roles.sh -c lab/lab.toml apply

# 4. Run passive selftest, role real-event lab suite, and active red-team checks
lab/vbox-lab.sh run phases/10-selftest.sh -c lab/lab.toml apply --report-only
roles/<role>/tests/lab.sh
lab/vbox-lab.sh run phases/10-selftest.sh -c lab/lab.toml redteam
```

### 10.3 Red-team checks (`tests/active/redteam.sh` + `roles/<role>/tests/redteam.sh` `(design)`)

Prove every containment boundary with real packets and real events (simulating a
compromised root shell in the container via `incus exec`):

1. **Database port check**: verify `ss -Hltn` shows zero non-loopback DB ports and probe
   `3306`/`5432`/`6379`/`27017` from a sibling container on `backnet` → refused/dropped.
2. **Egress denied**: from inside the container, attempt connections to an undeclared
   external IP (`203.0.113.9:80`), to `canary` (`10.10.10.230`), and to host port `22` →
   every attempt fails, `canary` sees **0 packets** (0 DEFCON 1), host `nftables` logs
   `egress.log_prefix`, and `defcon --replay` emits the DEFCON 2 rule.
3. **Bridge isolation (L2)**: from a sibling container on `backnet` (and on a private
   per-role bridge from an unauthorised peer or in the reverse direction), attempt TCP
   connects to undeclared ports → dropped by `table bridge isolate` and logged. Verify
   `incus network get vhp<label> ipv4.nat` is `false` and `ipv6.address` is `none`.
4. **Forged log lines**: verify `tools/role-rule-samples.py` passes both positive samples
   and forged variants (`vcforger` + role container) in `tools/security-gate.sh`, AND
   send spoofed `logger` lines in the lab confirming `logmon` attributes them strictly to
   the sender's true IP (`srchost.json`) and `defcon` never fires the spoofed rule.

---

## 11. Worked Example: `ircbot`

This walkthrough packages the two-container IRC bot from
[docs/design/ircbot.md](design/ircbot.md) against `5bea6c6`'s exact per-container
`[[containers]]` schema (`lib/roles.py` + `lib/mroles.py`). Where the 2026-12-10 policies
tightened an earlier choice in `ircbot.md` (no NAT on `private:ircbot`, topology-only IPC
without an extra shared key, and `0600` service-owned secret files), the manifest below
follows the framework and current policies.

### Architecture overview

- **Two containers on a private per-role bridge (`private:ircbot` → `vhpircbot`,
  `10.10.30.0/29`, `ipv4.nat=false`, `ipv6.address=none`, `raw.dnsmasq=stop-dns-rebind`)**:
  - **`ircbot`** (`suffix = ""`, primary container; `eth0` `10.10.10.225` on `backnet`,
    `eth1` `10.10.30.2` on `private:ircbot`): runs the IRCv3 client, SQLite database
    (`/var/lib/ircbot/bot.db` for `!seen` without snippets and `!tell` memos), and ZNC
    credentials (`/etc/ircbot/auth.toml`, `0600 ircbot:ircbot`). `egress.mode = "restricted"`
    with **only** two same-bridge pairs: `dest = "role:znc"` (`tcp/6697`, leaf-cert
    SHA-256 pinned) on `backnet` and `dest = "container:fetch"` (`tcp/9100`) on
    `private:ircbot`. `allow_dns_host = false`, **zero internet egress**; Debian security
    updates arrive via `[updates].apt_proxy`.
  - **`ircbot-fetch`** (`suffix = "fetch"`; `eth0` `10.10.30.3` on `private:ircbot`
    **only** — no `backnet` NIC): stateless URL title & YouTube oEmbed fetcher. Holds
    **no** ZNC credentials, **no** SQLite DB, and **no** channel/nick context.
    `egress.mode = "restricted"` with `dest = "internet"` on `tcp/[80, 443]` (or
    `mode = "internet"` with `reason`), `deny_private = true`, `allow_dns_host = true`;
    `lib/mroles.py` automatically gives it per-address uplink-only SNAT on `$PUBIF`,
    routed un-NATed `logmon:514/tcp` (mapped to `ircbot-fetch` in `srchost.json`), and
    `BOT-OUT:` drops for anything private or undeclared.
- **Three-layer SSRF defence on URL expansion**:
  1. **Application**: allows only `http`/`https` on `80`/`443`, resolves IPv4 `A` records
     via `hickory-resolver`, rejects RFC 1918 / loopback / link-local / CGNAT / multicast
     / `198.51.100.216/29` **before** `connect()`, pins the validated `SocketAddr`, and
     re-validates every redirect hop (max 3 hops, 512 KiB body cap, 5 s timeout, streaming
     `html5ever` `<head>` parse, `og:title` first then `<title>`).
  2. **Host DNS**: `dnsmasq` on `vhpircbot` (`10.10.30.1`) runs with `stop-dns-rebind`.
  3. **Host `nftables` + Linux sandbox**: `inet edge forward` drops private/internal ranges
     ahead of `80`/`443` and logs `BOT-OUT:` (handled by `defcon` 0.8.0's host-only
     `bot-egress` DEFCON 2 rule); `table bridge isolate` drops reverse connections from
     `ircbot-fetch` to `ircbot`; `zzzz-sandbox.conf` enforces live `NoNewPrivs: 1`; and
     both Rust binaries enforce Landlock + seccomp-bpf.

### Annotated `roles/ircbot/manifest.toml` (validates directly under `lib/roles.py`)

```toml
# 1. Role identity & role-level private bridge (the ONLY network key at role level).
schema_version = 1
name           = "ircbot"
description    = "Sandboxed IRCv3 bot (URL titles, !seen, memos) split across two containers"
kind           = "service"
phase          = "07-roles"
after          = ["znc"]

[network]
private_bridges = [
  { label = "ircbot", cidr_key = "roles.ircbot.private_cidr", host_ip_key = "roles.ircbot.private_host_ip" },
]

# 2. Primary container: `ircbot` (suffix = ""; referenced as container:primary; templates/primary/)
[[containers]]
suffix       = ""
packages     = ["sqlite3", "libsqlite3-0"]
verify_units = ["ircbot.service"]
mask_units   = ["apt-daily.timer", "apt-daily-upgrade.timer"]
[containers.limits]
memory    = "256MiB"
cpu       = "1"
processes = 64
[containers.network]
bridges = [
  { role = "backnet",        device = "eth0", ip_key = "backnet_ip" },
  { role = "private:ircbot", device = "eth1", ip_key = "private_ip" },
]
[containers.network.egress]
mode             = "restricted"
allow_dns_host   = false                    # no DNS from ircbot; ZNC and fetch are static IPs
log_prefix       = "BOT-OUT: "
input_log_prefix = "BOT-OUT: "
[[containers.network.egress.allow]]
proto = "tcp"
ports = [6697]
dest  = "role:znc"
note  = "ircbot -> ZNC TLS on backnet (pinned leaf cert)"
[[containers.network.egress.allow]]
proto = "tcp"
ports = [9100]
dest  = "container:fetch"                   # rendered into bridge isolate on vhpircbot
note  = "ircbot -> ircbot-fetch IPC on private:ircbot"
[[containers.accounts]]
name = "ircbot"
home = "/var/lib/ircbot"
[containers.database]
mode         = "sqlite"
engine       = "sqlite3"
path         = "/var/lib/ircbot/bot.db"
dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]
[[containers.artefacts]]
name            = "ircbot"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot"
host_source_key = "ircbot.binary_file"
sha256          = { x86_64 = "config:ircbot.binary_sha256" }
pinned_date     = "2026-12-10"
[[containers.secrets]]
name       = "znc_auth"
config_key = "secrets.ircbot_auth_file"
dest_path  = "/etc/ircbot/auth.toml"        # defaults: 0600 ircbot:ircbot (Policy 7)
format     = "toml"
[containers.updates]
apt_strategy    = "auto"                    # through [updates].apt_proxy; zero internet egress
non_apt_routine = "verify-pin"
[containers.sandbox]
systemd_profile = "strict"                  # gets zzzz-sandbox.conf + live NoNewPrivs=1 check

# 3. Fetcher container: `ircbot-fetch` (suffix = "fetch"; templates/fetch/)
[[containers]]
suffix       = "fetch"
packages     = []
verify_units = ["ircbot-fetch.service"]
mask_units   = ["apt-daily.timer", "apt-daily-upgrade.timer"]
[containers.limits]
memory    = "192MiB"
cpu       = "1"
processes = 48
[containers.network]
bridges = [{ role = "private:ircbot", device = "eth0", ip_key = "fetch_private_ip" }]
[[containers.network.ports.listen]]
proto = "tcp"
port  = 9100
[containers.network.egress]
mode             = "restricted"
deny_private     = true
allow_dns_host   = true                     # host dnsmasq on vhpircbot (stop-dns-rebind)
log_prefix       = "BOT-OUT: "
input_log_prefix = "BOT-OUT: "
[[containers.network.egress.allow]]
proto = "tcp"
ports = [80, 443]
dest  = "internet"                          # triggers per-address SNAT on oifname $PUBIF only
note  = "public HTTP/HTTPS title fetch and YouTube oEmbed"
[[containers.accounts]]
name = "ircbot-fetch"
home = "/nonexistent"
[[containers.artefacts]]
name            = "ircbot-fetch"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot-fetch"
host_source_key = "ircbot.fetch_binary_file"
sha256          = { x86_64 = "config:ircbot.fetch_binary_sha256" }
pinned_date     = "2026-12-10"
[containers.updates]
apt_strategy    = "auto"
non_apt_routine = "verify-pin"
[containers.sandbox]
systemd_profile = "strict"

# 4. Role-level logging & defcon rules (verbatim samples + multi-line burst samples).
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
id      = "bot-egress"
levels  = [2]
program = "kernel"
summary = "Blocked packet from ircbot or ircbot-fetch (BOT-OUT:, keyed by SRC=)"
samples = [
  "2026-12-10T12:00:00+00:00 irc kernel: BOT-OUT: IN=vhpircbot OUT=enp0s3 SRC=10.10.30.3 DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40000 DPT=80",
]

[[defcon_rules]]
id      = "ircbot-fetch-refused"
levels  = [4]
program = "ircbot-fetch"
summary = "SSRF/private-IP URL refused before connect()"
samples = [
  "2026-12-10T12:00:01+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=42 reason=private_ip host=10.10.10.230 ip=10.10.10.230",
]

[[defcon_rules]]
id             = "ircbot-fetch-refused-burst"
levels         = [3]
program        = "ircbot-fetch"
runbook_anchor = "ircbot-fetch-refused"
summary        = ">= 5 refused URL fetches in 10 min (active SSRF probing)"
samples        = [
  """2026-12-10T12:00:01+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=1 reason=private_ip host=10.10.10.230 ip=10.10.10.230
2026-12-10T12:00:02+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=2 reason=private_ip host=10.10.10.230 ip=10.10.10.230
2026-12-10T12:00:03+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=3 reason=private_ip host=10.10.10.230 ip=10.10.10.230
2026-12-10T12:00:04+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=4 reason=private_ip host=10.10.10.230 ip=10.10.10.230
2026-12-10T12:00:05+00:00 ircbot-fetch ircbot-fetch: FETCH-REFUSED id=5 reason=private_ip host=10.10.10.230 ip=10.10.10.230""",
]

[[defcon_rules]]
id      = "ircbot-reconnect-storm"
levels  = [3]
program = "ircbot"
summary = ">= 5 ZNC disconnect or TLS-pin failures in 10 min"
samples = [
  """2026-12-10T12:00:01+00:00 ircbot ircbot: ZNC-DISCONNECT reason=eof attempt=1 backoff_s=5
2026-12-10T12:00:06+00:00 ircbot ircbot: ZNC-DISCONNECT reason=eof attempt=2 backoff_s=10
2026-12-10T12:00:16+00:00 ircbot ircbot: ZNC-DISCONNECT reason=eof attempt=3 backoff_s=20
2026-12-10T12:00:36+00:00 ircbot ircbot: ZNC-DISCONNECT reason=eof attempt=4 backoff_s=40
2026-12-10T12:01:16+00:00 ircbot ircbot: ZNC-DISCONNECT reason=eof attempt=5 backoff_s=60""",
]

[[defcon_rules]]
id      = "ircbot-op-denied"
levels  = [3]
program = "ircbot"
summary = "Unauthenticated or non-allowlisted user invoked !bot command"
samples = [
  "2026-12-10T12:00:03+00:00 ircbot ircbot: OP-DENIED cmd=mute nick=mallory account=- chan=#ops",
]

[[defcon_rules]]
id      = "ircbot-activity"
levels  = [5]
program = "ircbot"
summary = "Hourly integer STATS counters for vh-digest"
samples = [
  "2026-12-10T13:00:00+00:00 ircbot ircbot: STATS period=1h titles_ok=7 youtube_ok=3 fetch_refused=1 seen=4 memos_delivered=1 memos_pending=2 reconnects=0",
]

# 5. Backup, config schema, selftest, and docs.
[backup]
enabled = true
paths   = [{ path = "/etc/ircbot/config.toml", mode = "plain" }]
[backup.db_dump]
filename = "bot.sql"
mode     = "sealed"

[config_schema]
section = "ircbot"
[config_schema.role_keys]
backnet_ip       = { type = "ipv4", required = true }
private_cidr     = { type = "cidr", required = true }
private_host_ip  = { type = "ipv4", required = true }
private_ip       = { type = "ipv4", required = true }
fetch_private_ip = { type = "ipv4", required = true }
[config_schema.keys]
binary_file         = { type = "str", required = true }
binary_sha256       = { type = "str", required = true }
fetch_binary_file   = { type = "str", required = true }
fetch_binary_sha256 = { type = "str", required = true }
nick                = { type = "str", required = true, neutral_visible = true }
channels            = { type = "list[str]", required = true }
operator_accounts   = { type = "list[str]", required = true }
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

---

## 12. Review Checklist

Run this checklist before merging any new role:

- [ ] **Scaffold & scope**: created from `tools/new-role`; service belongs in an
  unprivileged container (not a host phase); `required = false` and disabled by default
  so host is untouched when off; `docs/*.stub.md` merged into `docs/` and deleted.
- [ ] **Gates**: `python3 -I lib/roles.py check <role>`, `python3 -I lib/config.py check`,
  `tools/role-rule-samples.py` (positive + forged variants), `python3 -I tools/test-roles.py`,
  and `tools/security-gate.sh` (`shellcheck -x`, no unpinned downloads, `check-private commits --all`)
  all pass.
- [ ] **Lifecycle**: hooks use `set -euo pipefail`, validate configs before reload, report
  `0 changed` on second apply, and `status` makes zero changes.
- [ ] **Networking**: `network.egress.mode = "none"` (or minimal `allow` with
  `deny_private = true`; `internet` has `reason` ≥ 10 chars and `deny_private = true`);
  every private bridge has `nat = false` and `stop-dns-rebind`; same-host pairs declared
  in `egress.allow` (topology only for same-trust pairs; mTLS on top for a pair that crosses
  a trust boundary); every NIC anti-spoofing filtered (07-roles does it); WireGuard used only for off-host
  traffic; HTTP exposed via `www`/Caddy unless a public forward is justified.
- [ ] **Multi-container (if `[[containers]]`)**: every container declares its own
  sections (zero inheritance); at most one `suffix = ""` (`"primary"` never used as a
  suffix); templates live under `templates/<suffix|primary>/`.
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
  `[[defcon_rules]]` entry has verbatim `samples` (multi-line for burst rules) passing
  forged-variant replay and `docs/runbook.md` anchors; `logging.heartbeat = true` for daemons.
- [ ] **Secrets & sandbox**: zero secrets in repo, templates, or commits; `[[secrets]]`
  default `0600` owned by service account (any exception justified with `reason`);
  `sandbox.systemd_profile = "strict"` passes live `NoNewPrivs: 1` check via
  `zzzz-sandbox.conf`; `tools/check-private.py` clean.
- [ ] **Integrity & updates**: no `auditd` inside container; mutable logs/DB/state
  excluded from AIDE `(design)`; `apt-daily*` timers masked; `12-updates` strategy set
  (`updates.self_fetch = false` unless daemon self-fetches); all `[[artefacts]]` and
  `[[nesting.images]]` have `pinned_date` verified by `vh-ct-update --pins-only`.
- [ ] **Randomisation**: zero giveaway words in container files/paths (`Description=<role>`,
  AppArmor `usr.local.bin.<role>`); reads `$VH_CT_<NAME>`; fingerprintable surfaces
  randomised via `tools/new-config`.
- [ ] **Backup & restore**: `backup.enabled = true` (non-decoys) with at least one of
  `paths`, `db_dump`, or `[[secrets]]`; consistent dump or `sqlite3 .backup`; secrets and
  DB dump `age`-sealed; lab restore round-trip passes.
- [ ] **Tests**: `tests/passive.sh` uses `mark`/`expect` with positive controls; lab VM
  test (modelled on `lab/test-roles-pair.sh`) passes idempotency, `65-roles.sh` 10-port
  DB + live `NoNewPrivs` checks, egress-denied, `bridge isolate` L2 isolation, and
  forged-line rejection.
