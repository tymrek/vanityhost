# Design: role template and `manifest.toml`

Status: **decisions recorded (2026-12-04)** — design only; operator answers to §7 are recorded in §8 and folded into §1–§6 below.

**Implementation (2026-12-10): migration step 0 done** (later changes, incl. the 2026-12-10 operator
policies: `docs/design/role-framework-changes.md`) — `lib/roles.py` (the §1 schema and the
cross-field rules; `tools/test-roles.py`), `roles/_template/`, `tools/new-role`,
`tests/passive/65-roles.sh` (from render's `roles-check.json`), defcon 0.8.0 (`pin-stale`,
`bot-egress`; role-scoped ignores were already `host:program` in 0.7.1, the render maps a role
to its container's host name; `own()` scoped to logmon since 0.7.1), the backnet's
`stop-dns-rebind`, vh-ct-update's pin ages (PIN-STALE / PIN-OK, `updates.json` → the digest's
pin lines), and the three security-gate checks. Steps 1-7 (znc, ns, www, canary, honey,
logmon, cleanup) follow. Where the implementation differs: `selftest.lab_test` may also be
`lab/test-<r>.sh`; `secrets[].backup_exclude` is in the schema (§1.10 mentions it).

Goal: define a declarative role manifest (`roles/<role>/manifest.toml`), a compliant skeleton (`roles/_template/`), and a scaffolder (`tools/new-role NAME`) so every new container role (`ircbot`, `tarpit`, form handler, `gitsite`, `wp-private`, `panel`, …) starts compliant with vanityhost's role developer rules by construction rather than from memory. Because `manifest.toml` defines what a role is, it also serves as the module interface for the queued "roles as self-contained modules" architecture.

---

## 0. Role developer rules (invariants enforced by design)

Every rule below is either **generated** from `manifest.toml` or **verified** by `lib/roles.py`, `lib/config.py`, `10-selftest`, and `tools/security-gate.sh`:

1. **Database isolation:** A database runs inside the role's container over a Unix domain socket (or embedded SQLite), never on a backnet TCP port. A private per-role Incus bridge is created only when a role genuinely spans multiple containers.
2. **Container nesting opt-in per role:** Docker/Podman inside Incus (`security.nesting=true`) is enabled only on the role that declares it—never on the `default` Incus profile—with the inner runtime's log driver forced to `journald`, `host` network mode when real client addresses matter, and OCI images pinned by immutable `@sha256:` digest.
3. **Stable logging and rename guard (`SR-15`):** Every program a role emits logs under a stable `programname` that is either handled by a `defcon` rule (with a `docs/runbook.md` anchor) or explicitly ignored with a written reason.
4. **Declared accounts, ports, and egress:** Accounts created by vanityhost feed `[[expected_accounts]]`; privileged memberships feed `[[expected_groups]]`; ports feed `nftables.conf`, `nftables-isolate.nft`, Incus network forwards, and `10-selftest`; allowed egress (with optional private-address guard) feeds `inet edge forward`.
5. **Pinned artefacts outside `apt`:** Every non-`apt` binary, tarball, Python constraints file, or OCI image is pinned (version + per-arch `sha256` or `@sha256:` digest).
6. **Secrets only from the store:** Manifests declare secret names and target paths only—never values. Secrets live in root-only `0600` host files referenced from `[secrets]` and are sealed with `age` in backups.
7. **Sandboxing for custom daemons:** Custom daemons ship a hardened systemd unit (`NoNewPrivileges=yes`, `ProtectSystem=strict`, dedicated system user, syscall/capability filters) with an optional AppArmor profile.
8. **Real-event lab tests that fail on zero checks:** Every role ships passive checks and a real-event lab test using `tests/lib.sh` (`mark` / `expect`), never `logger -t` standing in for a real daemon.
9. **Docs rule:** Every role declares its `docs/runbook.md` anchors, `docs/config-reference.md` section, and `docs/cheatsheet.md` entry; missing anchors fail validation.

---

## 1. Role manifest schema (`roles/<role>/manifest.toml`)

Every role lives in `roles/<role>/manifest.toml`. Unknown keys at any level are **refused** (fail closed). Placeholders `@@{...}` inside manifest string fields are limited to documented config references (such as `config:<dotted>` or `@@{domain}` where explicitly noted below); arbitrary template code is forbidden in the manifest.

### 1.1 Top-level metadata

| Field | Type | Default | Validation |
|---|---|---|---|
| `schema_version` | `int` | *(required)* | Must equal `1`. |
| `name` | `str` | *(required)* | Fixed internal role identifier: `^[a-z][a-z0-9]{1,15}$`, must equal parent directory name (`roles/<name>/`). Distinct from `[roles.<name>].name`, which `tools/new-config` randomizes on neutral installs. |
| `description` | `str` | *(required)* | Non-empty single-line summary (≤ 120 chars). |
| `kind` | `str` | `"service"` | One of `"service"`, `"decoy"`, `"infra"`. Decoys have `neutral_allow_words` support and may declare decoy DB ports (e.g. 3306, 6379) without failing the non-loopback DB check. |
| `required` | `bool` | `false` | `true` only for mandatory cluster roles (`logmon`, `canary`). `lib/config.py check` FAILs if a required role is disabled. |
| `phase` | `str` | `"07-roles"` | One of `"06-logmon"` (bootstrap receiver only) or `"07-roles"`. |
| `after` | `list[str]` | `[]` | Role names that must be installed before this one within the same phase (cycle-checked; `"logmon"` is always implicit for `07-roles`). |

### 1.2 `[container]` (single-container) or `[[containers]]` (multi-container) — OS, packages, units, and limits

Single-container roles (the default) declare `[container]`. Multi-container roles (Decision #3) declare `[[containers]]` (`>= 2` entries) in the same `manifest.toml` and omit `[container]` (mutually exclusive). When `[[containers]]` is used, each entry adds a required `suffix` (`^[a-z0-9]{1,12}$`, forming container `<role_name>-<suffix>` or a neutral sibling name from `tools/new-config`), holds its own `image`, `packages`, `verify_units`, `mask_units`, `limits`, `neutral_allow_words`, and may override per-container `network`, `accounts`, `database`, `nesting`, `artefacts`, `secrets`, and `sandbox` sub-tables.

| Field | Type | Default | Validation |
|---|---|---|---|
| `suffix` *(only in `[[containers]]`)* | `str` | *(required in `[[containers]]`)* | `^[a-z0-9]{1,12}$`, unique within the role. |
| `image` | `str` | `""` | Empty inherits `[incus].image` (`images:debian/13`). If set, must match `^[a-z0-9._-]+:[a-z0-9./_-]+$`. |
| `packages` | `list[str]` | `[]` | Debian package names installed via `ct_pkg` (`--no-install-recommends`). Each matches `^[a-z0-9][a-z0-9+.-]+$`. |
| `verify_units` | `list[str]` | `[]` | Systemd units enabled/started by `07-roles` and checked active by `vh-ct-update` and `10-selftest` (e.g. `["named.service"]`). `rsyslog.service` and `heartbeat.timer` are added automatically when `[logging].forward` / `[logging].heartbeat` are `true`. |
| `mask_units` | `list[str]` | `[]` | Systemd units masked in the container (e.g. `["nmbd.service"]`). `apt-daily.timer` and `apt-daily-upgrade.timer` are always masked by `12-updates`. |
| `limits.memory` | `str` | `""` | Default Incus `limits.memory` (e.g. `"512MiB"`), overridable by `[roles.<r>].limits_memory`. Required non-empty when `kind == "decoy"` or `[nesting].enabled == true`. Matches `^[1-9][0-9]*(MiB|GiB)$`. |
| `limits.cpu` | `str` | `""` | Default Incus `limits.cpu` (e.g. `"1"`), overridable by `[roles.<r>].limits_cpu`. Matches `^[1-9][0-9]*$`. |
| `limits.processes` | `int` | `0` | Default Incus `limits.processes` (`0` = unset), overridable by `[roles.<r>].limits_processes`. Must be `0` or `>= 32`. Required `>= 64` for decoys and nested runtimes. |
| `neutral_allow_words` | `list[str]` | `[]` | Regex-escaped words exempted from `lib/render.py`'s `GIVEAWAY` scan inside this container only (e.g. `["opencanary", "opencanaryd", "honeycreds"]` for decoys). |

### 1.3 `[network]` — bridges, ports, and egress

| Field | Type | Default | Validation |
|---|---|---|---|
| `private_bridges` | `list[table]` | `[]` | Role-private bridges for multi-container roles only (`>= 2` entries in `[[containers]]`; refused on single-container roles): `{ label, cidr_key, host_ip_key, nat = false }`. `label` matches `^[a-z][a-z0-9]{1,11}$`. `lib/config.py` checks CIDR non-overlap against `backnet`, `honeynet`, `wireguard`, and `uplink`. |
| `bridges` | `list[table]` | `[{ role = "backnet", device = "eth0", ip_key = "backnet_ip" }]` | Each entry: `role` (`"backnet"` \| `"honeynet"` \| `"private:<label>"`), `device` (`^eth[0-9]$`), `ip_key` (key under `[roles.<r>]`), `nat` (optional bool override; `honeynet` is hard-locked `false`). A `"private:<label>"` bridge must be declared in `network.private_bridges` and is **refused** on single-container roles. |
| `ports.listen` | `list[table]` | `[]` | Every listening socket inside the container: `{ proto = "tcp"\|"udp", port = int\|0, port_key = "", bind = "backnet"\|"honeynet"\|"loopback"\|"any", optional = false }`. Exactly one of `port` (`1..65535`) or `port_key` (dotted key in `config.toml`, e.g. `"roles.znc.port"`, or `"honey.services"`) must be set. |
| `ports.public` | `list[table]` | `[]` | Inbound DNAT + Incus network forward on `[roles.<r>].public_ip`: `{ proto = "tcp"\|"udp", port = int\|0, port_key = "", source = "any"\|"config:<dotted>", snat = false, ping_limit_key = "" }`. If non-empty, `[roles.<r>].public_ip` is required in `config.toml`. `snat = true` adds an `ip edge_nat` postrouting SNAT rule (`ip saddr $<ROLE> oifname $PUBIF snat to $IP_<ROLE>`). |
| `ports.wireguard` | `list[table]` | `[]` | Inbound from `[wireguard].interface`: `{ proto = "tcp"\|"udp"\|"any", port = int\|0, port_key = "", toggle_key = "" }` (e.g. `znc` uses `toggle_key = "wireguard.forward.znc"`). |
| `ports.backnet` | `list[table]` | `[]` | Same-bridge accepts in `bridge isolate`: `{ proto = "tcp"\|"udp"\|"any", port = int\|0, port_key = "", from = ["any"] }` (`from` items are `"any"` or `"role:<name>"`). |
| `egress.mode` | `str` | `"none"` | One of `"none"` (the default since 2026-12-10, default-deny: DHCP + `logmon:514` only), `"restricted"` (default-drop with explicit `egress.allow` list), `"internet"` (IPv4 egress to the uplink only, through the container's own SNAT to the host's uplink address, never toward the tunnel or another bridge; needs `egress.reason` and keeps `deny_private`). Security updates need none of these (Decision #1, revised). |
| `egress.deny_private` | `bool` | `true` *(when `restricted`)* | When `true`, `inet edge forward` inserts an explicit drop+log rule for RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), loopback (`127.0.0.0/8`), multicast (`224.0.0.0/4`), and `[uplink].block` **before** any `egress.allow` rule. Pairs with `backnet`'s `dnsmasq` `stop-dns-rebind` (Decision #6) and any application-level post-resolution check for three-layer SSRF defense in depth. |
| `egress.allow_dns_host` | `bool` | `true` *(backnet)* / `false` *(honeynet/none)* | Whether the container may query host `dnsmasq` (`53/tcp+udp` on its bridge). Must be `false` on `honeynet` (`SR-16`). |
| `egress.log_prefix` | `str` | `"FWD-DROP: "` | One of `"FWD-DROP: "`, `"CANARY-OUT: "`, `"HONEY-OUT: "`, `"BOT-OUT: "` (or another registered `defcon` kernel prefix). |
| `egress.input_log_prefix` | `str` | `"FWD-DROP: "` | Prefix for dropped container-to-host packets (`"HONEY-IN: "` for `honey`, `"CANARY-OUT: "` for `canary`, `"BOT-OUT: "` for `ircbot`, `"FWD-DROP: "` otherwise). |
| `egress.stale_tcp_silent` | `bool` | `false` | When `true`, drops non-SYN TCP replies before egress logging (used by `honey` and `canary`). |
| `egress.allow` | `list[table]` | `[]` | Allowed outbound destinations when `mode == "restricted"`: `{ proto = "tcp"\|"udp", ports = [int], dest = "internet"\|"cidr:<cidr>"\|"role:<r>"\|"config:<dotted>", note = str }`. Required non-empty when `mode == "restricted"`; forbidden when `mode == "none"`. Note: `"role:<r>"` generates a `bridge isolate` rule if same bridge, or `inet edge forward` if cross-bridge. |

All generated firewall rules are dual-stack aware (addressing `SR-18`): outbound accepts carry `meta nfproto ipv4`, while decoy/containment drops match both IPv4 and IPv6.

### 1.4 `[[accounts]]` and `[[groups]]` — declared accounts (feeds `expected_accounts`)

Only accounts created by vanityhost itself are listed (matching `docs/design/expected-accounts.md` decision 1; Debian package-created accounts such as `bind` or `caddy` stay unlisted).

| Field | Type | Default | Validation |
|---|---|---|---|
| `accounts[].name` | `str` | *(required)* | `^[a-z_][a-z0-9_-]{0,30}$`, not `"root"`, unique within role. May use `config:<dotted>` (e.g. `defcon.pull_user` on `logmon`). |
| `accounts[].system` | `bool` | `true` | Passes `--system` to `useradd`. |
| `accounts[].uid_min` | `int` | `100` *(if `system`)* / `1000` | `>= 1`, `<= uid_max`; must not include `0`. |
| `accounts[].uid_max` | `int` | `999` *(if `system`)* / `60000` | `>= uid_min`, `<= 65533`. |
| `accounts[].home` | `str` | `""` | Absolute path (e.g. `"/var/lib/ircbot"` or `"/nonexistent"`). Exactly one of `home` or `home_key` required. |
| `accounts[].home_key` | `str` | `""` | Dotted `config.toml` key holding the home path (e.g. `"roles.znc.datadir"`). |
| `accounts[].shell` | `str` | `"/usr/sbin/nologin"` | Must be `"/usr/sbin/nologin"` or `"/bin/false"`, unless `forced_ssh = true` (which permits `"/bin/sh"` only alongside root-owned `restrict,command=...` `authorized_keys`). |
| `accounts[].forced_ssh` | `bool` | `false` | Permits `shell = "/bin/sh"` for locked forced-command accounts (e.g. `spool`). |
| `accounts[].when_config` | `str` | `""` | Optional dotted key that must be truthy/non-empty for this account to be created and expected (e.g. `"defcon.pull_authorized_keys_file"`). |
| `groups[].user` | `str` | *(required)* | Account name (created by this role or host/package). |
| `groups[].group` | `str` | *(required)* | Group name. If in `defcon`'s `privileged_groups`, emitted into `[[expected_groups]]` in `defcon.toml`. |

### 1.5 `[logging]` and `[[defcon_rules]]` — programs, rename guard, and runbook

| Field | Type | Default | Validation |
|---|---|---|---|
| `logging.forward` | `bool` | `true` | Install `50-forward.conf` (`false` only for `logmon`). |
| `logging.heartbeat` | `bool` | `true` | Install `heartbeat.service`/`.timer` and add role to `[defcon.expect_hosts]` (`false` only for `logmon`). |
| `logging.quarantine` | `bool` | `false` | When `true`, `10-receive.conf` quarantines any program from this role not in `quarantine_allow` into `<role>/honey-untrusted.log` (or `<role>/untrusted.log`). |
| `logging.quarantine_allow` | `list[str]` | `[]` | Required non-empty when `quarantine = true` (e.g. `["opencanary", "heartbeat"]`). |
| `logging.programs` | `list[table]` | `[]` | Every program name this role emits into `logmon`: `{ name, facility, forward_by_name = false, disposition = "handled"\|"ignored", rule_ids = [], reason = "" }`. Validation: `name` matches `^[a-zA-Z0-9._()/-]+$`; if `disposition == "handled"`, `rule_ids` must be non-empty and match `[[defcon_rules]]` or core `defcon` rules; if `disposition == "ignored"`, `reason` must be non-empty (≥ 10 chars), `rule_ids` must be empty, and `lib/render.py` emits it as a role-scoped `"<role>:<name>"` entry in `defcon.toml`'s `ignore_programs` (Decision #5). |
| `logging.imfiles` | `list[table]` | `[]` | File-to-syslog inputs rendered to `/etc/rsyslog.d/40-<tag>.conf`: `{ path = ""\|"config:<dotted>", tag, facility = "local6" }`. `tag` must also appear in `logging.programs`. |
| `defcon_rules[].id` | `str` | *(required)* | `^[a-z][a-z0-9-]{2,40}$` (e.g. `"ircbot-ssrf-blocked"`). |
| `defcon_rules[].levels` | `list[int]` | *(required)* | Subset of `[1, 2, 3, 4, 5]`, non-empty. |
| `defcon_rules[].program` | `str` | *(required)* | Must appear in `logging.programs` with `disposition = "handled"`, or be `"kernel"` / `"sshd"`. |
| `defcon_rules[].runbook_anchor` | `str` | *(defaults to `id`)* | Must exist as a heading anchor in `docs/runbook.md` (verified by `lib/roles.py check`). |
| `defcon_rules[].summary` | `str` | *(required)* | One-line description of what triggers the rule. |

### 1.6 `[database]` — database mode and socket invariant

| Field | Type | Default | Validation |
|---|---|---|---|
| `mode` | `str` | `"none"` | One of `"none"`, `"sqlite"`, `"socket-server"`. |
| `engine` | `str` | `""` | Empty when `mode == "none"`; `"sqlite3"` when `mode == "sqlite"`; `"postgresql"` or `"mariadb"` when `mode == "socket-server"`. |
| `path` | `str` | `""` | Absolute path inside container (SQLite DB file or server data directory). Required when `mode != "none"`. |
| `socket` | `str` | `""` | Absolute Unix domain socket path inside container (e.g. `"/run/postgresql/.s.PGSQL.5432"`). Required when `mode == "socket-server"`; must be empty otherwise. |
| `dump_command` | `list[str]` | `[]` | Non-interactive command run inside the container via `incus exec` to stream a consistent dump to stdout (e.g. `["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]` or `["runuser", "-u", "postgres", "--", "pg_dumpall"]`). Required when `mode != "none"` and `[backup].enabled != false`. |

Hard invariant (not configurable): TCP database listeners on any non-loopback address (and any TCP listener for `socket-server`) are forbidden and fail `10-selftest`.

### 1.7 `[nesting]` — opt-in Docker/Podman inside Incus

| Field | Type | Default | Validation |
|---|---|---|---|
| `enabled` | `bool` | `false` | Sets `security.nesting=true` on **this container only**. Never allowed on `required` or `decoy` roles. |
| `runtime` | `str` | `""` | Required when `enabled = true`: `"podman"` or `"docker"`. |
| `log_driver` | `str` | `"journald"` | Must be `"journald"` when `enabled = true` (any other value is refused so nested logs always flow through journald → rsyslog → `logmon`). |
| `network_mode` | `str` | `"host"` | `"host"` (required when `network.ports.public` is non-empty or real client source IPs matter) or `"bridge"`. |
| `images` | `list[table]` | `[]` | Required non-empty when `enabled = true`. Each entry: `{ name, ref, pinned_date = "YYYY-MM-DD" }`. `ref` **must** match `^[^:@\s]+(?::[^@\s]+)?@sha256:[0-9a-f]{64}$` (digest-pinned; bare tags are refused). `pinned_date` is required (`YYYY-MM-DD`, feeds `vh-digest` pin-age line and `pin-stale` DEFCON 3 rule per Decision #7). |

### 1.8 `[[artefacts]]` — pinned non-`apt` artefacts

| Field | Type | Default | Validation |
|---|---|---|---|
| `name` | `str` | *(required)* | Identifier (`^[a-z0-9][a-z0-9._-]{1,40}$`). |
| `kind` | `str` | *(required)* | `"binary"` \| `"tarball"` \| `"venv-constraints"` \| `"oci-image"`. |
| `version` | `str` | *(required)* | Non-empty pinned version string (no `"latest"`, no ranges). |
| `install_path` | `str` | *(required)* | Absolute destination path inside the container (e.g. `"/usr/local/bin/ircbot"` or `"/opt/opencanary"`). |
| `host_source_key` | `str` | `""` | Optional dotted `config.toml` key for a pre-staged host file (e.g. `"defcon.binary_file"`). |
| `constraints_file` | `str` | `""` | Repo-relative constraints file (required when `kind == "venv-constraints"`, e.g. `"roles/honey/constraints.txt"`). |
| `sha256` | `table[str, str]` | `{}` | Map of architecture (`"x86_64"`, `"aarch64"`) → 64-char lowercase hex SHA-256 (or `"config:<dotted>"` when pinned in `config.toml`). Required for `"binary"` and `"tarball"`. |
| `pinned_date` | `str` | *(required)* | Required `YYYY-MM-DD` date the pin was last updated/reviewed (Decision #7: feeds `vh-digest` per-pin age line and triggers DEFCON 3 `pin-stale` when older than `[updates].pin_stale_days`, default `180`). |

### 1.9 `[[secrets]]` — secret store references (names only)

| Field | Type | Default | Validation |
|---|---|---|---|
| `name` | `str` | *(required)* | Short secret name (e.g. `"ircbot_config"`). |
| `config_key` | `str` | *(required)* | Must start with `"secrets."` (points to `[secrets].<key>` in `config.toml`, a root-only `0600` file on the host). |
| `dest_path` | `str` | *(required)* | Absolute path inside the container where `07-roles` pushes the secret. |
| `owner` | `str` | the container's service account | Its first `[[accounts]]` entry (none declared and no owner: refused). Otherwise `"root"` or a declared account, **with a `reason`** (addendum 2 B4, policy 7). |
| `group` | `str` | the owner's | Group inside the container; another group needs a `reason`. |
| `mode` | `str` | `"0600"` | Octal mode; any other mode needs a `reason`; a mode with any bit for others (`0604`, `0644`) is refused even with one. |
| `reason` | `str` | `""` | Why this secret is not `0600` owned by the service account (10+ characters). |
| `format` | `str` | `"raw"` | `"toml"` \| `"json"` \| `"env"` \| `"raw"` (syntax-checked before pushing when non-`raw`, without printing contents). |
| `required` | `bool` | `true` | If `true`, `07-roles` fails when the host secret file is missing; if `false`, creates a `0600` placeholder (e.g. `defcon.toml` alerts). |

### 1.10 `[backup]`, `[updates]`, `[sandbox]`, `[[viewers]]`, `[config_schema]`, `[selftest]`, `[docs]`

| Section / Field | Type | Default | Validation |
|---|---|---|---|
| `backup.enabled` | `bool` | `true` | Set `false` only for stateless decoys (`honey`, `canary`) that carry no irreplaceable state. |
| `backup.paths` | `list[table]` | `[]` | `{ path, mode = "plain"\|"sealed", preserve_meta = false, optional = false }`. `path` is absolute (may use `config:<dotted>` or `@@{domain}`). `plain` exports to `<export>/<role>/`; `sealed` pipes through `age -R recipients` to `secrets-<role>.age`. Declared `[[secrets]]` are sealed automatically unless `backup_exclude = true`. |
| `backup.db_dump` | `table` | `{}` | `{ filename, mode = "sealed"\|"plain" }`. Required when `[database].mode != "none"` and `backup.enabled == true`; invokes `[database].dump_command`. |
| `updates.apt_strategy` | `str` | `"auto"` | `"auto"` (upgraded nightly by `vh-ct-update`), `"manual-refresh"` (`07-roles refresh-<role>`), or `"rebuild-only"` (count pending only). **Decision #1, revised 2026-12-10:** security updates never depend on the role's own egress: `auto` and `manual-refresh` use the cluster's update path (`[updates].apt_proxy` or the backnet's NAT; `lib/config.py check` FAILs `[updates].enabled` with neither), so they are valid with `network.egress.mode = "none"`. Only `updates.self_fetch = true` (the role's own processes download updates) requires egress. Never `auto` on a decoy. *(Original rule, superseded: auto needed an 80/443 internet allow or an apt proxy; see docs/design/role-framework-changes.md.)* |
| `updates.order` | `str` | `"normal"` | `"normal"` or `"last"` (`"last"` reserved for `logmon`). |
| `updates.non_apt_routine` | `str` | `""` | Documented/checked routine for non-`apt` artefacts (`""`, `"verify-pin"`, `"verify-freeze"`, `"verify-digest"`, or `"script:roles/<r>/hooks/update-non-apt.sh"`). Required non-empty whenever `[[artefacts]]` or `[nesting].images` is non-empty. |
| `updates.post_verify` | `list[table]` | `[]` | Extra health checks after upgrade: `{ kind = "version-prefix"\|"command", cmd = [...], expect_prefix = "" }` (e.g. `caddy version` starts with `2.6.`). |
| `sandbox.systemd_profile` | `str` | `"strict"` | `"strict"` (custom daemon with hardened unit), `"package-unit"` (Debian package's own unit), or `"nested-runtime"`. |
| `sandbox.apparmor_profile` | `str` | `""` | Optional repo-relative path under `roles/<r>/templates/etc/apparmor.d/`. |
| `viewers[].name` | `str` | *(required if `[[viewers]]` present)* | Optional host-side read-only viewer script installed in `/usr/local/bin/<name>` by `09-viewers` and registered in `vh-view` + `/etc/sudoers.d/viewers` (Decision #4). Matches `^[a-z][a-z0-9-]{1,24}$`, unique across all roles. |
| `viewers[].template` | `str` | *(required)* | Repo-relative path under `roles/<r>/templates/host/usr/local/bin/<name>`. Must exist. |
| `viewers[].arg_mode` | `str` | `"lines"` | Fixed fail-closed enum for `vh-view`'s argument validator: `"none"` (no args, e.g. `dnscheck`), `"lines"` (`[-n N]`, e.g. `honeylog`), `"lines-wide"` (`[-w] [-n N]`, e.g. `weblog`), `"count"` (`[N]`, e.g. `attackcheck`). Arbitrary shell patterns are forbidden. |
| `viewers[].timer_unit` | `str` | `""` | Optional host systemd timer unit (e.g. `"dnscheck.timer"`) whose `.service` and `.timer` templates live under `roles/<r>/templates/host/etc/systemd/system/` and are enabled automatically by `09-viewers`. |
| `viewers[].summary` | `str` | *(required)* | One-line description of what the viewer displays (≤ 120 chars). |
| `config_schema.role_keys` | `table` | `{}` | Additional keys under `[roles.<r>]` beyond the standard `enabled`, `name`, `limits_*`: `{ type = "str"\|"int"\|"bool"\|"ipv4"\|"port"\|"list[int]"\|"list[str]", required = false, default = ..., neutral_visible = false }`. |
| `config_schema.section` | `str` | `""` | Optional dedicated top-level TOML table name (e.g. `"dns"`, `"site"`, `"ircbot"`). |
| `config_schema.keys` | `table` | `{}` | Schema for keys inside `[<section>]`, same key descriptor shape as `role_keys`. |
| `selftest.passive_script` | `str` | `""` | Optional repo-relative script (`roles/<r>/tests/passive.sh`) run in addition to auto-generated manifest checks. |
| `selftest.lab_test` | `str` | *(required)* | Repo-relative path to real-event lab test (`roles/<r>/tests/lab.sh` or `lab/test-<r>.sh`). Must exist. |
| `selftest.min_checks` | `int` | `1` | Minimum check count asserted by `mark`/`expect` (must be `>= 1`). |
| `docs.runbook_anchors` | `list[str]` | `[]` | Must be a superset of `defcon_rules[].runbook_anchor`; each anchor must exist in `docs/runbook.md`. |
| `docs.config_ref_section` | `str` | *(required)* | Heading anchor in `docs/config-reference.md`. |
| `docs.cheatsheet_section` | `str` | *(required)* | Heading anchor in `docs/cheatsheet.md`. |

---

## 2. How existing code consumes the manifest

### 2.1 New shared loader: `lib/roles.py`

A read-only Python module (stdlib `tomllib` only, matching `lib/config.py`) providing:
- `discover(root)` → loads every `roles/*/manifest.toml` (ignoring `roles/_template/`), validates schema types, rejects unknown keys, and checks all cross-field invariants (nesting log driver, pinned digests, DB socket rules, ignored-program reasons, runbook/doc anchors).
- `python3 -I lib/roles.py check [NAME]` → CLI validator run by `tools/new-role`, `tools/security-gate.sh`, and CI/pre-commit. Fails closed on any violation.

### 2.2 `lib/config.py`

| Hard-coded today | Manifest-driven replacement |
|---|---|
| `ROLES = ("www", "ns", "logmon", "canary", "znc", "honey")` (`lib/config.py:20`) | `roles.discover()` keys (ordered by `phase` + `after` topology). |
| `REQUIRED_ROLES = ("logmon", "canary")` (`lib/config.py:30`) | `[r.name for r in roles if r.required]`. |
| `PUBLIC_ROLES = ("www", "ns", "honey")` (`lib/config.py:31`) | `[r.name for r in roles if r.network.ports.public]`. |
| Per-role checks (`config.py:328-364`) | Generic schema validator over `config_schema.role_keys` and `config_schema.keys` (types, required keys, IP-in-CIDR, port uniqueness, absolute secret paths), plus optional role-specific validator callback for domain-specific rules (e.g. `canary` must have `smb` + `http`). |
| `visible(cfg, roles)` (`config.py:510-525`) | Collects every config key marked `neutral_visible = true` across all enabled roles so `tools/new-config` neutrality checks automatically cover new roles. |
| Bridge overlap check (`config.py:276-297`) | Automatically includes any `network.private_bridges` CIDR declared by an enabled multi-container (`[[containers]]`) role. |
| Update-path guard (Decision #1, revised 2026-12-10) | `[updates].enabled` with `[backnet].nat = false` and no `[updates].apt_proxy` FAILs (the cluster has no update path). No per-role egress check for apt: `lib/roles.py` refuses only `updates.self_fetch = true` with `network.egress.mode = "none"`. |
| Pin staleness threshold (Decision #7) | Validates `[updates].pin_stale_days` (int, default `180`, `0` disables) and verifies every `[[artefacts]]` and `[[nesting.images]]` entry carries a valid `pinned_date` (`YYYY-MM-DD`). |

`lib/config.py env` continues to emit the exact same `VH_*` shell variables so phases stay backwards compatible.

### 2.3 `lib/render.py`

| Output | How `lib/render.py` consumes `manifest.toml` |
|---|---|
| **Template resolution (Decision #2)** | Per-role templates live exclusively under `roles/<role>/templates/`; shared host/common/parts/updates templates stay under `templates/`. During migration (Steps 1–6), `lib/render.py` searches `roles/<role>/templates/<rel>` first and falls back to `templates/<role>/<rel>` until Step 7 removes the legacy directories. `neutralise()` exempts `container.neutral_allow_words` for that role instead of hard-coding `("honey", "canary")`. |
| **`/etc/nftables.conf`** | 1. Defines `IP_<ROLE>` for each enabled role with `ports.public`, and `<ROLE>` (or `<ROLE>_<SUFFIX>` for `[[containers]]`) for each container's bridge IP.<br>2. **`inet edge input`:** emits per-role container-to-host rules from `egress.allow_dns_host` and `egress.input_log_prefix` (`CANARY-OUT:`, `HONEY-IN:`, `BOT-OUT:`, `FWD-DROP:`).<br>3. **`inet edge forward`:** emits DNAT accepts from `ports.public`, WireGuard accepts from `ports.wireguard`, and per-role egress blocks from `egress.mode`:<br>&nbsp;&nbsp;• `none`: optional stale-TCP silent drop, then log `egress.log_prefix` + drop (dual-stack).<br>&nbsp;&nbsp;• `restricted`: if `deny_private = true`, drop+log packets from `$<ROLE>` to `@private_and_internal` (RFC1918, CGNAT, link-local, loopback, multicast, `[uplink].block`); then accept only `egress.allow` (`meta nfproto ipv4` + proto/ports/dest); then log `egress.log_prefix` + drop (dual-stack).<br>&nbsp;&nbsp;• `internet`: existing backnet `meta nfproto ipv4 accept`.<br>4. **`ip edge_nat`:** emits SNAT rules for `ports.public` entries with `snat = true`. |
| **`/etc/nftables-isolate.nft`** | Emits same-bridge accept rules from `ports.backnet` (e.g. `logmon:514/tcp`, `canary:any`) and any `egress.allow` with `dest = "role:<other>"` on the same bridge. If a multi-container role declares `network.private_bridges`, adds an explicit isolation chain for each `private:<label>` bridge too. |
| **`/etc/defcon/defcon.toml`** | • `[[expected_accounts]]`: generated from `[[accounts]]` of all enabled roles (+ host accounts `viewer`, `vhbackup`).<br>• `[[expected_groups]]`: generated from `[[groups]]` (when `group` is privileged).<br>• `ignore_programs` (Decision #5): keeps shared OS-wide baseline ignores bare (`runuser`, `systemd-logind`, `(systemd)`, `(sd-pam)`, `unix_chkpwd`, `CRON`), and emits every enabled role's `logging.programs` with `disposition == "ignored"` in role-scoped `"<role>:<program>"` form (e.g. `"honey:honey-untrusted"`, `"canary:polkitd"`), requiring `defcon >= 0.8.0` (see Decision #5 for alignment with `origin/v0.1` `defcon 0.7.0`).<br>• `[expect_hosts]`: every enabled role (and each container in `[[containers]]`) with `logging.heartbeat == true`. |
| **`50-forward.conf` / `20-local.conf`** | Adds every enabled role's `logging.programs` with `forward_by_name == true` (e.g. `znc`, `ircbot`, `ircbot-fetch`) to the `programs` match list. |
| **`srchost.json` / `10-receive.conf`** | `srchost.json` maps every enabled container's bridge IP to its fixed role `name` (or `<role>-<suffix>` for `[[containers]]`); `10-receive.conf` emits a quarantine block for any role with `logging.quarantine == true`. |
| **Host viewers (`vh-view`, `sudoers.d/viewers`) (Decision #4)** | Renders each enabled role's `[[viewers]]` templates from `roles/<role>/templates/host/` to `/usr/local/bin/<name>` (and optional `timer_unit` `.service`/`.timer` files), populates `@@{viewer_names}`, generates the `case $name` argument-validation branches in `vh-view` from `arg_mode`, and emits matching entries in `/etc/sudoers.d/viewers`. |
| **`/etc/vanityhost/backup-roles.json`** | Rendered spec consumed by `vh-backup-export` listing each enabled role's `plain` paths, `sealed` paths, `[[secrets]]` paths, `preserve_meta`, and `db_dump` command—replacing hard-coded `CT_WWW`/`CT_NS`/`CT_ZNC`/`CT_LOGMON` logic. |
| **`/etc/vanityhost/ct-update.json`** | `auto` = enabled roles with `updates.apt_strategy == "auto"` (`updates.order == "last"` placed last); `decoys` = `"manual-refresh"` / `"rebuild-only"`; `verify` = `container.verify_units` + `updates.post_verify`; `non_apt` = `updates.non_apt_routine` + pinned `artefacts`/`nesting.images` (with `pinned_date`) and `pin_stale_days` (default `180`, Decision #7). |
| **`/etc/vanityhost/disk.json`** | `containers` map generated from all enabled roles (including every entry in `[[containers]]`). |

### 2.4 Phases

- **`phases/05-incus.sh`:** Creates `backnet`, `honeynet` (when any enabled role binds `honeynet`), and any `private:<label>` bridge declared in `network.private_bridges` by an enabled multi-container role. Configures `backnet`'s `dnsmasq` with `raw.dnsmasq` containing `stop-dns-rebind` and `rebind-domain-ok=/@@{domain}/` (Decision #6, defense in depth against DNS rebinding). Never enables `security.nesting` on the `default` profile.
- **`phases/06-logmon.sh`:** Stays a dedicated bootstrap phase so central logging is running before any other container starts; consumes `roles/logmon/manifest.toml`.
- **`phases/07-roles.sh`:** Runs a single generic driver `install_role <role>` for every enabled role with `phase == "07-roles"` (in `after` dependency order; iterating over each entry in `[[containers]]` when multi-container):
  1. `ct_ensure` with `[container].image` (or `[incus].image`) and `[network].bridges`.
  2. Nesting enforcement: if `[nesting].enabled == true`, sets `security.nesting=true` on that container only; if `false`, explicitly ensures `security.nesting` is unset/`false`.
  3. `ct_limits` from `[container].limits` (overridden by `[roles.<r>].limits_*`).
  4. Optional `roles/<role>/hooks/pre-install.sh` (e.g. `honey`/`canary` temporary provisioning network).
  5. `ct_pkg` from `[container].packages`; `common_ct` when `[logging].forward`/`heartbeat`.
  6. Idempotent account/group creation from `[[accounts]]` / `[[groups]]`.
  7. Pinned `[[artefacts]]` verification (`sha256sum` checked before installing; refuses mismatch) and `[[nesting].images]` pull-by-digest + `journald` runtime config.
  8. Secret push from `[[secrets]]` (asserts host file `0600 root:root`, validates format without printing, pushes with declared owner/group/mode).
  9. Installs all rendered files for `<role>` from `$RENDER/MANIFEST.tsv`; loads optional AppArmor profile; masks `[container].mask_units`; enables/starts `[container].verify_units`.
  10. Optional `roles/<role>/hooks/configure.sh` (custom post-install steps such as `ns` zone serial + `rndc`, `znc` `.registry`) and `updates.post_verify`.
  11. Applies Incus network forwards from `[network.ports.public]`.
- **`phases/09-viewers.sh` (Decision #4):** Installs every host viewer script rendered from enabled roles' `[[viewers]]`, enables any declared `timer_unit`, installs the manifest-generated `vh-view` dispatcher, and validates `/etc/sudoers.d/viewers` with `visudo -cf`.
- **`phases/11-backup.sh` & `phases/12-updates.sh`:** Read rendered `backup-roles.json` and `ct-update.json` directly—adding a new role requires zero edits to backup or update phases. In addition to Debian security updates, `vh-ct-update` evaluates every pin's `pinned_date` age against `[updates].pin_stale_days` (default `180`, Decision #7), emits `PIN-STALE` / `PIN-OK` on `local6` tag `vh-updates` (matched by `defcon` rule `pin-stale` at DEFCON 3, runbook anchor `docs/runbook.md#pin-stale`), and writes a `pins` array into `updates.json` so `vh-digest` prints one pin-age line per `[[artefacts]]`/`[[nesting.images]]` entry.

### 2.5 `10-selftest` — auto-generated manifest checks (`tests/passive/65-roles.sh`)

For every enabled role, `tests/passive/65-roles.sh` reads the manifest (rendered into `$RENDER/roles-check.json` so `10-selftest` needs no TOML parser on the host beyond stdlib `json`) and runs `mark`/`expect` checks:

1. **No non-loopback database listener (all roles):** Runs `ss -Hltn` inside the container. Fails if any DB port (`5432`, `3306`, `6379`, `27017`) listens on any non-loopback address (exempting `kind == "decoy"` roles that explicitly list that port in `network.ports.listen`). When `database.mode == "socket-server"`, additionally asserts the declared Unix `database.socket` is listening (`ss -Hlx`) and **no** TCP listener exists on the DB engine's port even on loopback.
2. **Nesting audit and report (all roles + default profile):**
   - Asserts `incus profile get default security.nesting` is empty or `false`.
   - For every container with `nesting.enabled == false`, asserts `security.nesting` is empty or `false` (**FAIL** if unexpectedly nested).
   - For every container with `nesting.enabled == true`, emits a prominent `PASS` report naming the role and runtime, checks the runtime's configured log driver is `journald`, and checks every running inner container's image digest is in `nesting.images`.
3. **Ports match manifest:**
   - Every required `network.ports.listen` port is listening on the expected bind scope (`ss -Hltn`/`ss -Hlun`).
   - No unexpected non-loopback TCP/UDP port is listening inside the container (catches accidental `0.0.0.0` binds).
   - Host Incus network forwards match `network.ports.public`.
4. **Programs known (`SR-15` / `SR-33`) and accounts expected:**
   - Every `logging.programs[].name` appears in `defcon --programs` with the matching disposition (`handled <prog>` or role-scoped `ignored <role>:<prog>`).
   - Every `[[accounts]]` entry exists in the container with matching `home` and `shell`, and appears in `defcon.toml`'s `[[expected_accounts]]`.
5. **Units, limits, and sandbox:**
   - `verify_units` active, `mask_units` masked, `limits.*` match Incus config.
   - When `sandbox.systemd_profile == "strict"`, verifies `systemctl show` reports `NoNewPrivileges=yes` and `ProtectSystem=strict` for the role's primary service.
6. **Role-specific passive script:** Runs `roles/<role>/tests/passive.sh` if declared.

### 2.6 `tools/security-gate.sh` — manifest and hook guardrails (Decision #8)

`tools/security-gate.sh` adds three fail-closed checks covering every role under `roles/*/`:
1. **`lib/roles.py check`:** Validates every role manifest, cross-field invariant, `pinned_date` format, and doc/runbook anchor.
2. **`shellcheck` on hooks and tests:** Runs `shellcheck` on every `roles/*/hooks/*.sh` and `roles/*/tests/*.sh` (missing `shellcheck` is a `FAIL`, matching `security-gate.sh`'s no-skip rule).
3. **No unpinned downloads in hooks:** Scans `roles/*/hooks/*.sh` and fails on any `curl`, `wget`, or `pip`/`pip3 install` invocation that lacks explicit pin verification (`sha256sum -c` for `curl`/`wget`, or `--require-hashes` + `--no-deps` for `pip install`).

---

## 3. Skeleton directory: `roles/_template/`

Per-role templates live inside `roles/<role>/templates/` (including optional host-side viewer templates under `roles/<role>/templates/host/`); shared templates (`templates/host/`, `templates/common/`, `templates/_parts/`, `templates/updates/`) remain in `templates/` (Decision #2).

```text
roles/_template/
├── manifest.toml                              # Declarative role contract (safe defaults + TODOs)
├── templates/
│   ├── etc/
│   │   ├── systemd/system/@@{role}.service    # Hardened systemd unit (sandbox.systemd_profile = "strict")
│   │   ├── apparmor.d/usr.local.bin.@@{role}  # Optional AppArmor profile (--apparmor)
│   │   └── rsyslog.d/40-@@{role}.conf         # Optional imfile / syslog drop-in (if file logging needed)
├── hooks/
│   └── configure.sh                           # Optional idempotent post-push hook (deleted if unused)
├── tests/
│   ├── passive.sh                             # Role-specific passive checks (mark/expect, fail on 0)
│   └── lab.sh                                 # Real-event lab test skeleton (no logger -t forgeries)
└── docs/
    ├── runbook.stub.md                        # ## <anchor> entries for docs/runbook.md
    ├── config-reference.stub.md               # [roles.<role>] / [<role>] docs for docs/config-reference.md
    └── cheatsheet.stub.md                     # Operator commands for docs/cheatsheet.md
```

### Key file details

- **`templates/etc/systemd/system/@@{role}.service`** — starts fully locked down so developers relax only what a role demonstrably needs:
  ```ini
  [Unit]
  Description=@@{role_description}
  After=network-online.target
  Wants=network-online.target

  [Service]
  Type=simple
  User=@@{role}
  Group=@@{role}
  ExecStart=/usr/local/bin/@@{role} --config /etc/@@{role}/config.toml
  Restart=on-failure
  RestartSec=5
  SyslogIdentifier=@@{role}
  UMask=0027
  StateDirectory=@@{role}
  RuntimeDirectory=@@{role}
  NoNewPrivileges=yes
  ProtectSystem=strict
  ProtectHome=yes
  PrivateTmp=yes
  PrivateDevices=yes
  ProtectKernelTunables=yes
  ProtectKernelModules=yes
  ProtectKernelLogs=yes
  ProtectControlGroups=yes
  ProtectClock=yes
  ProtectHostname=yes
  RestrictNamespaces=yes
  RestrictRealtime=yes
  RestrictSUIDSGID=yes
  LockPersonality=yes
  MemoryDenyWriteExecute=yes
  CapabilityBoundingSet=
  AmbientCapabilities=
  RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
  SystemCallArchitectures=native
  SystemCallFilter=@system-service
  SystemCallErrorNumber=EPERM

  [Install]
  WantedBy=multi-user.target
  ```
- **`templates/etc/apparmor.d/usr.local.bin.@@{role}`** (named after the binary, as Debian names its profiles; addendum 2 B3) — optional AppArmor profile (`--apparmor`) confining `/usr/local/bin/@@{role}` to read `/etc/@@{role}/**`, read/write `/var/lib/@@{role}/**` and `/run/@@{role}/**`, deny `/etc/shadow` and `/proc/sys/**`, and permit only the required `network inet stream` / `unix` rules. No install-identifying name in it or in the unit (policy 9): the unit's `Description=` is the role name.
- **`tests/lab.sh`** — follows the `lab/test-container-updates.sh` / `tests/coverage/coverage.sh` pattern:
  - Restores lab snapshot (`10-selftest`), pushes tree, applies `07-roles` twice (asserting `0 changed` idempotency on the second run).
  - Uses `mark` and `expect N` (`N >= 1`) so an empty run or skipped block can never silently pass.
  - Triggers **real** daemon events (e.g. real TCP/HTTP/IRC traffic, real DB query over Unix socket, real blocked egress hitting `FWD-DROP:`) and verifies the full path (`source journal → logmon/<role>/<prog>.log → defcon --replay`), with a header rule forbidding `logger -t` forgeries except for explicit negative forgery-rejection tests.
  - Verifies positive controls (allowed path succeeds) alongside negative controls (blocked path fails and logs).
- **`docs/runbook.stub.md`**, **`config-reference.stub.md`**, **`cheatsheet.stub.md`** — ready-to-merge Markdown stubs pre-populated with the role's anchor names so `lib/roles.py check` confirms documentation parity before a PR can merge.

---

## 4. `tools/new-role NAME`

```text
usage: tools/new-role NAME [--public] [--db sqlite|postgresql|mariadb]
                           [--nesting podman|docker] [--apparmor] [--dry-run]
```

### Refusals (fail closed, exit 1 or 2, nothing created)

1. **Invalid `NAME`:** Must match `^[a-z][a-z0-9]{1,15}$` (lowercase ASCII letters and digits only, 2–16 chars—avoids `-`/`_` ambiguity in `VH_ROLES_<NAME>_*`, TOML bare keys, systemd units, and Incus container names).
2. **Existing role:** `roles/NAME/` already exists (never overwrites).
3. **Reserved names:** Refuses `host`, `common`, `all`, `default`, `admin`, `root`, `system`, `systemd`, `incus`, `backnet`, `honeynet`, `wireguard`, `uplink`, `defcon`, `backup`, `updates`, `disk`, `viewers`, `secrets`, `preflight`, `generated`, `_template`, `_parts`, and any already-registered role name (`www`, `ns`, `logmon`, `znc`, `honey`, `canary`).
4. **Invalid flag combinations:** Refuses `--nesting` with unknown runtime, `--db` with unknown engine, or `--dry-run` on invalid names.

### What it copies and fills in

1. Copies `roles/_template/` into `roles/NAME/` via a temp dir + atomic move (no half-created directory on error).
2. Renames template paths containing `@@{role}` to `NAME` and expands `@@{role}` / `@@{ROLE}` placeholders in `manifest.toml`, systemd unit, tests, and doc stubs.
3. Configures optional blocks based on CLI flags:
   - `--public`: populates `[network.ports.public]` and `roles.<name>.public_ip` in `config_schema`.
   - `--db sqlite`: sets `database.mode = "sqlite"`, `engine = "sqlite3"`, `path = "/var/lib/NAME/NAME.db"`, `dump_command`, and `[backup.db_dump]`.
   - `--db postgresql|mariadb`: sets `database.mode = "socket-server"`, engine, Unix socket path, `packages`, `dump_command`, and `[backup.db_dump]`.
   - `--nesting podman|docker`: sets `nesting.enabled = true`, `runtime`, `log_driver = "journald"`, `network_mode = "host"`, `limits`, and an example `@sha256:` image stub; switches `sandbox.systemd_profile = "nested-runtime"`.
   - `--apparmor`: keeps `templates/etc/apparmor.d/...` and sets `sandbox.apparmor_profile`; without `--apparmor`, deletes the AppArmor stub.
4. Runs `python3 -I lib/roles.py check NAME` and prints the remaining `TODO` checklist (pin artefact hashes, fill in ports/egress, merge `docs/*.stub.md` into `docs/runbook.md` / `docs/config-reference.md` / `docs/cheatsheet.md`, add `defcon` rules if needed, run `lab/test-NAME.sh`).

---

## 5. Worked examples

### 5.1 New role: `roles/ircbot/manifest.toml`

An IRC bot with a URL title fetcher (strict outbound HTTP/HTTPS with private-address guard), an embedded SQLite database, a pinned Go/Rust binary, a sealed credentials file, and an AppArmor profile:

```toml
schema_version = 1
name        = "ircbot"
description = "IRC channel bot with SQLite state and restricted URL title fetcher"
kind        = "service"
required    = false
phase       = "07-roles"
after       = ["znc"]

[container]
image        = ""                           # inherits [incus].image (images:debian/13)
packages     = ["ca-certificates", "sqlite3"]
verify_units = ["ircbot.service"]
mask_units   = []

[container.limits]
memory    = "256MiB"
cpu       = "1"
processes = 128

[network]
bridges = [
  { role = "backnet", device = "eth0", ip_key = "backnet_ip" },
]

[network.ports]
listen    = []                              # outbound-only client; no listening sockets
public    = []                              # no public_ip, no DNAT
wireguard = []
backnet   = []

[network.egress]
mode             = "restricted"
deny_private     = true                     # blocks RFC1918, 100.64/10, 169.254/16, backnet, honeynet, wg0, uplink
allow_dns_host   = true
log_prefix       = "FWD-DROP: "
input_log_prefix = "FWD-DROP: "

# URL fetcher: public HTTP/HTTPS only (after deny_private drops all internal/link-local ranges)
[[network.egress.allow]]
proto = "tcp"
ports = [80, 443]
dest  = "internet"
note  = "URL title fetcher and Debian security apt updates"

# IRC upstream: either local ZNC on the backnet or configured external TLS IRC servers
[[network.egress.allow]]
proto = "tcp"
ports = [6697]
dest  = "config:ircbot.upstream_hosts"      # IP/CIDR list or "role:znc"
note  = "IRC TLS connection to ZNC or external IRC server"

[[accounts]]
name    = "ircbot"
system  = true
uid_min = 100
uid_max = 999
home    = "/var/lib/ircbot"
shell   = "/usr/sbin/nologin"

[logging]
forward   = true
heartbeat = true

[[logging.programs]]
name            = "ircbot"
facility        = "daemon"
forward_by_name = true                      # daemon is not in [logging.forward].facilities
disposition     = "handled"
rule_ids        = ["ircbot-ssrf-blocked", "ircbot-auth-fail"]

[[defcon_rules]]
id             = "ircbot-ssrf-blocked"
levels         = [2]
program        = "ircbot"
runbook_anchor = "ircbot-ssrf-blocked"
summary        = "URL fetcher refused a private/link-local/loopback target (SSRF probe in channel)"

[[defcon_rules]]
id             = "ircbot-auth-fail"
levels         = [3]
program        = "ircbot"
runbook_anchor = "ircbot-auth-fail"
summary        = "Repeated SASL/NickServ authentication failures on upstream IRC server"

[database]
mode         = "sqlite"
engine       = "sqlite3"
path         = "/var/lib/ircbot/bot.db"
dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]

[nesting]
enabled = false

[[artefacts]]
name            = "ircbot"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot"
host_source_key = "ircbot.binary_file"
pinned_date     = "2026-12-04"
[artefacts.sha256]
x86_64  = "config:ircbot.binary_sha256"     # pinned in config.toml, same pattern as defcon
aarch64 = "config:ircbot.binary_sha256"

[[secrets]]
name       = "ircbot_auth"
config_key = "secrets.ircbot_auth_file"     # 0600 root file on host (SASL/ZNC password)
dest_path  = "/etc/ircbot/auth.toml"         # 0600 ircbot:ircbot (the defaults, policy 7)
format     = "toml"
required   = true

[backup]
enabled = true
paths   = [
  { path = "/etc/ircbot/config.toml", mode = "plain", optional = false },
]
[backup.db_dump]
filename = "bot.db"
mode     = "sealed"                         # channel logs/state sealed to age recipients

[updates]
apt_strategy    = "auto"
non_apt_routine = "verify-pin"              # vh-ct-update verifies binary sha256 still matches pin

[sandbox]
systemd_profile  = "strict"
apparmor_profile = "roles/ircbot/templates/etc/apparmor.d/usr.local.bin.ircbot"

[config_schema]
section = "ircbot"
[config_schema.role_keys]
backnet_ip = { type = "ipv4", required = true }
[config_schema.keys]
binary_file    = { type = "str", required = true }
binary_sha256  = { type = "str", required = true }
nick           = { type = "str", required = true, neutral_visible = true }
channels       = { type = "list[str]", required = true }
upstream_hosts = { type = "list[str]", required = true }

[selftest]
passive_script = "roles/ircbot/tests/passive.sh"
lab_test       = "roles/ircbot/tests/lab.sh"
min_checks     = 6

[docs]
runbook_anchors    = ["ircbot-ssrf-blocked", "ircbot-auth-fail"]
config_ref_section = "ircbot"
cheatsheet_section = "ircbot"
```

**Three-layer private-address guard for `ircbot` (Decision #6):** (1) `backnet`'s `dnsmasq` runs `stop-dns-rebind` (with `rebind-domain-ok=/@@{domain}/`), (2) `ircbot-fetch` checks every resolved IP and every redirect hop before connecting and logs `ircbot-fetch-refused`, and (3) host `nftables` `inet edge forward` drops any bypass attempt with `deny_private = true` (see `docs/design/ircbot.md` for the full two-process design):

```nft
    # role ircbot: restricted egress with private-address guard
    ip saddr $IRCBOT ip daddr @private_and_internal limit rate 10/second log prefix "FWD-DROP: " level info
    ip saddr $IRCBOT ip daddr @private_and_internal drop
    ip saddr $IRCBOT oifname $PUBIF meta nfproto ipv4 tcp dport { 80, 443 } accept
    ip saddr $IRCBOT oifname $PUBIF meta nfproto ipv4 ip daddr @ircbot_upstreams tcp dport 6697 accept
    ip saddr $IRCBOT limit rate 10/second log prefix "FWD-DROP: " level info
    ip saddr $IRCBOT drop
```

*(Where `@private_and_internal` contains `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, and `[uplink].block`; IPv6 egress from `$IRCBOT` is already blocked by `meta nfproto ipv4`.)*

---

### 5.2 Existing role re-expressed: `roles/ns/manifest.toml`

Re-expressing `ns` (BIND 9 hidden primary) proves the schema handles public DNAT with a source-IP ACL set, SNAT for NOTIFYs, Debian package accounts, `local5` syslog, plain zone backups, and a custom `configure.sh` hook without changing a single rendered byte:

```toml
schema_version = 1
name        = "ns"
description = "BIND 9 hidden primary authoritative DNS server"
kind        = "service"
required    = false
phase       = "07-roles"
after       = []

[container]
image        = ""                           # inherits [incus].image
packages     = ["bind9", "bind9-utils"]
verify_units = ["named.service"]
mask_units   = []

[network]
bridges = [
  { role = "backnet", device = "eth0", ip_key = "backnet_ip" },
]

[[network.ports.listen]]
proto = "tcp"
port  = 53
bind  = "backnet"

[[network.ports.listen]]
proto = "udp"
port  = 53
bind  = "backnet"

# Public DNAT + Incus forward: port 53 admitted ONLY from [dns] transfer_from + notify_to,
# and NOTIFYs SNAT to [roles.ns].public_ip (ip edge_nat) as Hurricane Electric expects.
[[network.ports.public]]
proto  = "tcp"
port   = 53
source = "config:dns.secondaries"
snat   = true

[[network.ports.public]]
proto  = "udp"
port   = 53
source = "config:dns.secondaries"
snat   = true

[network.egress]
# "internet" preserves exact golden-diff parity with current backnet NAT; can tighten to
# "restricted" (53/tcp+udp to dns.notify_to + apt) in a separate approved firewall change.
mode             = "internet"
allow_dns_host   = true
log_prefix       = "FWD-DROP: "
input_log_prefix = "FWD-DROP: "

# No [[accounts]]: Debian's bind9 package creates `bind`, which expected-accounts.md
# intentionally leaves out of [[expected_accounts]].

[logging]
forward   = true
heartbeat = true

[[logging.programs]]
name            = "named"
facility        = "local5"                  # local5 already in [logging.forward].facilities
forward_by_name = false
disposition     = "handled"
rule_ids        = ["dns-refused-burst", "dns-axfr-denied", "dns-axfr-ok"]

[[defcon_rules]]
id             = "dns-refused-burst"
levels         = [3]
program        = "named"
runbook_anchor = "dns-refused-burst"
summary        = "Burst of refused/rate-limited queries reaching BIND"

[[defcon_rules]]
id             = "dns-axfr-denied"
levels         = [4]
program        = "named"
runbook_anchor = "dns-axfr-denied"
summary        = "Zone transfer refused for an unauthorised client"

[[defcon_rules]]
id             = "dns-axfr-ok"
levels         = [5]
program        = "named"
runbook_anchor = "dns-axfr-ok"
summary        = "Successful zone transfer to a secondary"

[database]
mode = "none"

[nesting]
enabled = false

[backup]
enabled = true
paths   = [
  { path = "/var/lib/bind/db.@@{domain}", mode = "plain", optional = false },
]

[updates]
apt_strategy    = "auto"
non_apt_routine = ""

[sandbox]
systemd_profile = "package-unit"            # Debian bind9 ships its own named.service

[[viewers]]
name       = "dnscheck"
template   = "roles/ns/templates/host/usr/local/bin/dnscheck"
arg_mode   = "none"
timer_unit = "dnscheck.timer"
summary    = "Compare primary SOA serial against published secondaries and named/port-53 health"

[config_schema]
section = "dns"
[config_schema.role_keys]
public_ip  = { type = "ipv4", required = true }
backnet_ip = { type = "ipv4", required = true }
[config_schema.keys]
ttl              = { type = "int", required = true }
soa_mname        = { type = "str", required = true }
soa_contact      = { type = "str", required = true }
ns_records       = { type = "list[str]", required = true }
transfer_from    = { type = "list[str]", required = true }
notify_to        = { type = "list[str]", required = true }
primary_ns_name  = { type = "str", required = true }
host_name        = { type = "str", required = false, default = "", neutral_visible = true }
recursion        = { type = "bool", required = true }
hide_version     = { type = "bool", required = true }
listen_ipv6      = { type = "bool", required = true }
rate_limit_rps   = { type = "int", required = true }
log_queries      = { type = "bool", required = true }
syslog_facility  = { type = "str", required = true }

[selftest]
passive_script = "roles/ns/tests/passive.sh"   # verifies SOA serial matches installed db.<domain>
lab_test       = "lab/test-07-roles.sh"
min_checks     = 2

[docs]
runbook_anchors    = ["dns-refused-burst", "dns-axfr-denied", "dns-axfr-ok"]
config_ref_section = "rolesns-and-dns"
cheatsheet_section = "dns"
```

Custom logic that stays in `roles/ns/hooks/configure.sh` (rather than cluttering the manifest): serial preservation (`ns_zone()`), `named-checkconf` / `named-checkzone` rollback guard, `rndc reconfig` / `rndc reload`, and the 10-second `dig` SOA convergence wait.

---

## 6. Migration plan (zero golden-diff regressions)

`tools/golden-diff.py` compares rendered files for `private.toml` against the production snapshot (`ACCEPTED` + `RENDER_ONLY`). Every migration step below must keep `python3 -I tools/golden-diff.py private.toml <snapdir>` and `python3 -I tools/test-render-variants.py` at **exit 0 with zero new diffs**:

| Step | Scope | What it proves | Golden-diff guard |
|---|---|---|---|
| **0. Framework** | Add `lib/roles.py`, `roles/_template/`, `tools/new-role`, `tests/passive/65-roles.sh`, `defcon 0.8.0` (`role:program` `ignore_programs`, `logmon`-scoped `own()`, `pin-stale` rule), `backnet` `stop-dns-rebind`, `vh-ct-update` + `vh-digest` pin-age tracking, and `lib/roles.py check` + hook `shellcheck`/pin-guard in `tools/security-gate.sh`. Keep all 6 existing roles hard-coded. | Schema validation, scaffolder, guardrails, and new-role creation work end-to-end without touching production renders. | Byte-for-byte identical (`0` changed files) for existing roles; new checks green. |
| **1. `znc`** | Add `roles/znc/{manifest.toml,templates/,hooks/configure.sh}`. Move `znc` account, WireGuard port `6697`, `forward_by_name`, sealed backup, and `adminlog` hook into the manifest/hook. | Proves single-bridge service, `[[accounts]]` → `expected_accounts`, WireGuard forward, `forward_by_name`, secret push, and `hooks/configure.sh`. | `golden-diff.py` 0 new diffs; `19c-znc` green. |
| **2. `ns`** | Add `roles/ns/{manifest.toml,templates/,hooks/configure.sh,tests/passive.sh}`. | Proves public DNAT + `@dns_secondaries` source set, SNAT (`ip edge_nat`), `local5` program, plain backup, and `rndc` hook. | `golden-diff.py` 0 new diffs; `60-services` + `19b-axfr` green. |
| **3. `www`** | Add `roles/www/{manifest.toml,templates/,hooks/configure.sh,tests/passive.sh}`. | Proves multi-port TCP/UDP public forwards, `ping_limit_per_sec`, `imfile` (`40-caddy.conf`), mixed plain+sealed backup (`web_root` + `site-meta.tsv` + Caddy data), and `updates.post_verify` (`caddy version 2.6.*`). | `golden-diff.py` 0 new diffs; `19a-*` + `19-symlink-www` green. |
| **4. `canary`** | Add `roles/canary/{manifest.toml,templates/,hooks/{configure,refresh}.sh}`. | Proves `required = true`, `kind = "decoy"`, `egress.mode = "none"`, `CANARY-OUT:`, `ports.backnet`, `container.limits`, `neutral_allow_words`, `venv-constraints` artefact, and `manual-refresh`. | `golden-diff.py` 0 new diffs; `12-canary-*` + `5d-canary-out` green. |
| **5. `honey`** | Add `roles/honey/{manifest.toml,templates/,hooks/configure.sh}` (already has `roles/honey/constraints.txt`). | Proves `honeynet` bridge binding, `logging.quarantine = true`, `HONEY-IN:`/`HONEY-OUT:`, dynamic public ports from `[honey.services]`, `rebuild-only` updates, and provision/live bridge swap hook. | `golden-diff.py` 0 new diffs; `16-honey-dns` + `F1` + `T1` green. |
| **6. `logmon`** | Add `roles/logmon/{manifest.toml,templates/}` (`phase = "06-logmon"`, `updates.order = "last"`). | Proves bootstrap receiver (`forward = false`, `heartbeat = false`), `defcon` pinned binary artefact, `defcon` + `spool` accounts, `logmon` ordered last in `vh-ct-update`. | `golden-diff.py` 0 new diffs; `1b-logmon*` + `50-defcon` green. |
| **7. Cleanup** | Remove legacy hard-coded role branches from `lib/config.py`, `lib/render.py`, `phases/07-roles.sh`, `vh-backup-export`, `vh-ct-update`, and empty `templates/<role>/` dirs; wire `tools/new-config` to discover role schemas dynamically. | All roles are self-contained modules under `roles/<role>/`. | `golden-diff.py` 0 new diffs; full lab `test-install` + `test-coverage` + `redteam` + `security-gate` green. |

**Template path compatibility during migration:** `lib/render.py` records `roles/<r>/templates/...` in `MANIFEST.tsv` but writes rendered outputs to the exact same `OUTDIR/<role>/<install path>`, so `tools/golden-diff.py` (which compares `OUTDIR/<target>/<path>` against the snapshot) sees zero path churn.

---

## 7. Open questions *(answered in §8)*

1. **Restricted egress vs. nightly `apt` security updates:** When a new role uses `egress.mode = "restricted"` and does *not* allow TCP `80`/`443` to `internet` (e.g. an internal-only or IRC-only role), how should `12-updates` upgrade its Debian packages? Options: (a) require `[updates].apt_proxy` (already supported by `12-updates`) and fail `lib/config.py check` if `apt_strategy = "auto"` without `80`/`443` or `apt_proxy`; or (b) default non-HTTP restricted roles to `apt_strategy = "manual-refresh"`.
2. **Template directory ownership (`roles/<r>/templates/` vs. `templates/<r>/`):** Keeping per-role templates inside `roles/<r>/templates/` vs. keeping all templates under `templates/`.
3. **Multi-container roles (`[[containers]]` vs. sibling roles):** One `roles/<role>/manifest.toml` with `[[containers]]` vs. separate sibling role manifests.
4. **Host-side viewers in the manifest:** Whether `manifest.toml` should declare optional host-side viewer scripts for `09-viewers` / `vh-view`.
5. **Host-scoped `ignore_programs` in `defcon` (`SR-33`):** Whether `defcon` should add `role:program` scoping and `lib/render.py` emit role-scoped ignores.
6. **DNS rebinding defense in depth for URL-fetching roles (`ircbot`):** Whether `backnet`'s `dnsmasq` should also set `stop-dns-rebind` (with `rebind-domain-ok` for `[site].domain`).
7. **Non-`apt` update staleness alerts (pinned binaries & OCI digests):** Whether `vh-ct-update` / `vh-digest` should report and alert on `pinned_date` age.
8. **Hook script guardrails:** Whether `tools/security-gate.sh` should run `shellcheck` on role hooks/tests and forbid unpinned `curl`/`wget`/`pip install` in hooks.

---

## 8. Decisions (2026-12-04)

Operator rulings answering §7.1–§7.8 (folded into §1–§6 above):

1. **Restricted egress vs. `apt` security updates → (a) fail closed.** `lib/config.py check` refuses any enabled role with `network.egress.mode = "restricted"` and `updates.apt_strategy = "auto"` that does not allow TCP `80`/`443` to `"internet"`, unless `[updates].apt_proxy` is set or the role switches to `updates.apt_strategy = "manual-refresh"` (or `"rebuild-only"`). *(Updated: §1.10, §2.2.)*
2. **Template directory ownership → per-role in `roles/<r>/templates/`, shared in `templates/`.** Each role owns its templates under `roles/<r>/templates/` (including optional host-side viewers under `roles/<r>/templates/host/`); shared templates (`templates/host/`, `templates/common/`, `templates/_parts/`, `templates/updates/`) stay in `templates/`. Legacy `templates/<r>/` paths remain as fallback only during migration Steps 1–6. *(Updated: §2.3, §3.)*
3. **Multi-container roles → single manifest with `[[containers]]`.** One `roles/<r>/manifest.toml` defines `[[containers]]` (`>= 2` entries, mutually exclusive with `[container]`) and declares any `private:<label>` bridge in `[network].private_bridges`; when `[[containers]]` is omitted, the role is a single container described by `[container]`. *(Updated: §1.2, §1.3, §2.2–§2.4.)*
4. **Host-side viewers in the manifest → yes (`[[viewers]]`).** Roles may declare optional host-side viewer scripts in `[[viewers]]` with a fixed fail-closed `arg_mode` enum (`none` | `lines` | `lines-wide` | `count`) and optional `timer_unit`. `lib/render.py` generates `vh-view` and `/etc/sudoers.d/viewers` from enabled roles' manifests, and `09-viewers` installs the scripts and timers automatically. *(Updated: §1.10, §2.3, §2.4, §5.2.)*
5. **Role-scoped `ignore_programs` (`role:program`) → yes, aligned with `origin/v0.1`.** Checked `origin/v0.1` (`7f073ce`, `defcon 0.7.0`): `components/defcon/src/config.rs` (`ignore_programs: Vec<String>`) and `rules.rs:905` still match bare program names globally (8 defaults in `lib/render.py:106`: `runuser`, `systemd-logind`, `(systemd)`, `(sd-pam)`, `unix_chkpwd`, `honey-untrusted`, `CRON`, `polkitd`), and `rules::own()` (`rules.rs:66`) still matches `prog == "defcon"` from any host — `SR-33` is not yet implemented on `origin/v0.1`. Therefore `defcon 0.8.0` will add `"role:program"` matching in `ignore_programs` (keeping bare `"program"` entries valid for host-wide OS chatter) and scope `own()` to `host == "logmon"`, and `lib/render.py` will emit `"<role>:<program>"` for every manifest `logging.programs` entry with `disposition = "ignored"` (e.g. `"honey:honey-untrusted"`, `"canary:polkitd"`). *(Updated: §1.5, §2.3, §2.5, §6.)*
6. **DNS rebinding defense in depth → all three layers.** `05-incus` sets `raw.dnsmasq` on `backnet` with `stop-dns-rebind` and `rebind-domain-ok=/@@{domain}/`, **plus** URL-fetching applications enforce post-resolution private-IP checks on initial lookup and every redirect hop, **plus** host `nftables` enforces `deny_private = true` drops before any `egress.allow` accept. *(Updated: §1.3, §2.4, §5.1.)*
7. **Pin age tracking and staleness alerts → digest line + DEFCON 3 at > 180 days.** `pinned_date` (`YYYY-MM-DD`) is required on every `[[artefacts]]` and `[[nesting.images]]` entry. `vh-ct-update` computes pin age on the host clock against `[updates].pin_stale_days` (default `180`, `0` disables), logs `PIN-STALE` on `vh-updates` (matched by `defcon` rule `pin-stale`, DEFCON 3, anchor `docs/runbook.md#pin-stale`), and writes pin ages into `updates.json` so `vh-digest` displays a line per pin with its age. *(Updated: §1.7, §1.8, §2.2–§2.4, §6.)*
8. **Hook script guardrails in `tools/security-gate.sh` → yes.** `security-gate.sh` runs `lib/roles.py check`, runs `shellcheck` on every `roles/*/hooks/*.sh` and `roles/*/tests/*.sh`, and fails on any `curl`, `wget`, or `pip install` in hooks that lacks explicit pin verification (`sha256sum -c` / `--require-hashes --no-deps`). *(Updated: §2.6, §6.)*
