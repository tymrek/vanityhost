# Role framework changes

What changed in the role framework (`lib/roles.py`, `roles/_template/`, `tools/new-role`,
`tests/passive/65-roles.sh`, the security gate) relative to `docs/design/role-template.md`,
one line per change: date, commit, what changed. neon reconciles
`docs/role-developer-guide.md` from this file; the design doc keeps the original reasoning.

## Changes

| Date | Commit | Change |
|---|---|---|
| 2026-12-10 | fcfb9b0 | Step 0: `lib/roles.py` (`check [NAME…]`, `json OUT`, `list`), `roles/_template/`, `tools/new-role NAME [--public] [--db sqlite\|postgresql\|mariadb] [--nesting podman\|docker] [--apparmor] [--dry-run]`, `tests/passive/65-roles.sh`, render writes `roles-check.json`, gate role checks. The six existing roles stay hard-coded; `discover()` skips a directory without `manifest.toml`. |
| 2026-12-10 | fcfb9b0 | `[updates].pin_stale_days` (default 180) in the config; `vh-ct-update --pins-only`; `PIN-STALE`/`PIN-OK` lines; defcon rules `pin-stale` (3), `pin-ok` (5), `bot-egress` (2, kernel `BOT-OUT:`). |
| 2026-12-10 | (this commit) | `[[defcon_rules]].samples` is **required**: at least one verbatim line as logmon stores it (`<time> <host> <program>: <message>`). `tools/role-rule-samples.py` replays each one alone through the real defcon (`--replay`, a defcon.toml rendered from config.example.toml) and requires the rule at one of its levels; a positive control runs first. Part of `tools/security-gate.sh`. The skeleton's TODO sample never raises a rule, so it fails until replaced. |
| 2026-12-10 | (this commit) | `network.egress.reason` (new field). `mode = "internet"` needs a reason (10+ characters) and can't set `deny_private = false`; `deny_private` now defaults to true for `internet` as well as `restricted`. `restricted` (the default) still needs a non-empty `allow` list. |
| 2026-12-10 | (this commit) | `network.private_bridges[].nat = true` is refused (a role's private bridge never NATs). |
| 2026-12-10 | (this commit) | `backup.enabled = false` is refused except for decoys; an enabled backup with no `paths`, no `db_dump` and no `[[secrets]]` is refused. |
| 2026-12-10 | (this commit) | 65-roles always checks every running container (migrated or not, decoys honey and canary excepted) for a database port beyond loopback: 5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042. |
| 2026-12-10 | (this commit) | `lib/roles.py`: `anchors()`, `docs_anchors()` and `discover()` read the docs of the tree they are given (`root`), not always the repo's. |

## Not built yet (design)

- Rendering and installing a migrated role (migration steps 1–7: znc, ns, www, canary, honey,
  logmon, cleanup). Until then the manifests are checked but nothing consumes them.
- Private per-role bridges for multi-container roles: Incus bridge with `bridge isolate`
  on every port (SR-27), `ipv4.nat=false`/`ipv6.nat=false`, no DHCP route out, and a
  `bridge`-family nftables table filtering same-bridge traffic to the declared
  `network.ports.backnet`-style pairs. WireGuard only for traffic that leaves the host.
- Egress rendering from `network.egress` (the `inet` forward chain per container).

## Open interface questions (for the two-container ircbot)

Written when the framework can express a two-container role; see docs/STATUS.md.
