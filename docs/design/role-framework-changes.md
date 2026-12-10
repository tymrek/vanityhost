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
| 2026-12-10 | 7da220e | `[[defcon_rules]].samples` is **required**: at least one verbatim line as logmon stores it (`<time> <host> <program>: <message>`). `tools/role-rule-samples.py` replays each one alone through the real defcon (`--replay`, a defcon.toml rendered from config.example.toml) and requires the rule at one of its levels; a positive control runs first. Part of `tools/security-gate.sh`. The skeleton's TODO sample never raises a rule, so it fails until replaced. |
| 2026-12-10 | 7da220e | `network.egress.reason` (new field). `mode = "internet"` needs a reason (10+ characters) and can't set `deny_private = false`; `deny_private` now defaults to true for `internet` as well as `restricted`. `restricted` (the default) still needs a non-empty `allow` list. |
| 2026-12-10 | 7da220e | `network.private_bridges[].nat = true` is refused (a role's private bridge never NATs). |
| 2026-12-10 | 7da220e | `backup.enabled = false` is refused except for decoys; an enabled backup with no `paths`, no `db_dump` and no `[[secrets]]` is refused. |
| 2026-12-10 | 7da220e | 65-roles always checks every running container (migrated or not, decoys honey and canary excepted) for a database port beyond loopback: 5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042. |
| 2026-12-10 | 7da220e | `lib/roles.py`: `anchors()`, `docs_anchors()` and `discover()` read the docs of the tree they are given (`root`), not always the repo's. |
| 2026-12-10 | (this commit) | **`network.egress.mode` defaults to `"none"`** (was `"restricted"`). `roles/_template/manifest.toml` ships `mode = "none"` with no `[[network.egress.allow]]` (the 80/443 internet allow is gone), so a role made by `tools/new-role` starts with no egress. A role that needs some declares `mode = "restricted"` and one allow per destination; `restricted` with no allow is still refused. |
| 2026-12-10 | (this commit) | **Decision #1 revised: Debian security updates never depend on a role's own egress.** The rule "`apt_strategy = "auto"` needs egress" is gone. Which strategy needs what: `auto`: 12-updates (`vh-ct-update`) runs apt in the container through the cluster's update path, `[updates].apt_proxy` or the backnet's NAT (`lib/config.py check` already FAILs `[updates].enabled` with neither), no role egress; `manual-refresh`: the operator runs it through the same path, no role egress; `rebuild-only`: nothing is fetched in place. New field **`updates.self_fetch`** (bool, default false): the role's own processes download updates (pip, `podman auto-update`, an image pull inside the container); only then must `network.egress` not be `"none"`. Decoys: `apt_strategy = "auto"` and `self_fetch` are refused. `tools/new-role --nesting` notes that pulling images inside the container needs `self_fetch` and an allow for the registry. Lab test: `lab/test-role-updates.sh`. |

## Not built yet (design)

- Rendering and installing a migrated role (migration steps 1–7: znc, ns, www, canary, honey,
  logmon, cleanup). Until then the manifests are checked but nothing consumes them.
- Private per-role bridges for multi-container roles: Incus bridge with `bridge isolate`
  on every port (SR-27), `ipv4.nat=false`/`ipv6.nat=false`, no DHCP route out, and a
  `bridge`-family nftables table filtering same-bridge traffic to the declared
  `network.ports.backnet`-style pairs. WireGuard only for traffic that leaves the host.
- Egress rendering from `network.egress` (the `inet` forward chain per container).

## Open interface questions (for the two-container ircbot)

The framework can't render a two-container role yet (STATUS says when it can). Questions
found so far, against `docs/design/ircbot.md` §1 and the 2026-12-10 policies:

1. **Internet egress for ircbot-fetch vs. "no NAT on a private bridge".** ircbot.md §1.1 gives
   `private:ircbot` `nat=true` so ircbot-fetch (no backnet NIC by design) reaches the internet
   through it. The policy (and `lib/roles.py` since 7da220e) refuses NAT on a role's private
   bridge. Options: (a) a second, per-container egress bridge (`egress:ircbot`, NAT, one port
   only, `bridge isolate`, the fetcher's only route out) and `private:ircbot` stays non-NAT for
   ircbot ↔ ircbot-fetch; (b) the host NATs the fetcher's address explicitly in the `inet`
   table (a per-address masquerade rule instead of a bridge-wide `ipv4.nat`); (c) an operator
   exception for this one bridge. Recommendation: (b): one rule, rendered from
   `network.egress.mode = "internet"` on that container, keeps "the bridge never NATs" true
   and puts the NAT next to the BOT-OUT rules that already filter that address.
2. **Per-container egress.** `network.egress` is per role today; ircbot needs `none` for
   `ircbot` and `internet` (80/443, `deny_private`) for `ircbot-fetch`. Proposal:
   `[[containers]].egress`, overriding the role's.
3. **Primary container naming.** ircbot.md §2 wants `suffix = ""` for the primary
   (`ircbot`, `ircbot-fetch`); `lib/roles.py` requires a suffix on every `[[containers]]`
   entry. Proposal: allow at most one empty suffix.
4. **Where the `bridge`-family rules for a private bridge come from.** ircbot.md §1.3 writes
   them by hand. Proposal: `network.private_bridges[].allow = [{from, to, proto, port}]`,
   rendered into the `bridge` table (arp, established, the pairs, drop + log); everything
   else is dropped and logged under the role's `log_prefix`.
5. **DNS for the fetcher.** ircbot.md uses the private bridge's `.1:53` (dnsmasq on a
   `private:` bridge). With no NAT and `stop-dns-rebind`, the private bridge needs its own
   dnsmasq settings: same `raw.dnsmasq` as the backnet? Proposal: yes, rendered for every
   private bridge that has a container with egress.
6. **Logging from a container without a backnet NIC.** ircbot-fetch logs to logmon:514
   through the host's forward chain (ircbot.md §1.3, rule 1). That is routed traffic, so
   logmon sees the fetcher's private address: defcon's source-IP naming needs the private
   address → `ircbot-fetch` mapping (render it into defcon.toml `[containers]`).
