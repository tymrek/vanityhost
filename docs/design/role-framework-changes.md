# Role framework changes

What changed in the role framework (`lib/roles.py`, `roles/_template/`, `tools/new-role`,
`tests/passive/65-roles.sh`, the security gate) relative to `docs/design/role-template.md`,
one line per change: date, commit, what changed. neon reconciles
`docs/role-developer-guide.md` from this file; the design doc keeps the original reasoning.

## Changes

| Date | Commit | Change |
|---|---|---|
| 2026-12-11 | (code/r16) | **Pair policy amended (operator, 2026-12-11).** Same-trust pairs stay topology-only; a pair that crosses a trust boundary (one side handles untrusted input or faces the internet) gets **mTLS on top of the topology**: a role-local CA, keys generated in and never leaving the containers, certificates issued and renewed from the host, the firewall's pair rule unchanged. First user: ircbot and ircbot-fetch (neon/ircbot-mtls). |
| 2026-12-11 | (code/r16) | **Anti-spoofing on every container NIC**: 07-roles (`ct_nic_filter`) sets `security.mac_filtering` and `ipv4_filtering` on every NIC of every container (`ipv6_filtering` needs `br_netfilter`, which would send bridged traffic through the `inet` chains: instead `bridge isolate`'s first rule drops all IPv6 between containers), core and manifest roles, private bridges included (honey and canary: off only while they provision on a dynamic address). 30-containers checks every NIC; `lab/test-antispoof.sh` forges frames. |
| 2026-12-11 | (code/r16) | **No resolver in manifest role containers**: systemd-resolved masked, a static `/etc/resolv.conf` (eth0's bridge dnsmasq with `allow_dns_host`, otherwise no nameserver); 65-roles `resolver`. |
| 2026-12-10 | fcfb9b0 | Step 0: `lib/roles.py` (`check [NAME…]`, `json OUT`, `list`), `roles/_template/`, `tools/new-role NAME [--public] [--db sqlite\|postgresql\|mariadb] [--nesting podman\|docker] [--apparmor] [--dry-run]`, `tests/passive/65-roles.sh`, render writes `roles-check.json`, gate role checks. The six existing roles stay hard-coded; `discover()` skips a directory without `manifest.toml`. |
| 2026-12-10 | fcfb9b0 | `[updates].pin_stale_days` (default 180) in the config; `vh-ct-update --pins-only`; `PIN-STALE`/`PIN-OK` lines; defcon rules `pin-stale` (3), `pin-ok` (5), `bot-egress` (2, kernel `BOT-OUT:`). |
| 2026-12-10 | 7da220e | `[[defcon_rules]].samples` is **required**: at least one verbatim line as logmon stores it (`<time> <host> <program>: <message>`). `tools/role-rule-samples.py` replays each one alone through the real defcon (`--replay`, a defcon.toml rendered from config.example.toml) and requires the rule at one of its levels; a positive control runs first. Part of `tools/security-gate.sh`. The skeleton's TODO sample never raises a rule, so it fails until replaced. |
| 2026-12-10 | 7da220e | `network.egress.reason` (new field). `mode = "internet"` needs a reason (10+ characters) and can't set `deny_private = false`; `deny_private` now defaults to true for `internet` as well as `restricted`. `restricted` (the default) still needs a non-empty `allow` list. |
| 2026-12-10 | 7da220e | `network.private_bridges[].nat = true` is refused (a role's private bridge never NATs). |
| 2026-12-10 | 7da220e | `backup.enabled = false` is refused except for decoys; an enabled backup with no `paths`, no `db_dump` and no `[[secrets]]` is refused. |
| 2026-12-10 | 7da220e | 65-roles always checks every running container (migrated or not, decoys honey and canary excepted) for a database port beyond loopback: 5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042. |
| 2026-12-10 | 7da220e | `lib/roles.py`: `anchors()`, `docs_anchors()` and `discover()` read the docs of the tree they are given (`root`), not always the repo's. |
| 2026-12-10 | 2a4038c | **`network.egress.mode` defaults to `"none"`** (was `"restricted"`). `roles/_template/manifest.toml` ships `mode = "none"` with no `[[network.egress.allow]]` (the 80/443 internet allow is gone), so a role made by `tools/new-role` starts with no egress. A role that needs some declares `mode = "restricted"` and one allow per destination; `restricted` with no allow is still refused. |
| 2026-12-10 | 2a4038c | **Decision #1 revised: Debian security updates never depend on a role's own egress.** The rule "`apt_strategy = "auto"` needs egress" is gone. Which strategy needs what: `auto`: 12-updates (`vh-ct-update`) runs apt in the container through the cluster's update path: `[updates].apt_proxy`, or (a backnet container) the host's per-address uplink SNAT for the backnet (2026-12-10, third list item 4: `[backnet].nat = false`; with `nat = true` Incus's bridge masquerade), no role egress; `manual-refresh`: the operator runs it through the same path, no role egress; `rebuild-only`: nothing is fetched in place. New field **`updates.self_fetch`** (bool, default false): the role's own processes download updates (pip, `podman auto-update`, an image pull inside the container); only then must `network.egress` not be `"none"`. Decoys: `apt_strategy = "auto"` and `self_fetch` are refused. `tools/new-role --nesting` notes that pulling images inside the container needs `self_fetch` and an allow for the registry. Lab test: `lab/test-role-updates.sh`. |
| 2026-12-10 | aba5f35 | **Addendum 2 B1.** 65-roles' database-port checks prove `ss` ran from inside the container (`sh -c 'ss -Hltn && echo END'`; the old `; echo END` ran on the host and was always there) and treat an empty listener list as a pass: a hardened container that listens on nothing (the ircbot main container; the lab fixture's `vcpair-spare`) is not a failure. `ss -Hlx` (database sockets) the same. |
| 2026-12-10 | aba5f35 | **Addendum 2 B2.** `tools/role-rule-samples.py` replays forged variants of every sample: the same line(s) from another container (`vcforger`), and, for a line the host sends, from the role's own container. A forgery that raises the rule at any level fails the gate: a role rule must be bound to its trusted sender (logmon names each line by its source address), not to text a container can write. A forgery control (a container's `vh-updates` PIN-STALE must not raise `pin-stale`) runs with the positive control. Samples may hold several lines (`"\n"`-joined, each in stored form): a burst rule's N lines in T are replayed together. |
| 2026-12-10 | aba5f35 | **defcon 0.8.0 (released, aba5f35, sha256 56caef32…1685): kernel lines only from the host.** FWD-DROP, BOT-OUT, CANARY-OUT, HONEY-OUT, TELESCOPE and the rest of the firewall's lines are accepted only from `host_name`; a container's `logger -t kernel …` is ignored (stderr), so a container can't raise `bot-egress` (DEFCON 2) or `canary-egress` under another's address. Found by B2's forgery replay. Not fixed (reported): `opencanary` lines are accepted from any sender (a forged one from `www` raises `honey-internal`, DEFCON 1), and `named` lines too (`dns-axfr-denied`). |
| 2026-12-10 | aba5f35 | **Addendum 2 B3 (policy 9).** `tools/new-role` writes `Description=<role>` (was `vanityhost role <role>`) and the AppArmor profile is `templates/etc/apparmor.d/usr.local.bin.<role>` (was `vanityhost.<role>`), named after the binary as Debian names its own. `tools/test-roles.py` checks a generated role's container templates name nothing of the install. |
| 2026-12-10 | aba5f35 | **Addendum 2 B4 (policy 7).** `[[secrets]]`: `mode` defaults to `0600` and `owner` to the container's service account (its first `[[accounts]]` entry), `group` to the owner's. Any other owner, group or mode needs a `reason` (10+ characters); a mode with any bit for others (`0604`, `0644`) is refused even with one; a container with secrets but no account and no owner is refused. |
| 2026-12-10 | aba5f35 | **Addendum 2 B5.** The refusal for `private_bridges[].nat = true` names the approved path: `network.egress.mode = "internet"` (with a reason) gets the container its own SNAT, on its address and the uplink only. Decision #1's "or the backnet's NAT": **not reworded; reported to the operator** (the backnet has Incus bridge NAT, see "Backnet NAT" below). |
| 2026-12-10 | aba5f35 | **Per-container schema (interface questions 2-4).** A `[[containers]]` role declares `network` (bridges, ports, egress), `accounts`, `groups`, `database`, `nesting`, `artefacts`, `secrets`, `updates` and `sandbox` in each `[[containers]]` entry; the role-level form of these is refused (only `network.private_bridges` stays role-level). At most one `suffix = ""` (the primary, named `<role>`); `"primary"` is reserved. Each container: `eth0` first, at least one bridge. Same-bridge pairs are `egress.allow` entries with `dest = "container:<suffix>"` (`container:primary` for the unsuffixed one) or `role:<name>`: both containers must share a bridge, and the pair is rendered into the `bridge` table. `ip_key`s are unique and declared in `config_schema.role_keys`; a private bridge's `cidr_key`/`host_ip_key` are `roles.<role>.<key>` declared there (new key type `cidr`). `roles-check.json` is schema 2 (`units`); 65-roles and the pins iterate the units. |
| 2026-12-10 | aba5f35 | **Install plan and config check.** `lib/mroles.py` joins the enabled manifest roles with the config: container names, NICs and addresses, private bridges, egress as concrete destinations, the apt proxy path, the firewall rules (below). `lib/config.py check` row `config.roles-manifest`: unknown/missing/mistyped keys, an address outside its bridge or used twice, a private bridge overlapping the backnet, honeynet, WireGuard or another role's, a taken container name, and a container with `apt_strategy` `auto`/`manual-refresh`, egress other than `"internet"` and no `[updates].apt_proxy`. Render writes `roles-install.json` and adds the role's containers to srchost.json (every NIC), defcon.toml (`expect_hosts`, `[containers]` CIDRs, `bridges`, `ignore_programs` as `<container>:<program>`, expected accounts), 50-forward.conf (`forward_by_name` programs), ct-update.json and disk.json. Templates: `roles/<r>/templates/<path>`, with `[[containers]]` `roles/<r>/templates/<suffix\|primary>/<path>`; a role key is `@@{<key>}` and may not shadow a global template name. No manifest role enabled: the render is byte-identical (golden diff unchanged). |
| 2026-12-10 | aba5f35 | **Private bridges.** 05-incus creates each as `vhp<label>` at `host_ip/<prefix>`, `ipv4.nat=false`, `ipv6.address=none`, `raw.dnsmasq=stop-dns-rebind`. Host input: DHCP; DNS only for a container with `allow_dns_host`; the apt proxy for an apt-managed container; everything else logged (the role's `input_log_prefix`) and dropped. `bridge isolate`: per private bridge, ARP, replies, the declared pairs, broadcast/multicast dropped, then log (the role's `log_prefix`) and drop. A container without a backnet NIC reaches logmon:514 routed (one forward accept); logmon names it by its private address. |
| 2026-12-10 | aba5f35 | **Egress rendering.** Per NIC, every rule matching the bridge (`iifname`) and the address together, before the backnet's general accept: explicit destinations; then with `deny_private`, RFC 1918, CGNAT, loopback, link-local, multicast, 0/8 and `[uplink].block` logged and dropped; then the internet accepts (`oifname $PUBIF`, IPv4); then log and drop. **SNAT (item 0):** each internet-egress NIC gets `iifname <bridge> ip saddr <addr> oifname $PUBIF snat to [uplink].host_ip` in `ip edge_nat` (srcnat − 1, before Incus's own rules), on every bridge including the backnet, so a role's way out never depends on the backnet's bridge NAT. Nothing it sends to logmon or another bridge is translated. |
| 2026-12-10 | aba5f35 | **Installed trees.** An install carries lib, phases, templates, roles and tests, not docs/ or lab/. `lib/roles.py` checked every manifest's doc anchors and `selftest.lab_test` there too, so render refused every enabled manifest role on a real host (found by the first lab run). On a tree without docs/, the docs anchors and a `lab/` test are not checked (the repo's gate and test-roles check them); `selftest` paths are now checked in the tree being validated (they were always checked against the repo). |
| 2026-12-10 | aba5f35 | **65-roles, found by the first two-container lab run.** Its plan used tab-separated fields, which `read` collapses: an empty suffix vanished and the checks ran against `vcpair-0`. It now uses `\x1f` and the container's installed name (render adds `ct` to each unit in roles-check.json, from `[roles.<n>].name`). Its loop fed `incus exec` the plan on stdin (a swallowed row was simply never checked) and counted the rows it reached: the loop reads fd 3 and the expected count is the plan's length. |
| 2026-12-10 | aba5f35 | **`ct_state NAME`** (phases/ct.sh) replaces `incus list NAME -f csv -c s` in ct_ensure, 07-roles and 08-defcon: `incus list` matches every instance whose name starts with NAME, so `vcpair` returned three states and a re-run tried to start a running container. |
| 2026-12-10 | aba5f35 | **`NoNewPrivileges` in containers.** The container image's lxc systemd generator writes `/run/systemd/system/service.d/zzz-lxc-service.conf` at every boot: `NoNewPrivileges=no` (and `ProtectControlGroups=no`, `ProtectKernelTunables=no`, `ProcSubset=all`, `PrivateNetwork=no`) for **every** service, overriding the unit's own setting; the lab's running process had `NoNewPrivs: 0`. Found by 65-roles' sandbox check. For a manifest role's `strict` unit render adds `/etc/systemd/system/<unit>.d/zzzz-sandbox.conf` (`NoNewPrivileges=yes`, sorting after the generator's); 65-roles checks the running process's `NoNewPrivs`, not only systemd's view. **Built-in roles: reported, not changed** (production's `defcon.service` and `znc.service` set it and run on the same image). |
| 2026-12-10 | aba5f35 | **07-roles driver** for manifest roles, from `roles-install.json`: the container from its image (`eth0` via `ct_ensure`); further NICs with a networkd file first (DHCP for the address and the bridge route, never a second default route or resolver); Incus limits; `security.nesting`; the apt drop-in (with the proxy) before any package; the common files and baseline; apt timers masked; packages; system accounts; secrets (never printed; owner/group/mode as resolved); pinned artefacts (sha256 checked on the host); every rendered file of the container; `mask_units`; `verify_units` enabled and checked running; `hooks/configure.sh` if present. |
| 2026-12-10 | 0d60f98 | **defcon 0.8.1: trusted program names bound to their senders** (operator, third list item 1). `opencanary` only from honey/canary, `named` only from ns, `caddy-access` only from www, `znc` only from znc, the host's programs (kernel, vh-*, audispd, dnscheck) only from `host_name`; from any other sender a line raises nothing under those rules, only `unknown-log-program` ("a forged line?"). render writes `[program_sources]` from the config's container names (an off role: `[]`). `tools/role-rule-samples.py` adds service controls: real opencanary/named from their container fire, the same forged from www and ircbot raise only unknown-log-program. A role rule's sample must come from its own container; a rule any sender raises about itself (sudo-unexpected) still fails the forged-variant check. |
| 2026-12-10 | 19ee116 | **defcon 0.8.2 (addendum 3): `log-forgery`, DEFCON 2.** A trusted program name from the wrong sender (0.8.1's binding) and every line logmon quarantines from the honeypot (`honey-untrusted`) raise `log-forgery` keyed `sender:program`; `honey-untrusted` is bound to honey and no longer in the default ignore list. `canary_name` replaces defcon's literal "canary" (a renamed canary scored its hits as honeypot touches). The role-rule-samples service controls now want a DEFCON 2 log-forgery for each forged line. |
| 2026-12-10 | (this merge) | **defcon 0.8.3 + framework (addendum 4): manifest programs bound to their containers.** `logging.programs[].containers` (suffixes, `""` = the primary; default every container of the role): render binds each handled program in `[program_sources]` to those containers' names, so a forged line is `log-forgery` (the ircbot rules lose neon's literal `host != "ircbot"` checks: container names come from the config). role-rule-samples forges each sample from every role container that doesn't send it too (the sibling of a two-container role) and wants a log-forgery for each. **Role keys render as TOML values**: bool `true`/`false` (was Python's `True`), int, `list[str]`/`list[int]` as inline arrays (could not be substituted at all); a str stays raw (the template quotes it). |
| 2026-12-10 | (this commit) | **`[backnet].nat = false`: per-address uplink-only SNAT for the backnet** (third list item 4). Render: `nat = true` byte-identical to before; `false`: the forward accept to the uplink narrowed to `ip saddr { $WWW, $NS, $ZNC, $LOGMON, <dhcp pool> }`, and the same set `snat to [uplink].host_ip` on the uplink only. config.example and the lab: false; `lib/config.py check` no longer requires `apt_proxy` with `nat = false`. Decision #1 reworded ("Backnet NAT" below). |

## Not built yet (design)

- Migration steps 1–7 (znc, ns, www, canary, honey, logmon, cleanup): the six built-in roles
  are still hard-coded; each moves into a manifest with a zero-diff golden guard.
- Host-side role files (`roles/<r>/templates/host/`, viewers): not rendered yet.
- Public forwards (`network.ports.public`) and WireGuard ports for manifest roles: not
  rendered yet (ircbot needs neither).
- Secrets: 07-roles doesn't syntax-check `format` yet, and a missing optional secret
  (`required = false`) is skipped, not created as an empty `0600` placeholder.
- Artefacts: installed by 07-roles (sha256 checked on the host), not yet exercised in the lab.

## Interface decisions (2026-12-10, second list)

Item 0 is the operator's; 2–6 were left to Claude Code ("consistent with the policies, each
with its reason"). None weakens a policy or changes production (no manifest role is enabled
there; the golden diff is unchanged).

1. **Internet for a container on a private bridge (operator decision, item 0).** The bridge
   never NATs (`lib/roles.py` still refuses `nat = true`). A container whose egress is
   `"internet"` (or allows `internet`) gets one SNAT rule per address: its own address, out of
   the uplink only, to the host's address, rendered from its egress next to its BOT-OUT rules.
   Logmon, the backnet and other bridges see its real address. Reason: per-address
   translation keeps source-IP naming true for everything internal, which bridge NAT would not.
2. **Per-container sections.** Everything that belongs to a container (network incl. egress,
   accounts, groups, database, nesting, artefacts, secrets, updates, sandbox) is declared in
   its `[[containers]]` entry; the role-level form is refused for a `[[containers]]` role
   rather than inherited. Reason: no silent inheritance of egress or secrets from a role-wide
   default (policies 3 and 7: each container's egress and secrets are its own, explicit).
3. **The primary's name.** At most one `suffix = ""` (the container is `<role>`); others are
   `<role>-<suffix>`; `"primary"` is reserved (it names the unsuffixed one in templates and
   `container:primary`). Reason: ircbot.md's names, unambiguous references.
4. **Same-bridge pairs.** No separate pair list: a pair is an `egress.allow` entry with
   `dest = "container:<suffix>"` (or `role:<name>`) and the ports; render puts it in the
   `bridge` table when both share a bridge, else in the forward chain. Reason: one place
   declares everything a container may reach, and the same deny-by-default applies to both.
5. **DNS on a private bridge.** Every private bridge gets `stop-dns-rebind` (no
   `rebind-domain-ok`: the bridge serves no site names); a container may use the host's
   resolver only with `allow_dns_host = true`, otherwise its DNS is logged and dropped.
   Reason: DNS is a way out (SR-16); the fetcher needs it, its siblings don't.
   (2026-12-11: no container runs systemd-resolved; `/etc/resolv.conf` is static, see
   docs/security.md#role-container-resolver.)
6. **Pairs across a trust boundary (2026-12-11).** Topology alone for same-trust pairs; mTLS
   on top when one side handles untrusted input or faces the internet (see the developer
   guide, Operator Policy 2). Reason: the operator's standing rule, security first in layers,
   each tested and documented; the fetcher parses arbitrary web content.
6. **Naming the sources.** srchost.json maps every address of every manifest container
   (each NIC) to its container name, and defcon's `[containers]` list includes the private
   bridges' CIDRs. Reason: a log line or a firewall line from any of its addresses is
   attributed to the container, never to the host.

## Backnet NAT (addendum 2 B5; decided and built 2026-12-10, third list item 4)

**Decision #1, exact wording:** a container's Debian security updates never depend on the
role's own egress. They come through the cluster's update path: `[updates].apt_proxy`, or for a
backnet container the host's uplink SNAT. With `[backnet].nat = false` (the default since
2026-12-10; the lab), the backnet bridge has no Incus NAT. 03-firewall forwards only www, ns, znc,
logmon and the backnet's DHCP pool to the uplink. Each of those is translated there, and only
there, to the host's uplink address (`snat to [uplink].host_ip`; ns's NOTIFYs keep their own rule
to its public address). Traffic from the backnet to the tunnel, the honeynet or a private role
bridge is never translated (lab/test-backnet-snat.sh counts it). The DHCP pool serves only
07-roles' provisioning of canary and honey, from a dynamic address. A container with a fixed
address outside those gets no internet. `nat = true` is the 2026-11-29 shape (production until
its fix set).

The original finding:

Decision #1's "or the backnet's NAT" was checked against the as-built system. The backnet
**does** have Incus bridge NAT: the 2026-12-04 snapshot (STATE.txt) shows
`incusbr0 ipv4.nat: "true"` and Incus's own `table inet incus` → `pstrt.incusbr0`:
`ip saddr <backnet> ip daddr != <backnet> masquerade` (any output interface, not only the
uplink); vanityhost renders it from `[backnet].nat = true` (05-incus), in the lab too. Logs
to logmon are not translated (logmon is inside the backnet), so the log-spoofing fix still
holds for backnet containers, but the masquerade is bridge-wide and not uplink-only. Per the
addendum this is reported, not changed: the operator decides whether the backnet moves to
`ipv4.nat=false` with uplink-only per-address SNAT. Manifest roles already don't depend on
it (their SNAT rule is their own, on every bridge).
