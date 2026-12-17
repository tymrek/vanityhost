# Security Posture

This document describes the current security posture of vanityhost (`v0.1`). Historical review
plans, static findings, and independent fix verifications are archived in
[security-review.md](security-review.md), [security-review-results.md](security-review-results.md),
and [security-fix-verification.md](security-fix-verification.md).

---

## Threat model

vanityhost assumes a single Debian 13 server on the public internet operated by one person,
facing continuous automated scanning, credential stuffing, web/DNS exploitation attempts, and
the possibility that an internet-facing service container (such as `www` or a manifest role) is
compromised. The design goal is **containment and fast, trustworthy detection**: a compromised
service container must not reach peer containers, must not spoof logs from other containers or
the host, must not read off-box backup decryption keys, and must trip loud alerts if it probes
the network, modifies watched files, adds accounts, or touches the internal canary. Host root
compromise is out of scope for on-host prevention and is addressed through off-box alerting,
external dead-man checks, and off-box age-sealed backups for a clean rebuild.

---

## Trust boundaries

| Boundary | Address / interface (placeholders) | Enforcement |
|---|---|---|
| **Uplink** | `198.51.100.216/29` (`[uplink].interface`) | nftables `inet edge` drops unsolicited traffic by default and logs it as `TELESCOPE:` ([runbook.md#telescope](runbook.md#telescope)); only declared Incus network forwards (`www` 80/443, `ns` 53 from `[dns]` secondaries, optional `honey` ports) and WireGuard UDP on `[wireguard].endpoint_ip` are admitted. `ip edge_nat` SNATs `ns` NOTIFYs to `[roles.ns].public_ip` and SNATs manifest containers with `egress.mode = "internet"` on the uplink only. |
| **Backnet** | `10.10.10.0/24` (`incusbr0`) | `bridge isolate` drops container-to-container L2/L3 traffic by default (multicast/broadcast silent; unicast logged `FWD-DROP:` → [runbook.md#internal-blocked](runbook.md#internal-blocked)), admitting only `logmon:514`, the internal `canary`, and explicit manifest pair rules. IPv6 is disabled on the bridge; `raw.dnsmasq = "stop-dns-rebind"` blocks DNS rebinding; containers disable LLMNR and mDNS. |
| **Honeynet** | `10.10.20.0/24` (`honeynet`) | `ipv4.nat = false`, `ipv6.address = none`, `dns.mode = none`, `raw.dnsmasq = "port=0"`. The honeypot (`honey`) may reach DHCP (host UDP 67) and `logmon:514` only. Any other packet to the host logs `HONEY-IN:` ([runbook.md#honeypot-to-host](runbook.md#honeypot-to-host)); any outbound SYN logs `HONEY-OUT:` ([runbook.md#honeypot-egress](runbook.md#honeypot-egress)). |
| **Private role bridges** | e.g. `10.10.30.0/29` (`vhp<label>`) | Per-role bridges for multi-container manifest roles (`[[containers]]`). `ipv4.nat = false`, no IPv6, `raw.dnsmasq = "stop-dns-rebind"`. Container pairs communicate only on ports declared in `[[containers.network.egress.allow]]` (`dest = "container:<suffix>"`) enforced in `bridge isolate`. |
| **WireGuard** | `10.20.0.0/24` (`wg0`) | Only authenticated WireGuard peers reach host SSH (`22/tcp`), `viewer`/`vh-view`, `vhbackup`, `logmon` spool pull (`22/tcp`), `znc`, and `canary`. Host SSH rejects passwords and root; break-glass SSH from `[admin].home_ip` is off by default (`[admin].home_ssh_fallback = false`). |
| **`logmon` (trust anchor)** | `10.10.10.224` on `backnet` | Receives all host and container logs over TCP 514 and names every log directory strictly by **sender IP** (`srchost.json`), never by the syslog header hostname. Quarantines unexpected programs from `honey` into `honey/untrusted.log`. Runs `defcon` (`0.8.6`) with source-bound rules (`[program_sources]`, including per-container manifest bindings): a trusted program name from the wrong sender, or a line quarantined from `honey`, is `log-forgery` (DEFCON 2). Never runs a web server, is updated **last** by `12-updates`, and exposes only read-only `rrsync -ro` for `vh-digest` over WireGuard. |

---

## Controls

| Control | Where enforced | How it is tested |
|---|---|---|
| **Three-table nftables firewall** (no `flush ruleset`) | Host `03-firewall` (`inet edge`, `ip edge_nat`, `bridge isolate`), PID-1 rollback timer (`phases/revert.sh`) | `tests/passive/10-firewall.sh`, `lab/test-03-firewall.sh`, `tests/active/redteam.sh` |
| **WireGuard-only admin & viewer access** | Host `01-base`, `04-wireguard`, `09-viewers` (`sshd` `AllowUsers`, `vh-view` forced command, `lib/sshkeys.py` rejecting weak RSA keys) | `tests/passive/20-access.sh`, `lab/test-04-wireguard.sh`, `lab/test-09-viewers.sh`, `tools/test-sshkeys.py` |
| **Unprivileged Incus containers & limits** | Host `05-incus` (`root:1000000:1000000000`, `incus-user.*` masked, default profile never nests), `07-roles` (`limits.memory`/CPU/processes) | `tests/passive/30-containers.sh`, `tests/passive/65-roles.sh`, `lab/test-05-incus.sh` |
| **Default-deny manifest role egress & DB socket invariant** | `lib/roles.py`, `lib/mroles.py`, `03-firewall`, `07-roles` (`egress.mode = "none"` default; no NAT on private bridges; no DB TCP port beyond loopback) | `tools/test-roles.py`, `tests/passive/65-roles.sh`, `lab/test-roles-pair.sh`, `lab/test-role-updates.sh` |
| **`NoNewPrivileges` in containers** (2026-12-13, Decision 59; [details](#nonewprivileges-in-containers)) | `lib/render.py` + `phases/ct.sh` (`ct_baseline`): global `/etc/systemd/system/service.d/zzzz-nnp.conf` (`NoNewPrivileges=yes`, sorting after `zzz-lxc-service.conf`) in every container with a one-time container restart on install, plus per-unit `vh-tarpit-spool.service.d/zzzz-sandbox.conf` (`PrivateNetwork=yes`) and existing per-unit `zzzz-sandbox.conf` drop-ins | `tests/passive/30-containers.sh` (fail-closed proof check: every running service in every running container at `/proc/<pid>/status` `NoNewPrivs: 1`, empty allowlist; `vh-tarpit-spool` `PrivateNetwork=yes`), `tests/passive/60-services.sh`, `tests/passive/65-roles.sh` |
| **No resolver in manifest role containers** (2026-12-11; [details](#role-container-resolver)) | `07-roles` (`mrole_resolver`: `systemd-resolved` and its sockets masked, a static `/etc/resolv.conf`: eth0's bridge `dnsmasq` only with `egress.allow_dns_host`, otherwise no nameserver) | `tests/passive/65-roles.sh` (`resolver`: masked, inactive, a plain file, the expected nameserver, no `:53` listener) |
| **Anti-spoofing on every container NIC** (2026-12-11; [details](#anti-spoofing)) | `phases/ct.sh` `ct_nic_filter` from `ct_ensure`, `07-roles` (`mrole_nic`, honey, canary): Incus `security.mac_filtering`, `ipv4_filtering`; `03-firewall` `bridge isolate` drops all IPv6 between containers | `tests/passive/30-containers.sh` (every NIC), `lab/test-antispoof.sh` (forged IPv4, MAC, ARP and IPv6 from the canary: arrive with the filters off, dropped with them on) |
| **Secrets handling & `0600` defaults** | `lib/roles.py` (default `0600` service-owned, world bits always refused), `tools/check-private.py`, `.githooks/*`, `tools/golden-diff.py` secret masking | `tools/security-gate.sh`, `tools/test-golden-diff-mask.py`, `tools/test-roles.py` |
| **Source-bound log alerting & forgery resistance** | `06-logmon` (`srchost.json`), `08-defcon` (`defcon 0.8.6` `HOST_PROGRAMS` + `SERVICE_PROGRAMS` + per-container manifest `[program_sources]` bindings, `log-forgery`, and the `unknown-log-program` rename guard) | `tests/passive/40-logging.sh`, `tests/passive/50-defcon.sh` (a trusted name from the wrong sender FAILs), `tools/role-rule-samples.py`, `tests/coverage/coverage.sh`, `tests/active/redteam.sh` (F1, F3) |
| **Internal canary & public honeypot** | `07-roles` (`canary` mandatory on `backnet`, `honey` optional on `honeynet`; hash-locked OpenCanary venv; no egress; neutralised pip cache) | `tests/passive/60-services.sh`, `tests/passive/70-fingerprint.sh`, `tests/active/redteam.sh` |
| **Host `auditd` watches (`-e 2` locked) & nightly AIDE** | Host `14-integrity` (`50-vanityhost.rules` watching host + container rootfs files, `vh-aide` nightly at 04:30, `vh-phase` change windows) | `tests/passive/88-integrity.sh`, `lab/test-integrity.sh`, `tests/coverage/coverage.sh` |
| **Off-box age-sealed backups** | Host `11-backup` (`age` public recipients only, no decryption key on host, `vh-backup-serve` forced `rrsync -ro`), off-box `vh-backup` (pinned `restic` + S3 object lock) | `tests/passive/80-backup.sh`, `components/backup/test_backup.py`, `lab/test-backup.sh` |
| **Backup trust boundary** (2026-12-16; [details](#backup-trust-boundary)) | Host `11-backup`: `vh-untar` (every container stream capped at `[backup].max_stream_mib`, tar members validated, no container symlink or special file created on the host, no-follow writes) used by `vh-backup-export` and `vh-backup-roles`; `phases/restore.sh` and `vh-backup-roles restore` re-check names and never read through a symlink | `tools/test-backup-untar.py` (hostile streams, hostile `meta.tsv`, round trip), `lab/test-backup.sh` |
| **Automated security updates & pin-age checks** | Host `12-updates` (`vh-ct-update` Debian-Security only, `APT::Update::Error-Mode=any`, `logmon` last, `PIN-STALE`/`PIN-OK` on `pinned_date`) | `tests/passive/82-updates.sh`, `lab/test-container-updates.sh`, `lab/test-role-updates.sh` |
| **Per-install neutrality** | `tools/new-config` (randomised names, ranges, ports, decoys, web fingerprint; comments stripped from container files) | `tests/passive/70-fingerprint.sh`, `tools/test-new-config.py`, `lab/test-new-config.sh` |
| **Pre-go-live static & supply-chain gate** | `tools/security-gate.sh` (`cargo audit`, `gitleaks`, `pip-audit`, `check-private`, `golden-diff` masking, `lib/roles.py check`, `shellcheck`, pinned-download scan, `role-rule-samples.py`) | Run on workstation (`--pip-audit-in-lab` with lab VM) |

<a id="nonewprivileges-in-containers"></a>
### NoNewPrivileges in containers

*(Updated 2026-12-13T01:12-05:00 — Decision 59, Option B.)*

The Debian container image's lxc generator writes `/run/systemd/system/service.d/zzz-lxc-service.conf`
at every boot, setting `NoNewPrivileges=no` (and `PrivateNetwork=no`, `ProtectControlGroups=no`,
`ProtectKernelTunables=no`, `ProcSubset=all`) for **every** service, whatever its unit asks for.

vanityhost adopts **Option B** (Decision 59, 2026-12-13):

- Every container receives `/etc/systemd/system/service.d/zzzz-nnp.conf` (`NoNewPrivileges=yes`),
  rendered by `lib/render.py` and installed by `ct_baseline` (`phases/ct.sh`), sorting after
  `zzz-lxc-service.conf`. On initial install (or change), `ct_baseline` restarts the container
  once so early-boot services (`dbus`, `systemd-journald`, `systemd-networkd`, `systemd-resolved`,
  `systemd-logind`, `systemd-udevd`, `console-getty`, etc.) as well as role daemons (`defcon`,
  `rsyslog`, `caddy`, `named`, `znc`, `opencanary`, `smbd`, `sshd`, manifest roles) all inherit
  `NoNewPrivs: 1` from PID 1.
- `vh-tarpit-spool.service` on `logmon` (when `tarpit` is enabled) additionally carries
  `/etc/systemd/system/vh-tarpit-spool.service.d/zzzz-sandbox.conf` restoring `PrivateNetwork=yes`
  alongside `NoNewPrivileges=yes`.
- A compromised daemon can no longer gain privileges through a setuid or file-capability binary
  inside the container. The fail-closed proof check in `tests/passive/30-containers.sh` reads every
  running service's `/proc/<pid>/status` `NoNewPrivs:` line in every running container with an
  **empty allowlist** (zero exceptions), verifies zero failed systemd service units, and points
  failures to [runbook.md#nonewprivileges-selftest](runbook.md#nonewprivileges-selftest).

<a id="anti-spoofing"></a>
### Anti-spoofing on container NICs

The firewall trusts source addresses: `bridge isolate` pairs, logmon's naming of senders
(`srchost.json`), the canary's rules. Since 2026-12-11 every container NIC has Incus's MAC and
IPv4 filters, and the bridge table drops all IPv6 between containers, so a compromised container
can't send as another:

| Filter | Drops |
|---|---|
| `security.mac_filtering` | frames from any MAC but the NIC's own (`hwaddr`) |
| `security.ipv4_filtering` | IPv4 from any source but the NIC's fixed `ipv4.address`, and ARP claiming another address |
| `bridge isolate`'s first rule, `ether type ip6 counter drop` | **every** IPv6 frame between containers, on every bridge (none has IPv6). Incus's `security.ipv6_filtering` would need the `br_netfilter` module, which sends bridged traffic through the `inet` chains and would undo the firewall's design (same-bridge traffic is filtered in the `bridge` table only); the rule is stricter anyway: it allows no IPv6 at all |

Layers on a pair: the topology (`bridge isolate`), the filters (the source of a pair rule is
real), and, across a trust boundary, mTLS (developer guide, Operator Policy 2). honey and the
canary drop the filters only while they install packages on a dynamic address, with
OpenCanary stopped. Tested: `tests/passive/30-containers.sh` (every NIC, from Incus's expanded
config; the IPv6 rule first in the loaded chain) and `lab/test-antispoof.sh` (the canary forges
IPv4 from www's and the ircbot bot's addresses, a frame from www's MAC and an ARP reply claiming
www's address: with its filters off they arrive, which proves the test can see a spoof; with them
on, none does. Its IPv6 frame raises the IPv6 rule's counter and never reaches logmon).

<a id="bridge-isolation"></a>
### Bridge isolation: default deny between containers on every bridge

*(Added 2026-12-16T21:45-05:00 — Decision 63, neon's review finding 3.)*

Same-bridge traffic between two containers never reaches the `inet` forward chain; only the
`bridge isolate` table (`templates/host/etc/nftables-isolate.nft`, 03-firewall) sees it. Each
bridge is default deny between containers:

| Bridge | Allowed between containers | Everything else |
|---|---|---|
| backnet | ARP; established/related; syslog to logmon (`tcp/514`); anything to the canary; the declared role pairs (`isolate_roles`) | broadcast/multicast dropped silently; the rest logged `FWD-DROP:` and dropped |
| a manifest role's private bridge | ARP; established/related; the role's declared pairs (`isolate_private`) | the same, with the role's log prefix |
| **every other bridge**: the honeynet (honey and the tarpit), and any bridge added later | **ARP only** | the same, `FWD-DROP:` |

Before 2026-12-16 the last row was a blanket accept: harmless while honey was the honeynet's
only container, but with `roles/tarpit` on the same bridge two internet-facing decoys could
reach each other unfiltered and unlogged. They need nothing from each other: each talks only to
the host (DHCP), to logmon (routed through the host's `inet` forward chain) and to the internet
(DNAT through the host), none of which uses the bridge's forward hook. defcon counts the
honeynet as containers (`containers` in defcon.toml), so a unicast `FWD-DROP` from honey or the
tarpit raises [internal-blocked](runbook.md#internal-blocked) at DEFCON 2 (a late non-SYN TCP
packet: `internal-stale`, DEFCON 5), with no defcon change. IPv6 stays dropped on every bridge
by the first rule ([anti-spoofing](#anti-spoofing)). Tested: `tools/test-render-variants.py`
(the rendered rules), `tests/active/redteam.sh` F4 (honey ↔ tarpit TCP, UDP and ICMP dropped
and logged; both still answer on their ports).

<a id="role-container-resolver"></a>
### Role containers: no local resolver

A manifest role container runs no `systemd-resolved` (masked with its sockets, so nothing starts
it), so there is no `127.0.0.53` stub listening inside it, and `/etc/resolv.conf` is a plain
file `07-roles` writes. Nothing rewrites it: `systemd-networkd` never writes resolv.conf, and the
stub symlink resolved used is gone.

- **`egress.allow_dns_host = true`** (for example ircbot-fetch): the file names the host's address
  on the container's eth0 bridge, whose `dnsmasq` runs with `stop-dns-rebind`.
- **`false`** (for example the ircbot bot): the file names no nameserver. The container resolves
  nothing, and its port-53 packets are dropped and logged by the firewall anyway: two layers.

Packages still install: the apt proxy is addressed by IP. Core containers (www, ns, logmon,
canary, honey) keep their resolved, with LLMNR and mDNS off (`ct_baseline`).
`tests/passive/65-roles.sh` checks every manifest role container (the `resolver` row).

---

<a id="backup-trust-boundary"></a>
### The backup's trust boundary

*(Added 2026-12-16T21:30-05:00 — Decision 63, neon's review findings 1 and 4.)*

The nightly export runs as **root on the host** and reads from every container: www's web_root,
logmon's summaries, the zone, the sealed parts, and each manifest role's backup paths and
database dump. Any of those containers may be root-compromised, so everything it sends is
hostile input: the bytes, the tar member names, link targets, file types and its exit status.
Before 2026-12-16 a compromised role container could make host root write anywhere
(`vh-backup-roles` joined member names onto the staging path and wrote through its symlinks),
and www could fill the host's disk or hang the export (an unbounded `tar | tar -xf` and a FIFO
the manifest then opened).

`/usr/local/sbin/vh-untar` is the one place a container's stream reaches the host's filesystem.
It holds to these rules, and `vh-backup-export` and `vh-backup-roles` use only it:

| Rule | What it stops |
|---|---|
| Each stream is read as it comes, capped at `[backup].max_stream_mib` (default 1024 MiB; [config-reference](config-reference.md#host-config-backup-11-backup)); past it the producer is killed and the export fails. The producer's stderr: 4 KiB kept, the rest drained. At most 200,000 members per stream. | Filling the host's disk or RAM; blocking on a full pipe |
| Every member name: relative, no empty, `.` or `..` component, no control character (NUL, tab, newline), valid UTF-8, appears once, under the path that was asked for, never under a symlink or file member | Writing outside the staging tree; overwriting; injecting lines into the tab-separated `meta.tsv` / `site-meta.tsv` |
| A container's **symlink is never created on the host**: it is recorded (`site-links.tsv`, `meta.tsv` column 7) and restore recreates it **inside** the container. A target that is absolute or climbs out of the backed-up tree fails the export. | Host root following a container-chosen link, now or in any later tool |
| Files are created `O_CREAT\|O_EXCL\|O_NOFOLLOW`, walking down with `dir_fd` and `O_DIRECTORY\|O_NOFOLLOW`, then checked to be inside the destination | Races and anything the name checks missed |
| Hardlinks, devices, FIFOs and sockets are skipped and counted (the summary line in the export log) | A device node in the outbox; a FIFO that blocks the manifest |
| Streams that are only copied (the sealed tars, the zone, defcon's level) pass `vh-untar cap`: capped, nothing else | Filling the disk |
| `vh-backup-export.service` has `TimeoutStartSec=4h` | A container that stalls its stream hanging the export forever |

The manifest generator hashes regular files only (opened `O_NOFOLLOW|O_NONBLOCK`, checked
`S_ISREG`); anything else fails the export by name. `ct_running` and every other container check
match the container's exact name (`incus list NAME` is a prefix match: `www` would pass on a
running `www2`).

**Restore** never resolves a container-supplied path on the host either:
`vh-backup-roles restore` re-checks every `meta.tsv` line (a backup made before 2026-12-16 may
hold a name a container chose: absolute, `..`, or for a container the role doesn't have) and
reads files no-follow, so an old backup's host symlink can't make it read a host file;
`phases/restore.sh` refuses a symlink anywhere under `secrets/www`, `secrets/znc` or
`secrets/logmon` (those are the containers' own tars, sealed as they came, and extracted by
`vh-backup restore` on the workstation; a link to `/etc/shadow` there would otherwise push the
rebuilt host's file into the container).

**What this does not do:** it can't tell good content from bad. A backup of a compromised
container is a backup of the compromise; restoring it restores the attacker's files (inside the
container, not on the host). The disk a compromised container can still take is the cap times
its streams (www: four, logmon: three). `vh-backup restore` on the workstation unpacks the sealed
tars with GNU tar as the operator (not root), whose defaults strip leading `/`, refuse `..` and
hold back dangerous symlinks until the end; it wasn't changed here.

Tests: `tools/test-backup-untar.py` (offline, 78 checks: every hostile stream fails closed with
a sentinel outside left untouched, a hostile `meta.tsv` is refused, and a real tree round-trips
byte-identically through export and restore), `lab/test-backup.sh` (the real export, pull and
restore).

## The tarpit: what it is for, and what it is not

The tarpit (`roles/tarpit`, `tarssh`, on the honeynet; `docs/design/tarpit.md`) has two narrow
purposes:

1. **Waste scanners' time.** TCP 22, 2222, 22222 and the period's rotating unprivileged ports on
   every public address the host carries, except honey's, are DNAT'd to it (03-firewall's
   `edge_nat` prerouting): a scanner gets an endless trickle of random non-SSH lines (one every
   10 s). Never host:22 from the break-glass source, never a port another role owns there;
   WireGuard never reaches it. The rotating ports come from a random install seed on the host,
   so they can't be derived from public facts.
2. **Cheap ambient signal.** `tarssh`'s `CLOSE` records go to logmon and into `vh-digest` once a
   day: clients trapped, the longest, the top source prefix (/24, /48 for IPv6; no ASN or GeoIP
   lookup).

What it is **not**:

- **Not detection.** A hit proves only that an internet scanner probed a public address. Detection
  is the internal canary, 14-integrity, the `HONEY-OUT:`/`HONEY-IN:` drops and defcon.
- **Never a page by itself.** Its own lines are handled and page nobody. A `tarssh` line from any
  sender other than the tarpit is **log-forgery, DEFCON 2** (defcon ≥ 0.8.2: `tarssh` is bound to
  the tarpit's address through `[program_sources]`). A containment breach (`HONEY-OUT:` /
  `HONEY-IN:` from the tarpit) is DEFCON 2, as for honey.
- **Not a fingerprint.** `--banner random`: no line starts with `SSH-`, nothing names vanityhost.
- **Not a resource risk to the host.** Capped container (128 MiB, 1 CPU, 64 processes),
  `--max-clients` well under the host's `nf_conntrack_max`, log lines rate-capped with the other
  logs.

## DEFCON doctrine

`defcon` scores every event from `5` (normal) down to `1` (confirmed compromise) and persists
tail offsets across restarts (`offsets.json`). Every alert carries its runbook anchor
(`docs/runbook.md#<rule>`).

| Level | Meaning | Response | Example triggers |
|---|---|---|---|
| **DEFCON 1** | Confirmed compromise | **Full rebuild on a clean server** ([runbook.md#what-defcon-1-means-for-you-in-every-case](runbook.md#what-defcon-1-means-for-you-in-every-case)) | Untrusted SSH login ([ssh-login-untrusted](runbook.md#ssh-login-untrusted)), any internal hit on `canary` ([canary-hit](runbook.md#canary-hit)), a container touching `honey` ([honey-internal](runbook.md#honey-internal)) |
| **DEFCON 2** | Serious — investigate immediately (pages Discord + ntfy) | Inspect logs, isolate or rebuild if unverified | Container unicast `FWD-DROP:` ([internal-blocked](runbook.md#internal-blocked)), `CANARY-OUT:` / `HONEY-OUT:` / `HONEY-IN:` / `BOT-OUT:` ([bot-egress](runbook.md#bot-egress)), unexpected account/group/password/sudo change ([user-added](runbook.md#user-added)), a forged log line ([log-forgery](runbook.md#log-forgery)), unscheduled `auditd`/`AIDE` diff or rule lock probe ([file-changed](runbook.md#file-changed), [aide-diff](runbook.md#aide-diff)), `host-silence` / `log-silence`, backup export/overdue failure, critical disk |
| **DEFCON 3** | Notable — batched alert | Review in batch or next digest | `unknown-log-program` ([unknown-log-program](runbook.md#unknown-log-program)), `pin-stale` ([pin-stale](runbook.md#pin-stale)), `container-updates-behind`, `disk-steady-state`, `vh-view-refused`, `service-stopped` (service unit), `dns-secondary-stale`, `znc-auth-fail`, bursts (`web-probe-burst`, `telescope-surge`) |
| **DEFCON 4** | Hostile but routine | Logged for `vh-digest`, no page | Routine scanners (`web-probe`, `honey-login`, `telescope`, `dns-axfr-denied`, `ssh-fail-trusted`) |
| **DEFCON 5** | Normal activity | Recorded for counters only | `web-ok`, `ssh-login` (trusted), `backup-export-ok`, `backup-pull`, `aide-ok`, `pin-ok`, `container-updates-ok` |

---

## Known open items

*(Updated 2026-12-13T01:12-05:00.)*

Tracked in [STATUS.md](STATUS.md) (authoritative list of open items and fix-set status):

- **Production fix sets pending (already in `v0.1`):** `[backnet].nat = false` with uplink-only
  SNAT (`backnet-snat`), bounded DHCP ranges (`dhcp-range`), container anti-spoofing, and Option B
  global `NoNewPrivileges=yes` are implemented in `v0.1` / `neon/core-2`. Only applying the
  standalone fix sets to production remains (and `dhcp-range` / `backnet-snat` do not depend on
  `NoNewPrivileges`).
- **Remaining security-review items:** SR-10 (moving the external dead-man switch onto the
  always-on home puller box), SR-08 extra rules (OOM/module/AppArmor), SR-30 filed PyPI
  advisories in OpenCanary's isolated venv (`pyasn1`, `setuptools`, `urllib3`), and `MaxAuthTries`
  pending a rollback timer on `01-base`. See [STATUS.md](STATUS.md) and
  [security-review-results.md](security-review-results.md).
