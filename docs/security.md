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
| **`logmon` (trust anchor)** | `10.10.10.224` on `backnet` | Receives all host and container logs over TCP 514 and names every log directory strictly by **sender IP** (`srchost.json`), never by the syslog header hostname. Quarantines unexpected programs from `honey` into `honey/untrusted.log`. Runs `defcon` (`0.8.2`) with source-bound rules (`[program_sources]`): a trusted program name from the wrong sender, or a line quarantined from `honey`, is `log-forgery` (DEFCON 2). Never runs a web server, is updated **last** by `12-updates`, and exposes only read-only `rrsync -ro` for `vh-digest` over WireGuard. |

---

## Controls

| Control | Where enforced | How it is tested |
|---|---|---|
| **Three-table nftables firewall** (no `flush ruleset`) | Host `03-firewall` (`inet edge`, `ip edge_nat`, `bridge isolate`), PID-1 rollback timer (`phases/revert.sh`) | `tests/passive/10-firewall.sh`, `lab/test-03-firewall.sh`, `tests/active/redteam.sh` |
| **WireGuard-only admin & viewer access** | Host `01-base`, `04-wireguard`, `09-viewers` (`sshd` `AllowUsers`, `vh-view` forced command, `lib/sshkeys.py` rejecting weak RSA keys) | `tests/passive/20-access.sh`, `lab/test-04-wireguard.sh`, `lab/test-09-viewers.sh`, `tools/test-sshkeys.py` |
| **Unprivileged Incus containers & limits** | Host `05-incus` (`root:1000000:1000000000`, `incus-user.*` masked, default profile never nests), `07-roles` (`limits.memory`/CPU/processes) | `tests/passive/30-containers.sh`, `tests/passive/65-roles.sh`, `lab/test-05-incus.sh` |
| **Default-deny manifest role egress & DB socket invariant** | `lib/roles.py`, `lib/mroles.py`, `03-firewall`, `07-roles` (`egress.mode = "none"` default; no NAT on private bridges; no DB TCP port beyond loopback) | `tools/test-roles.py`, `tests/passive/65-roles.sh`, `lab/test-roles-pair.sh`, `lab/test-role-updates.sh` |
| **Manifest role sandboxing (`NoNewPrivileges`)** | `lib/render.py` (`zzzz-sandbox.conf` drop-in sorting after `zzz-lxc-service.conf`), `07-roles` | `tests/passive/65-roles.sh` (live `/proc/<pid>/status` `NoNewPrivs: 1` check) |
| **Secrets handling & `0600` defaults** | `lib/roles.py` (default `0600` service-owned, world bits always refused), `tools/check-private.py`, `.githooks/*`, `tools/golden-diff.py` secret masking | `tools/security-gate.sh`, `tools/test-golden-diff-mask.py`, `tools/test-roles.py` |
| **Source-bound log alerting & forgery resistance** | `06-logmon` (`srchost.json`), `08-defcon` (`defcon 0.8.2` `HOST_PROGRAMS` + `SERVICE_PROGRAMS` bindings, `log-forgery`, and the `unknown-log-program` rename guard) | `tests/passive/40-logging.sh`, `tests/passive/50-defcon.sh` (a trusted name from the wrong sender FAILs), `tools/role-rule-samples.py`, `tests/coverage/coverage.sh`, `tests/active/redteam.sh` (F1, F3) |
| **Internal canary & public honeypot** | `07-roles` (`canary` mandatory on `backnet`, `honey` optional on `honeynet`; hash-locked OpenCanary venv; no egress; neutralised pip cache) | `tests/passive/60-services.sh`, `tests/passive/70-fingerprint.sh`, `tests/active/redteam.sh` |
| **Host `auditd` watches (`-e 2` locked) & nightly AIDE** | Host `14-integrity` (`50-vanityhost.rules` watching host + container rootfs files, `vh-aide` nightly at 04:30, `vh-phase` change windows) | `tests/passive/88-integrity.sh`, `lab/test-integrity.sh`, `tests/coverage/coverage.sh` |
| **Off-box age-sealed backups** | Host `11-backup` (`age` public recipients only, no decryption key on host, `vh-backup-serve` forced `rrsync -ro`), off-box `vh-backup` (pinned `restic` + S3 object lock) | `tests/passive/80-backup.sh`, `components/backup/test_backup.py`, `lab/test-backup.sh` |
| **Automated security updates & pin-age checks** | Host `12-updates` (`vh-ct-update` Debian-Security only, `APT::Update::Error-Mode=any`, `logmon` last, `PIN-STALE`/`PIN-OK` on `pinned_date`) | `tests/passive/82-updates.sh`, `lab/test-container-updates.sh`, `lab/test-role-updates.sh` |
| **Per-install neutrality** | `tools/new-config` (randomised names, ranges, ports, decoys, web fingerprint; comments stripped from container files) | `tests/passive/70-fingerprint.sh`, `tools/test-new-config.py`, `lab/test-new-config.sh` |
| **Pre-go-live static & supply-chain gate** | `tools/security-gate.sh` (`cargo audit`, `gitleaks`, `pip-audit`, `check-private`, `golden-diff` masking, `lib/roles.py check`, `shellcheck`, pinned-download scan, `role-rule-samples.py`) | Run on workstation (`--pip-audit-in-lab` with lab VM) |

---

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

Tracked in [STATUS.md](STATUS.md) (authoritative list of open items and fix-set status):

- **`NoNewPrivileges` on pre-manifest services:** The Debian Incus image's LXC systemd
  generator (`zzz-lxc-service.conf`) overrides `NoNewPrivileges=no` for every container
  service. Manifest roles already ship the `zzzz-sandbox.conf` drop-in and live `NoNewPrivs`
  check in `65-roles`; extending the drop-in and check to the pre-manifest services (`defcon`,
  `znc`, etc.) is in progress.
- **Backnet bridge NAT (`[backnet].nat = true`):** Currently enabled on `incusbr0` for legacy
  containers, providing bridge-wide masquerade rather than per-container uplink-only SNAT or
  `[updates].apt_proxy` (which manifest roles already enforce).
- **Remaining security-review items:** SR-10 (moving the external dead-man switch onto the
  always-on home puller box), SR-08 extra rules (OOM/module/AppArmor), SR-30 filed PyPI
  advisories in OpenCanary's isolated venv (`pyasn1`, `setuptools`, `urllib3`), and `MaxAuthTries`
  pending a rollback timer on `01-base`. See [STATUS.md](STATUS.md) and
  [security-review-results.md](security-review-results.md).
