# Architecture Overview

vanityhost turns a single TOML configuration file into a hardened, observable Debian 13 server
running isolated Incus system containers. Every service lives in its own unprivileged container;
the host enforces firewalling, bridge isolation, file integrity, backups, and security updates;
and `logmon` acts as the central trust anchor for logs and alerting.

All addresses below are documentation placeholders (`198.51.100.216/29`, `example.com`).

---

## System diagram

```mermaid
flowchart TB
    Internet["Internet (198.51.100.216/29)"]
    AlertOut["Off-box Alerts (Discord / ntfy)"]

    subgraph Operator["Operator Side"]
        WS["Workstation (YaLt · vh-digest · panel-ca)"]
        Puller["Home Puller Box (vh-backup · restic · S3 copy)"]
        Phone["Phone (WireGuard · alerts · optional panel PWA)"]
    end

    subgraph Host["Debian 13 Host (198.51.100.218)"]
        NFT["nftables: inet edge · ip edge_nat · bridge isolate"]
        WG["WireGuard wg0 (10.20.0.1/24)"]
        HostSvc["Host Services: sshd · vh-view · auditd · AIDE · vh-diskcheck · vh-ct-update · vh-backup-export"]

        subgraph Backnet["backnet bridge (incusbr0: 10.10.10.0/24, no IPv6, stop-dns-rebind)"]
            Logmon["logmon (10.10.10.224) — rsyslog + defcon (trust anchor)"]
            Canary["canary (10.10.10.230) — mandatory internal decoy"]
            WWW["www (10.10.10.219) — Caddy 2.6 (optional)"]
            NS["ns (10.10.10.221) — BIND hidden primary (optional)"]
            ZNC["znc (10.10.10.222) — IRC bouncer (optional)"]
            RolePrimary["manifest role primary (e.g. ircbot, optional)"]
        end

        subgraph PrivBridge["Private role bridge (vhp<label>: 10.10.30.0/29, no NAT, no IPv6)"]
            RoleHelper["manifest role helper (e.g. ircbot-fetch, uplink-only SNAT)"]
        end

        subgraph Honeynet["honeynet bridge (10.10.20.0/24, no NAT, no DNS, no IPv6)"]
            Honey["honey (10.10.20.220) — OpenCanary decoy (optional)"]
        end
    end

    Internet -->|"443/80 · 53 · honey ports · WG UDP"| NFT
    NFT -->|"Incus forwards"| WWW
    NFT -->|"Incus forward (secondaries only)"| NS
    NFT -->|"Incus forward"| Honey
    NFT --> WG

    WS <-->|"SSH / vh-view / spool rsync"| WG
    Puller <-->|"vhbackup rrsync -ro"| WG
    Phone <-->|"WG peers (znc / optional panel)"| WG

    WG --> HostSvc
    WG -->|"logmon:22 (spool)"| Logmon
    WG -->|"znc:6697"| ZNC
    WG --> Canary

    RolePrimary <-->|"egress.allow pair"| RoleHelper
    RoleHelper -->|"uplink-only SNAT"| NFT

    HostSvc -->|"syslog TCP 514"| Logmon
    WWW -->|"syslog TCP 514"| Logmon
    NS -->|"syslog TCP 514"| Logmon
    ZNC -->|"syslog TCP 514"| Logmon
    Canary -->|"syslog TCP 514"| Logmon
    Honey -->|"syslog TCP 514"| Logmon
    RolePrimary -->|"syslog TCP 514"| Logmon
    RoleHelper -->|"syslog TCP 514"| Logmon

    Logmon -->|"defcon alerts"| AlertOut
    AlertOut --> Phone
    AlertOut --> WS
```

---

## Core and optional containers

| Container | Required | Bridge | Role |
|---|---|---|---|
| `logmon` | Yes | `backnet` | Central rsyslog receiver (source-IP naming via `srchost.json`), `defcon` alerter, read-only spool pull (`rrsync`) for `vh-digest`. |
| `canary` | Yes | `backnet` | Internal OpenCanary decoy (SSH, SMB, MySQL, HTTP). Any internal hit pages DEFCON 1 ([runbook.md#canary-hit](runbook.md#canary-hit)). |
| `www` | Optional | `backnet` | Debian Caddy 2.6 static web server with ACME TLS and security headers (`[roles.www]`). |
| `ns` | Optional | `backnet` | BIND 9 hidden primary serving AXFR/NOTIFY to external secondaries (`[roles.ns]`). |
| `znc` | Optional | `backnet` | IRC bouncer reachable only over WireGuard (`[roles.znc]`). |
| `honey` | Optional | `honeynet` | Public OpenCanary honeypot on an isolated bridge with no NAT and no DNS (`[roles.honey]`). |
| `roles/<name>/` | Optional | `backnet` and/or `private:<label>` | Manifest-driven single- or multi-container roles (`[roles.<name>]`), default-deny egress, `zzzz-sandbox.conf` (`NoNewPrivileges=yes`), checked by `65-roles`. |

---

## Log and alert flow

1. **Emission:** The host (`kernel` nftables, `sshd`, `auditd`, `vh-diskcheck`, `vh-ct-update`, `vh-aide`, `vh-backup-export`, `vh-view`, `heartbeat`) and every container emit logs to local `rsyslog` (and local capped journals).
2. **Forwarding:** Every host and container forwards configured facilities and program names over TCP `514` to `logmon` (`50-forward.conf`). Containers on `honeynet` and `canary` are permitted to reach `logmon:514` and nothing else.
3. **Source-IP naming & quarantine:** `logmon`'s `10-receive.conf` resolves the sender's IP via `srchost.json` (ignoring the self-reported syslog hostname) and writes `/var/log/remote/<sender>/<program>.log`. Unexpected programs from `honey` are quarantined to `honey/untrusted.log` (defcon `log-forgery`, DEFCON 2).
4. **Scoring (`defcon`):** `defcon` tails `/var/log/remote/*/*.log` with persistent offsets (`offsets.json`), enforces `[program_sources]` sender bindings (`0.8.1`; a forged line is `log-forgery`, DEFCON 2, since `0.8.2`), scores events into DEFCON 1–5, and tracks heartbeats (`[defcon.expect_hosts]`).
5. **Alerting & digests:** DEFCON 1–2 events page immediately to Discord/ntfy with `docs/runbook.md#<rule>` anchors; DEFCON 3 events are batched. Daily summaries and state files land in `/var/spool/logmon/defcon/`, where the operator's workstation pulls them read-only via `vh-digest` (over WireGuard) and live streams are watched through YaLt (`yalt`, formerly `clusterwatch`) via `vh-view`.

---

## Install flow

1. **Config:** Copy `config.example.toml`, fill in site/uplink/peer facts, and run `tools/new-config -i input.toml -o config.toml` once to draw neutral names, ranges, ports, decoys, and web fingerprint.
2. **Validate & render:** `install.sh` runs `lib/config.py check config.toml` (fail closed on any `FAIL`) and `lib/render.py` before modifying the host.
3. **Preflight:** On a fresh host, `preflight.sh -c config.toml` verifies Debian 13, kernel modules (`nf_conntrack_bridge`, `nft_meta_bridge`, `wireguard`), NIC/routing, free ports, SSH access, clock, disk, and RAM.
4. **Phases (`01`–`14`):** `install.sh` applies `phases/01-base.sh` through `phases/14-integrity.sh` in order. Phases `02-uplink`, `03-firewall`, and `04-wireguard` arm a PID-1 rollback timer and stop (exit `3`) until confirmed from a second SSH session (`04` over WireGuard) while the first stays open.
5. **Self-test:** `10-selftest` runs all passive checks (`10-firewall` … `65-roles` … `88-integrity`); install.sh runs it last, after `14-integrity`, so it covers phases `11`–`14`. Active `redteam` checks are run on demand (lab or with `VH_SELFTEST_PAGES_OK=1`).

---

## Where to read next

| Document | Purpose |
|---|---|
| [install.md](install.md) | Step-by-step installation and per-phase reference (`01`–`14`, `vh-backup` puller) |
| [security.md](security.md) | Threat model, trust boundaries, controls table, DEFCON doctrine, open items |
| [sysop.md](sysop.md) | Day-to-day operations: `yalt` (formerly `clusterwatch`), `vh-view`, backups/restore, `auditd`/AIDE |
| [runbook.md](runbook.md) | Response procedure for every `defcon`, rollback, and dead-man alert |
| [config-reference.md](config-reference.md) | Every key in `config.toml`, `yalt`/`clusterwatch`, `vh-digest`, and `vh-backup` |
| [role-developer-guide.md](role-developer-guide.md) | Packaging a new single- or multi-container manifest role |
| [migration.md](migration.md) | Moving a customer site (P1) or migrating a whole host to new hardware |
| [troubleshooting.md](troubleshooting.md) | Symptom → check → fix reference |
