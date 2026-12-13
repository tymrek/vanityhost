# Role: `tarpit` (SSH tarpit decoy on `honeynet`)

Last updated: 2026-12-12T22:53:00-05:00.

An internet-facing SSH tarpit decoy running pinned `tarssh` (`v0.7.6-vh.1`) inside an
unprivileged Debian 13 container on the isolated `honeynet` bridge. It wastes scanner time
on fixed ports (`22`, `2222`, `22222`) plus weekly rotating ports drawn from a host-only
random seed (`/etc/vanityhost/tarpit.seed`, `0600`), while excluding `honey`'s public IP,
the host's break-glass SSH source, and every TCP port owned by another role.

## Security layers

| Layer | Enforcement | Verification |
|---|---|---|
| **Network isolation (`honeynet`)** | `ipv4.nat = false`, `ipv6.address = none`, `egress.mode = "none"`, `allow_dns_host = false`. May reach only DHCP (host UDP 67) and `logmon:514`; any outbound SYN logs `HONEY-OUT:` (`defcon` DEFCON 2 `honeypot-egress`); any other host packet logs `HONEY-IN:` (`defcon` DEFCON 2 `honeypot-to-host`). | `roles/tarpit/tests/lab.sh`, `tests/passive/65-roles.sh` |
| **NIC anti-spoofing** | Incus `security.mac_filtering = true` and `security.ipv4_filtering = true` on `eth0`; `bridge isolate` drops all IPv6 (`ether type ip6 counter drop`). | `tests/passive/30-containers.sh`, `lab/test-antispoof.sh` |
| **No local resolver** | `systemd-resolved` and its sockets masked; static `/etc/resolv.conf` with zero `nameserver` lines; zero `:53` UDP/TCP listeners. | `tests/passive/65-roles.sh` (`resolver` row), `tools/test-resolver-check.sh` |
| **Container resource bounds** | Unprivileged Incus container (`limits.memory = 128MiB`, `limits.cpu = 1`, `limits.processes = 64`), no nesting, stateless (`backup.enabled = false`, `apt_strategy = "rebuild-only"`). | `tests/passive/65-roles.sh`, lab flood test |
| **Service sandbox (`tarpit.service`)** | Runs as unprivileged `tarpit:tarpit` (`/usr/sbin/nologin`); `MemoryMax=96M`, `TasksMax=32`, `LimitNOFILE=2048`; `CAP_NET_BIND_SERVICE` only; `NoNewPrivileges=yes` restored via `zzzz-sandbox.conf`; `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `SystemCallFilter=@system-service seccomp landlock_*`. | `roles/tarpit/tests/passive.sh` (`NoNewPrivs=1`, `Seccomp=2`, non-root) |
| **In-process kernel sandbox (`tarssh --linux-sandbox strict`)** | Drops filesystem access via Landlock (`landlock=FullyEnforced`) and enforces seccomp-bpf (`TSYNC`) inside `tarssh` itself; pauses `accept()` once `max_clients` (default `1024`) is reached. | `roles/tarpit/tests/lab.sh` (`SANDBOX` journal assertion) |
| **Log-volume protection for `logmon`** | `tarpit.service` caps per-unit journald intake at `LogRateLimitBurst=100` per `10s`; `zz-tarpit-no-syslog-bypass.conf` sets `ForwardToSyslog=no` (overriding Debian's `syslog.conf`, which otherwise forwards to `rsyslog` before journald rate limits apply); `40-tarpit-journal.conf` reads from the rate-limited journal via `imjournal` and drops `ACCEPT` lines before `50-forward.conf` (leaving `heartbeat`, `auth`, and `systemd` units unthrottled); `logmon` logrotate caps `tarssh.log` at `500M` daily; `vh-tarpit-spool` caps daily `vh-digest` spool files at `100,000` lines (`PrivateNetwork=yes`, `NoNewPrivileges=yes`). | Lab flood test (`1,200` concurrent + `760` churn → `Suppressed 749 messages`, `275` `CLOSE` lines over `32s` = `8.6` lines/s, `116K` total dir vs `500M` cap, real-time `defcon` DEFCON 2 positive control in `5.30s`) |
| **Source-bound alerting (`defcon 0.8.7`)** | `[program_sources]` binds `tarssh` strictly to the tarpit container (DEFCON 5 `tarpit-activity`, never pages); any other container logging as `tarssh` raises `log-forgery` (DEFCON 2). `tarpit.service` failure raises DEFCON 3 `service-failed`. | `tools/role-rule-samples.py`, `roles/tarpit/tests/lab.sh` |
| **Atomic port rotation & bounded host exec** | `vh-tarpit-rotate` validates `nft -c`, swaps `@tarpit_ports` in one atomic `nft` transaction, bounds container `ports.json` reads to `16 KiB` with `timeout`, and keeps `/etc/vanityhost/tarpit.seed` at `0600 root:root`. | `roles/tarpit/tests/lab.sh` (period +7d rotation) |
| **Supply-chain pin** | `tools/build-tarssh.sh` verifies tag `v0.7.6-vh.1` points to exact commit `d7e8fffa2b03346380a1380a38708bb42210461e`, builds `--release --locked` with `--remap-path-prefix`, and `07-roles.sh` checks SHA-256 against `roles/tarpit/manifest.toml`. | `tools/build-tarssh.sh`, `07-roles.sh` |

## Known limitations

- No custom AppArmor profile (relies on Incus container boundary + systemd `ProtectSystem=strict` + Landlock `FullyEnforced` + seccomp-bpf).
- `tarssh` enforces a global `max_clients` cap (`1024`), not a per-source-IP cap; a single scanner can occupy all slots without affecting the host or peer containers.
- `tarssh v0.7.6-vh.1` prints `0.7.5-vh.1` on `--version` (`v0.7.6-vh.2` fixes this in `~/Rust/tarssh`, awaiting push and re-pin).
