# vanityhost

An idempotent installer and operational stack that turns one TOML config file into a hardened,
observable Debian 13 host for small ("vanity") websites on modest or older hardware, built to
be run by a single operator.

**Status:** pre-1.0, experimental (`v0.1`). Active development; see [docs/STATUS.md](docs/STATUS.md)
and [CHANGELOG.md](CHANGELOG.md).

---

## What you get

- **Isolated Incus system containers:** mandatory `logmon` (rsyslog trust anchor + `defcon`)
  and `canary` (internal OpenCanary decoy on `backnet`), plus optional `www` (Debian Caddy 2.6),
  `ns` (BIND 9 hidden primary), `znc` (IRC bouncer over WireGuard), `honey` (public OpenCanary
  honeypot on an isolated `honeynet` with no NAT and no DNS), and extensible single- or
  multi-container manifest roles under `roles/`.
- **Hardening & containment:** three-table nftables firewall (`inet edge`, `ip edge_nat`,
  `bridge isolate`, never `flush ruleset`) with PID-1 auto-revert timers on network/firewall/WG
  phases; WireGuard-only SSH and restricted read-only viewers (`vh-view`); default-deny egress
  for manifest roles; host `auditd` watches locked with `-e 2` + nightly AIDE (`14-integrity`);
  per-install neutrality (`tools/new-config`) so no two installs share names, ranges, ports, or
  decoy fingerprints.
- **Monitoring & operations:** `defcon` (DEFCON 1–5 scoring with source-bound rules, persistent
  tail offsets, and runbook links on every alert), [YaLt](https://github.com/tymrek/YaLt) (formerly `clusterwatch`, live workstation viewer
  GUI for Linux and Windows), `vh-digest` (daily summary puller with optional LLM voice styles),
  off-box age-sealed backups (`11-backup`, `vh-backup` with pinned `restic` + S3 object lock,
  `phases/restore.sh`), host-driven container security updates (`12-updates`), and growth-aware
  disk alerting (`13-disk`).

---

## Requirements

- **Host:** fresh Debian 13 (trixie), `x86_64` or `arm64`, `python3 >= 3.11`, root via `sudo`
  with an SSH key for `[host].admin_user`.
- **Addressing:** a routed public IPv4 block (e.g. a `/29` — examples use `198.51.100.216/29`).
  Single-IP mode is planned ([docs/ROADMAP.md](docs/ROADMAP.md)).
- **Workstation:** WireGuard, OpenSSH, Python ≥ 3.11 (for `vh-digest` and `vh-backup`), and
  Rust stable (for building `components/defcon`; YaLt is installed from a pinned release via `tools/install-yalt.sh`).

---

## Quick start

1. **Clone and enable the privacy hooks** (mandatory in every fresh clone):

       git config core.hooksPath .githooks

   The hooks run `tools/check-private.py` against your git-ignored `private.toml` and fail
   closed if real infrastructure values enter staged files, commit messages, or pushes.

2. **Generate a neutral host config once:**

       cp config.example.toml my-input.toml     # edit domain, uplink, peers, roles
       tools/new-config -i my-input.toml -o config.toml

3. **Build and pin `defcon`**, place any required secret/key files named in
   [docs/install.md](docs/install.md#run-installsh), then check readiness on the host:

       sudo ./preflight.sh -c config.toml       # read-only; fix every FAIL

4. **Install on the host** (stops after `02-uplink`, `03-firewall`, and `04-wireguard` so you
   can confirm from a second SSH session while the first stays open):

       sudo ./install.sh -c config.toml

Full instructions and per-phase reference: [docs/install.md](docs/install.md).

---

## Documentation

| Document | Audience / Topic |
|---|---|
| [docs/architecture.md](docs/architecture.md) | System diagram, container roles, log/alert flow, install flow |
| [docs/install.md](docs/install.md) | Fresh install, confirm sequence, phases `01`–`14`, `vh-backup` puller |
| [docs/security.md](docs/security.md) | Current security posture, trust boundaries, controls, DEFCON doctrine |
| [docs/sysop.md](docs/sysop.md) | Day-to-day operations: `yalt` (formerly `clusterwatch`), `vh-view`, backup/restore, `auditd`/AIDE |
| [docs/runbook.md](docs/runbook.md) | Alert-by-alert response procedures (linked directly from `defcon` alerts) |
| [docs/config-reference.md](docs/config-reference.md) | Complete key reference for `config.toml`, `yalt`/`clusterwatch`, `vh-digest`, `vh-backup` |
| [docs/cheatsheet.md](docs/cheatsheet.md) | Everyday host, viewer, backup, and test commands |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Symptom → check → fix table |
| [docs/migration.md](docs/migration.md) | Moving a customer site (P1 cutover) or migrating a host to new hardware |
| [docs/digest.md](docs/digest.md) | Daily digest setup (`vh-digest`) |
| [docs/customer.md](docs/customer.md) | Plain-language guide for hosted site owners |
| [docs/role-developer-guide.md](docs/role-developer-guide.md) | Packaging a single- or multi-container manifest role (`roles/`) |
| [docs/developer.md](docs/developer.md) | Renderer, phases, and repository internals |
| [docs/STATUS.md](docs/STATUS.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/HISTORY.md](docs/HISTORY.md) · [docs/ROADMAP.md](docs/ROADMAP.md) | Current handoff, append-only decisions, round-by-round history, and upcoming milestones |

---

## Repository layout

| Path | What |
|---|---|
| `install.sh`, `preflight.sh` | Top-level installer and read-only host readiness check |
| `phases/` | Idempotent phases `01-base` through `14-integrity`, `restore.sh`, `revert.sh` |
| `lib/` | Config validator (`config.py`), template renderer (`render.py`), role framework (`roles.py`, `mroles.py`), SSH key validator (`sshkeys.py`) |
| `templates/` | Templates for the host and built-in containers (`common/`, `host/`, `logmon/`, `www/`, `ns/`, `znc/`, `canary/`, `honey/`, `updates/`) |
| `roles/` | Manifest-driven role skeleton (`_template/`) and roles |
| `components/` | Rust (`defcon`; legacy `clusterwatch` pending removal once YaLt is pinned) and Python (`backup`, `digest`) components |
| `tests/` | Passive self-tests (`tests/passive/`), active red-team checks (`tests/active/`), coverage harness (`tests/coverage/`) |
| `tools/` | `new-config`, `new-role`, `build-defcon.sh`, `check-private.py`, `security-gate.sh`, `role-rule-samples.py`, test suites |
| `lab/` | VirtualBox lab VM harness, route guard, and phase integration tests |
| `.githooks/` | `pre-commit`, `commit-msg`, and `pre-push` privacy hooks |

---

## Contributing & Security

- Contribution guidelines, build/test commands, and privacy rules: [CONTRIBUTING.md](CONTRIBUTING.md).
- Reporting a security vulnerability: [SECURITY.md](SECURITY.md).

## License

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT
license ([LICENSE-MIT](LICENSE-MIT)) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
