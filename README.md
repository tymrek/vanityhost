# vanityhost

An installer that turns one config file into a hardened, observable host for small
("vanity") websites on old hardware. It's a single Debian 13 host running Incus system
containers: Caddy (www), a BIND hidden primary (ns), rsyslog + the defcon alerter
(logmon), and optionally an OpenCanary honeypot on an isolated bridge (honey) and a ZNC
bouncer. Admin access is over WireGuard only, behind an nftables `inet` + `bridge`
ruleset.

Status: early (v0.1). See `docs/STATUS.md` for what's done and what's next.
Guides: `docs/install.md` (installing), `docs/sysop.md` (running it), `docs/runbook.md`
(every alert), `docs/migration.md` (moving a site or a host), `docs/customer.md` (for the
site owners you host), `docs/config-reference.md`, `docs/cheatsheet.md`.

## Layout

| Path | What |
|------|------|
| `config.example.toml` | Every setting, with placeholders (example.com, 198.51.100.216/29) |
| `preflight.sh` | Read-only readiness check: `./preflight.sh -c config.toml` |
| `lib/config.py` | Config reader and consistency checks (needs python3 >= 3.11) |
| `lab/` | Lab VM config generator (`mkconfig.py`) and routing guard (`route-guard.sh`) |
| `tools/check-private.py` | Blocks real infrastructure values from commits and pushes |
| `.githooks/` | pre-commit, commit-msg and pre-push hooks that run the check |

## Getting started

```sh
cp config.example.toml config.toml     # git-ignored; edit for your host
./preflight.sh -c config.toml          # changes nothing; fix every FAIL
```

## After cloning: enable the hooks

Git doesn't enable repository hooks on clone. In every fresh clone, run:

```sh
git config core.hooksPath .githooks
```

The hooks refuse commits and pushes that contain values from your git-ignored
`private.toml` (real addresses, domain, user and tunnel names, peer keys). Without
`private.toml` they fail closed. Keep real values in `private.toml` or `docs/private/`
(also git-ignored), never in tracked files.

## License

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT
license ([LICENSE-MIT](LICENSE-MIT)) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
