# Cheat sheet

One line per command. On the host as the admin user (sudo is passwordless for the viewers);
from the workstation as `ssh viewer@<host tunnel address> <command>` (the viewer user runs
only these, through vh-view).

## Viewers (09-viewers)

| Command | What it shows |
|---|---|
| `weblog` | web requests, last 10 then live (time, IP, status, method, path, user agent; trimmed to 80 columns) |
| `weblog -n 50` · `weblog -n 0` | last 50 then live · live only |
| `weblog -w` | wide: full path and user agent, no trimming (what YaLt uses) |
| `scopelog [-n N]` | the telescope: probes to the public addresses, plus FWD-DROP, HONEY-OUT, HONEY-IN (the honeypot to the host) and CANARY-OUT, live |
| `honeylog [-n N]` | honeypot events (OpenCanary), live |
| `defconlog [-N] [-n N]` | defcon's own log on logmon: level changes, pages, acks, host silence, `counted` repeats (runbook#counted), live; `-N` (`--no-follow`) prints and exits, for a pipe (`defconlog -N -n 200 \| grep …`). A DEFCON 5 event never shows here: test a rule with `defcon --replay` on logmon |
| `attackcheck` · `attackcheck 60` | "am I under attack?" summary for the last 10 · 60 minutes |
| `dnscheck` | is the world serving the current zone: primary vs every published NS, NOTIFY/transfer failures, named warnings, port-53 drops |

## YaLt (formerly clusterwatch)

| Command | What it does |
|---|---|
| `yalt` | the window (settings: `~/.config/yalt/yalt.toml`, one-time fallback to `~/.config/clusterwatch/config.toml`; stream reconnects dedupe the `-n 20` backlog and insert a dim `--- reconnected ---` marker; set `digest_file` to show the Digest tab) |
| `yalt --config FILE` | with another settings file |
| `yalt --tab N` | open on tab N (0-based; last tab is Digest when `digest_file` is set) |
| `yalt --check 10` | no window: run every tab once (streams for 10 s), print what each got, one `SUMMARY` line per tab (OK / QUIET = connected, nothing new / FAIL); exit 0 when no tab failed |
| `tools/install-yalt.sh` | (in the repo, on the workstation) download pinned YaLt release, verify SHA-256, `--check 10` (refuses on FAIL), install `/usr/local/bin/yalt` + deprecated `clusterwatch` symlink alias (sudo) |

## Manifest roles

| Command | What |
|---|---|
| `python3 -I lib/roles.py check [NAME]` | validate the manifests (offline) |
| `python3 -I lib/config.py check config.toml` | `config.roles-manifest`: the enabled ones against this config |
| `jq . build/r/roles-install.json` | what 05-incus and 07-roles will do for them (after a render) |
| `sudo phases/05-incus.sh -c config.toml apply` | the private bridges |
| `sudo phases/07-roles.sh -c config.toml apply` | the containers |
| `lab/test-roles-pair.sh` | the two-container lab test (lab/fixtures/roles/vcpair) |

## Viewer user (09-viewers)

| Command | What it does |
|---|---|
| `sudo -l -U viewer` | what the viewer user may run (exactly the six viewers) |
| `sudo journalctl -t vh-view` | refused viewer requests ([runbook](runbook.md#vh-view-refused)) |
| `sudo journalctl -t sudo -t su -t passwd -t chpasswd -t gpasswd -t groupmod` | who escalated or changed an account or group (defcon ≥ 0.6.0 scores each: [runbook](runbook.md#sudo-unexpected)) |
| `incus exec logmon -- grep -A3 expected_sudo /etc/defcon/defcon.toml` | the sudo defcon expects (anything else is sudo-unexpected) |
| `incus exec logmon -- runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --programs` | the programs defcon handles and ignores (anything else logging is [unknown-log-program](runbook.md#unknown-log-program)) |
| edit `/etc/vanityhost/viewer_authorized_keys`, then `sudo phases/09-viewers.sh -c config.toml apply` | add or remove a viewer key |

## Phases

| Command | What it does |
|---|---|
| `tools/new-config -i input.toml -o config.toml` | a new host's config: names, ranges, ports, decoys, web fingerprint drawn once (prints your peers' addresses, endpoint:port); never overwrites |
| `tools/new-config -i input.toml -o host2.toml --avoid config.toml` | a second host that shares no drawn value with the first |
| `grep -A6 '^\[generated\]' config.toml` | what was drawn from which profile |
| `python3 -I -B lib/config.py check config.toml` | validate the config without touching the host |
| `python3 -I -B lib/render.py [--serial YYYYMMDDNN] config.toml build/preview` | render every host/container template to an empty directory |
| `sudo ./preflight.sh -c config.toml [--no-network] [--no-color]` | read-only readiness check on a target host |
| `tools/build-defcon.sh [--src DIR] [--fixset DIR] [--tarballs DIR]` | (workstation) test and build `defcon` from a clean commit, pin sha256 in `private.toml`, archive tarball |
| `sudo ./install.sh -c config.toml [--no-preflight]` | install or re-apply everything (validates the config first; stops at 02/03/04 for a confirm: keep the session open, run it again from a new one — 04 over the tunnel) |
| `sudo ./install.sh -c config.toml --from 05` · `--only 07` | from a phase on · one phase |
| `tail -f /var/log/vanityhost-install.log` | install.sh's log |
| `sudo phases/NN-name.sh -c config.toml apply` | run a phase (idempotent) |
| `sudo phases/NN-name.sh -c config.toml confirm` | 02/03/04: keep the change (from a new SSH session; 04: over the tunnel) |
| `sudo phases/NN-name.sh -c config.toml status` | 02–10: what the phase manages, pending/confirmed (`01-base` has `apply` only) |
| `sudo phases/07-roles.sh -c config.toml refresh-canary` | monthly: security updates for the canary |
| `python3 -I lib/lockhoney.py` · `--check` | after editing roles/honey/constraints.txt: regenerate requirements.lock (every wheel's sha256 from PyPI) · verify it matches, offline (SR-23) |
| `sudo phases/10-selftest.sh -c config.toml apply` | the passive self-test (safe anywhere): `N passed, 0 failed` |
| `sudo phases/10-selftest.sh -c config.toml apply --report-only` | health check: the passive self-test, writes nothing (safe on production) |
| `sudo phases/10-selftest.sh -c config.toml status` | the last self-test results (`/run/vanityhost-selftest.txt`) |
| `incus exec <c> -- systemd-analyze cat-config systemd/system/service.d` | verify global Option B `service.d/zzzz-nnp.conf` (`NoNewPrivileges=yes`) sorts after `zzz-lxc-service.conf` (Decision 59) |
| `sudo phases/10-selftest.sh -c config.toml redteam` | the red-team round: **raises real alerts**; refused unless defcon is in `--dry-run` or `VH_SELFTEST_PAGES_OK=1` |
| `incus exec <logmon> -- runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /dev/null` | verify `defcon.toml` loads (or `--replay LOGFILE` to score a log without sending alerts) |
| `incus exec <logmon> -- cat /var/lib/defcon/offsets.json` | (defcon ≥ 0.5.0) where defcon is in every log; a restart resumes there. Deleting it: the next start skips to the end of every log |
| `incus exec <logmon> -- grep -A6 expected_accounts /etc/defcon/defcon.toml` | (defcon ≥ 0.5.0) the accounts the phases create, which log as `user-added-expected` instead of paging |
| `incus exec <c> -- grep resumeInterval /etc/rsyslog.d/50-forward.conf` | rsyslog forward retry interval & backoff cap (`[logging.forward].resume_interval_s` / `resume_interval_max_s`, defaults 2 s / 30 s) |
| `sudo phases/12-updates.sh -c config.toml status` | container updates: pending security updates per role (and since when), last applied, host reboot required |
| `sudo phases/12-updates.sh -c config.toml run` | run the container updates now (www, ns, znc, then logmon; canary/honey counted only) |
| `journalctl -t vh-updates -n 20` | the update run's syslog lines (what defcon reads) |
| `sudo phases/13-disk.sh -c config.toml status` | disk: per filesystem % used, inodes, fill date (live growth), active disk alerts |
| `sudo phases/13-disk.sh -c config.toml check` | run the disk check now and print its MEAS/WARN/CRIT/CLEAR lines; a fixed disk alert clears on this run |
| `sudo phases/14-integrity.sh -c config.toml status` | file integrity: audit rules locked?, loaded = installed (else a reboot is pending), AIDE timer, last night's run |
| `sudo phases/14-integrity.sh -c config.toml check` | run AIDE now; prints ACCEPTED (dpkg-verified) / CHANGED lines (CHANGED pages aide-diff) |
| `sudo ausearch -k vh-sudo:www -i --start today` | the audit records behind a `file-changed` alert (key = `vh-<group>:<where>`) |
| `sudo journalctl -t vh-aide --since today` | last night's AIDE verdicts |
| `journalctl -t vh-disk -n 20` | the disk check's syslog lines (what defcon reads) |
| `cat /var/lib/vanityhost/state` | which phases have completed |

## The digest (workstation; [digest.md](digest.md))

| Command | What it does |
|---|---|
| `tools/install-digest.sh [--name NAME] [--at HH:MM] [--enable]` | install or update vh-digest for one cluster (your user, no sudo; config kept) |
| `vh-digest --config ~/.config/vh-digest/NAME.toml --dry-run` | yesterday's digest, printed, not posted |
| `vh-digest --config … --date 2026-12-02 --no-pull --no-llm` | a given day, from what's already pulled, template prose |
| `systemctl --user list-timers 'vh-digest*'` | when it runs next |
| `journalctl --user -u vh-digest-NAME -n 20` | the last run's messages |
| `ls ~/vh-digest/digests/` | every digest written |
| `cat ~/.local/state/vh-digest/latest.txt` | latest digest written atomically (date, highest DEFCON header, styled prose, facts block) |
| `python3 -I components/digest/test_digest.py` | the offline test (no network, no model) |

## Backup ([install.md#11-backup](install.md#11-backup), restore: [sysop.md#restore](sysop.md#restore))

| Command | What it does |
|---|---|
| `sudo phases/11-backup.sh -c config.toml apply` | (host) the export timer, the pull user, the sealed export (`[backup].enabled`) |
| `sudo phases/11-backup.sh -c config.toml export` · `status` | (host) export now · timer, current export, recipients |
| `journalctl -t vh-backup-export -n 5` | (host) the last exports: `ok …` or `FAILED <part>: …` |
| `python3 -m json.tool /etc/vanityhost/backup-roles.json` | (host) what the export takes from each manifest role: paths, database dump, `[[secrets]]` host files (`vh-backup-roles`) |
| `tools/install-backup.sh --name NAME [--yubikey] [--enable]` | (puller) install vh-backup + the pinned restic for this architecture (your user, no sudo) |
| `vh-backup --config ~/.config/vh-backup/NAME.toml init` · `run` · `status` | (puller) create the repository (and the copy) · pull and store now · the last good run, error, check |
| `vh-backup --config … restore --to /tmp/r [--snapshot ID] --secrets IDENTITY` | (puller) restore and check a snapshot; with an identity (YubiKey stub or paper key file) decrypt the secrets into `/tmp/r/secrets` |
| `restic -r REPO snapshots` · `diff A B` · `snapshots --tag anomaly` | (puller, with `RESTIC_PASSWORD_FILE`) the history · what changed · the anomaly snapshots |
| `age-plugin-yubikey --list` | (workstation, YubiKey in) the YubiKey's recipient for `[backup].recipients_file` |
| `sudo phases/restore.sh -c CONFIG files --from DIR` | (new server, before install.sh) the config files and host secrets back |
| `sudo phases/restore.sh -c CONFIG apply --from DIR` | (after install.sh) site, Caddy data, zone (serial raised), ZNC, alerts file, summaries |
| `python3 -I components/backup/test_backup.py` · `lab/test-backup.sh` · `roles/ircbot/tests/backup.sh` | the offline tests · the lab cases · a manifest role's files and SQLite database |
| `python3 -I lib/roles.py check [NAME]` · `list` | validate the role manifests (roles/*/manifest.toml; `_template` for the skeleton) · their install order |
| `tools/new-role NAME [--public] [--db E] [--nesting R] [--apparmor] [--dry-run]` | a new role from roles/_template; prints its TODO list ([role-developer-guide.md](role-developer-guide.md)) |
| `VH_TEST_DEFCON_TOML=build/r/logmon/etc/defcon/defcon.toml python3 -I tools/test-roles.py` | the manifest validator, new-role and the rule-sample replay (offline; needs a built defcon and a render) |

### tarpit

*(Last updated: 2026-12-12T22:53:00-05:00.)*

| Command | What it does |
|---|---|
| `python3 -I tools/tarpit-ports -c config.toml --date YYYY-MM-DD` | preview this period's fixed + rotating tarpit ports (JSON) |
| `python3 -I tools/tarpit-ports -c config.toml -o /var/lib/vanityhost/tarpit-ports.json --nft-out /etc/nftables.d/tarpit-ports.nft` | write current rotating ports atomically for host nftables and container |
| `python3 -I tools/tarpit-ports -c config.toml --check /var/lib/vanityhost/tarpit-ports.json` | verify installed ports match the current period (exit 1 on rotation drift) |
| `incus exec tarpit -- systemctl status tarpit.service` | check `tarssh` status and sandboxed PID |
| `incus exec tarpit -- journalctl -u tarpit.service -n 30 --no-pager` | inspect recent `tarssh` `--log-format kv` lines |
| `sudo /usr/local/sbin/vh-tarpit-rotate` | (host) rotate tarpit ports & atomically refill `ip edge_nat tarpit_ports` |
| `incus exec logmon -- /usr/local/bin/vh-tarpit-spool [YYYY-MM-DD]` | write daily tarpit spool file (`<= 100,000` lines) for `vh-digest` |
| `python3 -I tools/test-tarpit-ports.py` | run offline unit tests for rotating port selection |

| `python3 -I tools/role-rule-samples.py components/defcon/target/release/defcon build/r/logmon/etc/defcon/defcon.toml` | replay every role rule's `samples` through defcon (also in the security gate) |
| `sudo /usr/local/sbin/vh-ct-update --pins-only` | (host) the pin-age check alone: PIN-STALE / PIN-OK lines |
| `python3 -I tools/test-sshkeys.py` | lib/sshkeys.py (the forced-command key parser of 08, 09, 11) against real ssh-keygen keys (SR-26, SR-35) |
| `tools/security-gate.sh` · `tools/security-gate.sh --pip-audit-in-lab` | the pre-release security gate (offline) · plus pip-audit of the OpenCanary venv in the lab VM (crash has none; the lab must be running) |
| `/usr/local/bin/defcon --config /etc/defcon/defcon.toml --programs` | (logmon) the rule programs and the `bound PROG SENDERS` lines: who may log as a trusted program (runbook#log-forgery) |

Further reading: [security.md](security.md) (the current security posture: boundaries, controls and
their tests, residual risks) · [architecture.md](architecture.md) (components, networks and the log path, with a diagram).

Packaging a new container role: [role-developer-guide.md](role-developer-guide.md).

### ircbot

| Command | What it does |
|---|---|
| `incus exec ircbot -- systemctl status ircbot` | primary IRC bot service (backnet + `vhpircbot`) |
| `incus exec ircbot-fetch -- systemctl status ircbot-fetch` | URL title fetcher service (`vhpircbot` only) |
| `incus exec logmon -- tail -n 30 /var/log/remote/ircbot/ircbot.log` | `ircbot` logs on `logmon` |
| `incus exec logmon -- tail -n 30 /var/log/remote/ircbot-fetch/ircbot-fetch.log` | `ircbot-fetch` logs on `logmon` |
| `roles/ircbot/tests/lab.sh` | full two-container lab VM test for `ircbot` |
