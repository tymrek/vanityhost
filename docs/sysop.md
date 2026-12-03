# Operating a vanityhost host

Day-to-day operation after [install.md](install.md). Commands are summarised in
[cheatsheet.md](cheatsheet.md); what to do when something fires is in
[runbook.md](runbook.md); moving a site or an entire host is in
[migration.md](migration.md).

## clusterwatch

clusterwatch is the desktop log viewer for the operator's workstation
(`components/clusterwatch`, Rust/egui). One tab per source, each fed by a read-only
viewer on the host over SSH:

| Tab | Command on the host | Runs |
|---|---|---|
| Web · www | `weblog -w` | streams (200 lines, then live) |
| Telescope · host | `scopelog` | streams |
| Honeypot · honey | `honeylog` | streams |
| defcon · logmon | `defconlog` | streams |
| Attack check | `attackcheck 10` | every 60 s |
| DNS · ns | `dnscheck` | every 300 s |

Tabs light up on new activity (red for problems, cleared once viewed). The status bar
shows WireGuard, the DEFCON level and disk use from logmon's heartbeat. Lines can be
selected (shift-click for ranges, sweep with the mouse) and go to the clipboard and X
PRIMARY; URLs are underlined (right-click opens or copies); each tab follows new lines
until you scroll away (Home/End/PgUp/PgDn/arrows).

**Settings** come from a config file read at startup: `--config FILE`, else
`~/.config/clusterwatch/config.toml`. Every key is in
[config-reference.md](config-reference.md#clusterwatch). Without a config file clusterwatch
exits (it never guesses where to connect). The repository has
`components/clusterwatch/clusterwatch.example.toml`; keep your real values in the
git-ignored `components/clusterwatch/clusterwatch.toml`.

**Install** on the workstation: `tools/install-clusterwatch.sh` builds from
`components/clusterwatch`, puts `clusterwatch.toml` in `~/.config/clusterwatch/config.toml`
if that file doesn't exist yet (never overwriting it), checks the build with
`clusterwatch --check 10` and installs `/usr/local/bin/clusterwatch` (sudo; `.new` then
`mv`).

**Check a config** without opening a window:

    clusterwatch --check 10        # runs every tab once (streams for 10 s)

It prints each line as `<tab>⇥<line>`, then one `SUMMARY` line per tab:
`SUMMARY⇥<tab>⇥<lines>⇥<state>⇥<detail>`, where state is

- `OK` — lines arrived;
- `QUIET` — connected (ssh logged in), nothing to show: a stream with no recent activity,
  or a command that exited cleanly without output. Fine.
- `FAIL` — no connection (ssh exited 255, or hadn't logged in by the end: tunnel down or
  stalled), or the viewer failed (non-zero exit: `vh-view: not allowed`, a sudo error, a
  script error). The detail shows the error.

Exit 0 when no tab FAILed, 1 otherwise. A tab with no lines is given at least 12 s.
`tools/install-clusterwatch.sh` refuses to install only on FAIL.

**Source of truth:** `components/clusterwatch` in this repository (imported with its
history, scrubbed of production values). `~/Rust/clusterwatch` on crash is an older copy.

## The viewer user and vh-view

clusterwatch logs in as the restricted **viewer user** (`[viewers].user`, default
`viewer`), not as the admin. That account:

- logs in with SSH keys only (no password: `*` in shadow), over WireGuard or break-glass
  like any SSH login (sshd `AllowUsers` lists it next to the admin user);
- has no groups and a home (`/home/viewer`, `.ssh`, `authorized_keys`) owned by root: it
  can't change its own keys or leave files behind;
- can only run `/usr/local/bin/vh-view`: every key in its `authorized_keys` carries
  `restrict,command="/usr/local/bin/vh-view"`, so there is no shell, no pty, no port
  forwarding, and the command the client sends is only a request.

`vh-view` accepts exactly:

    weblog [-w] [-n N]    scopelog [-n N]    honeylog [-n N]    defconlog [-n N]
    attackcheck [N]       dnscheck

(N up to 6 digits; only the viewers installed on that host; only letters, digits, spaces
and `-`), and runs it as root through `sudo -n` (sudoers.d/viewers lists the same six).
Anything else is refused with `vh-view: not allowed: …` and logged at `auth.warning`
with tag `vh-view` — see [runbook.md#vh-view-refused](runbook.md#vh-view-refused).

**Adding or removing a key:** edit `[viewers].authorized_keys_file` on the host (one bare
public key per line; no options: the phase adds them and refuses lines that carry their
own), then `sudo phases/09-viewers.sh -c config.toml apply`.

**Who did what:** refusals are in the host journal and forwarded to logmon
(`journalctl -t vh-view`); every viewer run is an `sshd` login of `viewer` in the auth log.

## Health check: 10-selftest --report-only

    sudo phases/10-selftest.sh -c config.toml apply --report-only

Runs the passive self-test (`tests/passive`: firewall, access, containers, the log pipeline,
defcon, services) and **writes nothing**: no state line, no results file. Safe to run on a
production host any time, e.g. after maintenance or before a change. It ends with
`report only: healthy; nothing recorded` (exit 0) or the FAIL lines (exit 1; see
[troubleshooting.md#selftest](troubleshooting.md#selftest)). The checks themselves log a
heartbeat from every host, one refused vh-view request (auth log) and refresh defcon's
heartbeat file, as the timers would. On a host installed before a check's feature existed
(e.g. production before the canary fix set), that check reports FAIL: a difference from
the vanityhost config, not necessarily a fault.

## DEFCON levels and doctrine

`defcon` (`components/defcon`, installed into the `logmon` container by `08-defcon`) tails
`[logging].remote_dir` (`<host>/<program>.log`), evaluates pure regex/JSON rules, writes
hourly JSONL summaries to `[defcon].out_dir`, maintains `[defcon].state_dir`/level, and
pages over Discord and ntfy using `[secrets].alerts_file` (inside `logmon`). Every alert
carries its runbook anchor (`docs/runbook.md#<rule>`).

| Level | Doctrine | Delivery | Repeat / escalation | Triggers in `components/defcon` |
|---|---|---|---|---|
| **DEFCON 1** | Confirmed compromise — **rebuild on a clean server**, never clean up in place | Discord `@everyone` + ntfy priority 5 | Every `[defcon].d1_repeat_minutes` (5 min) until ✅ | `ssh-login-untrusted`, `canary-hit`, `honey-internal` |
| **DEFCON 2** | Investigate now | Discord user mention + ntfy priority 4 | Every `[defcon].d2_repeat_minutes` (30 min); escalates to ntfy priority 5 after `[defcon].d2_escalate_minutes` (60 min), until ✅ | `internal-blocked` (container unicast `FWD-DROP`), `canary-egress` (`CANARY-OUT`), `honeypot-egress` (`HONEY-OUT` outside `[defcon].honey_out_ignore_ports`), `ssh-fail-untrusted`, `user-added`, `host-silence`, `log-silence`, `dns-primary-down` |
| **DEFCON 3** | Notable | Batched into one Discord summary every `[defcon].batch_minutes` (15 min); no mention, no ntfy | Suppressed for `[defcon].suppress_hours` (6 h) once sent | `internal-blocked` (WireGuard/non-container internal source), `telescope-surge`, `dns-flood`, `dns-refused-burst`, `dns-secondary-stale`, `dns-xfer-fail`, `sudo-fail`, `znc-auth-fail`, `multi-vector`, `web-probe-burst`, `web-5xx-burst`, `web-4xx-burst`, `honey-brute` |
| **DEFCON 4** | Hostile, routine | Not paged; hourly summaries only | — | `scanner`, `ssh-fail-trusted`, `dns-axfr-denied`, `dns-secondary-unreachable`, `web-probe`, `web-5xx`, `honey-login`, `honey-touch` |
| **DEFCON 5** | Normal | Not paged; hourly summaries only | — | `telescope`, `fwd-drop`, `ssh-login`, `dns-axfr-ok`, `web-4xx`, `web-crawler`, `web-ok`, `honey-test` |

**Acknowledging and suppression:** defcon adds a ✅ reaction to every DEFCON 1/2 Discord
page. Reacting ✅ as `discord_user` (polled every `[defcon].ack_poll_seconds`, default 30 s,
across the incident's last 3 messages) closes the open incident, posts `✅ acknowledged`,
and suppresses the same `(rule, key)` at that level or better for `[defcon].suppress_hours`
(default 6 h). A more severe (lower-numbered) level breaks suppression immediately. A
repeat that pages nobody (its incident still open, or its key suppressed) is written to
defcon's journal as a `counted` line with the running total, at most once a minute per key
(defcon ≥ 0.4.3; [runbook.md#counted](runbook.md#counted)). Full response steps for every
rule: [runbook.md](runbook.md).

**Trust lists:** defcon has no built-in `trusted` list; `08-defcon` renders `trusted`
(`[admin].home_ip`, the `[wireguard].address` subnet, `[backnet].cidr`, `127.0.0.0/8`, and
`[defcon].extra_trusted`), `internal` (`[backnet].cidr`, `[honeynet].cidr`, the WireGuard
subnet) and `containers` (`[backnet].cidr`, `[honeynet].cidr`) explicitly into
`/etc/defcon/defcon.toml`.

**Current level and inspection:** `[defcon].state_dir`/level holds the lowest open incident
level (`1` or `2`), `3` while a DEFCON 3 batch is pending or within an hour of the last
DEFCON 3 event, and `5` otherwise.

    sudo phases/08-defcon.sh -c config.toml status              # unit state, level, heartbeat
    defconlog                                                   # live defcon journal on logmon
    incus exec <logmon> -- runuser -u defcon -- /usr/local/bin/defcon \
        --config /etc/defcon/defcon.toml --replay /dev/null     # validate config without alerting

`defcon` accepts `[--config FILE] [--dry-run] [--test LEVEL]` (injects a fake level 1–3
event at startup) and `[--config FILE] --replay LOGFILE` (runs rules over a log file and
prints counts without sending alerts). Setting `[defcon].dry_run = true` runs `defcon.service`
with `--dry-run`.

A full written DEFCON 1 rebuild runbook, host-side AIDE file-integrity monitoring covering
container root filesystems, and auditd-watched decoy credential files are planned but not
yet built ([ROADMAP.md#defcon-doctrine-decided-2026-12-01-defcon-041](ROADMAP.md#defcon-doctrine-decided-2026-12-01-defcon-041)).

## The digest

`vh-digest` (`components/digest/vh-digest`) runs on the **operator's workstation**, not on
the host. Once a day (via a systemd user timer with `Persistent=true`), it pulls defcon's
hourly summaries and heartbeat from `logmon` over WireGuard via read-only `rsync`, computes
all numbers locally, writes `digest-<day>.md` to `digest_dir`, and optionally posts to a
Discord webhook (`webhook_file`).

- **Host-side pull access (`08-defcon`):** put the workstation's bare public key(s) in
  `[defcon].pull_authorized_keys_file` on the host, ensure `[wireguard.forward].logmon_ssh`
  is `true`, and run `sudo ./install.sh -c config.toml --only 08`. `08-defcon` creates
  `[defcon].pull_user` (default `spool`) in `logmon` with keys forced to
  `restrict,command="/usr/bin/rrsync -ro <[defcon].out_dir>"`.
- **Prose generation:** `[llm].provider` defaults to `"none"` (deterministic plain-text
  template; nothing leaves the workstation). `ollama`, `openai-compatible` and `anthropic`
  are opt-in and receive only aggregated counts, rule names and validated IP addresses —
  never raw log lines, URIs or attacker-controlled text.

Commands on the workstation (no sudo):

    tools/install-digest.sh --name mycluster [--at HH:MM] [--enable]
    vh-digest --config ~/.config/vh-digest/mycluster.toml --dry-run
    vh-digest [--config FILE] [--date YYYY-MM-DD] [--dry-run] [--no-pull] [--no-llm]
    python3 -I components/digest/test_digest.py

Full setup, config keys and troubleshooting: [digest.md](digest.md) and
[troubleshooting.md#the-digest](troubleshooting.md#the-digest).

## Snapshots and retention

**Incus snapshots (`05-incus`):** the `default` profile sets `snapshots.schedule`
(`[incus].snapshot_schedule`, default `"@daily"`), `snapshots.expiry`
(`[incus].snapshot_expiry`, default `"7d"`), and `boot.autostart` (`[incus].autostart`) on
the `dir` storage pool (`[incus].storage_pool`). Every container inherits this profile.
Because `dir` storage copies whole container root filesystems per snapshot, snapshots live
on the host's root filesystem — they are local rollback points, not backups, and log caps
below are required to keep snapshots from filling the disk.

    sudo phases/05-incus.sh -c config.toml status
    incus snapshot list <container>
    incus snapshot create <container> <snapshot-name>

**Log and summary retention:**

| Scope | Path / target | Policy keys | Defaults |
|---|---|---|---|
| Local journald (host + every container) | `/etc/systemd/journald.conf.d/size.conf` | `[logging.local].journal_max_use` | `200M` |
| Local syslog (host + every container) | `/etc/logrotate.d/rsyslog`, `logrotate.timer` | `[logging.local].rotate_files`, `frequency`, `maxsize`, `rotate`, `compress`, `logrotate_timer` | daily, `100M`, keep `3`, compressed, checked `hourly` |
| Central logs on `logmon` | `/etc/logrotate.d/remote` (`[logging].remote_dir/*/*.log`) | `[logging.receive_rotate].frequency`, `maxsize`, `rotate`, `compress` | daily, `500M`, keep `30`, compressed |
| Caddy access log on `www` | `[site.access_log].path` | `[site.access_log].roll_size`, `roll_keep` | `50MiB`, keep `10` |
| defcon hourly summaries on `logmon` | `[defcon].out_dir/defcon-YYYY-MM-DD.jsonl` | `[defcon].keep_days` | `30` days (pruned by defcon) |

`defcon-heartbeat` runs every `[defcon.heartbeat].interval` (default `2min`) and writes
`disk_pct` (host `/`) and `remote_logs_mb` (`[logging].remote_dir`) into
`[defcon].out_dir/heartbeat`.

## Adding a site

Today (v0.1), vanityhost configures **one static site per host** under `[site]` (served by
Caddy in `[roles.www].name`, with one BIND hidden-primary zone `/var/lib/bind/db.<domain>`
in `[roles.ns].name` when `[roles.ns].enabled` is `true`).

- **Site files:** `07-roles` creates `[site].web_root` (`root:root 0755`) inside the `www`
  container and never overwrites its contents. Copy or update static files directly into
  `[site].web_root` inside `[roles.www].name`.
- **Site and DNS settings:** edit `[site]` (`domain`, `canonical`, `apex_redirect`,
  `acme_email`, `tls`, `web_root`, `encode`, `strip_server_header`, `[site.headers]`,
  `[site.svg].content_security_policy`, `[site.access_log]`) and `[dns]` (including
  `[dns].extra` for additional verbatim records) in `config.toml`, then apply:

      python3 -I -B lib/config.py check config.toml
      sudo ./install.sh -c config.toml --only 07

  `07-roles` validates the `Caddyfile` (`caddy validate`) and zone (`named-checkconf` and
  `named-checkzone`) before reloading, restores the previous file on failure, and bumps
  the SOA serial automatically whenever zone contents change.

Multiple sites per host (`[[sites]]`, shared public IPs, per-site Incus volumes, FTPS
upload via unFTP and PostgreSQL) are planned for M2
([ROADMAP.md#m2--v02-shared-ips-more-sites-database-upload](ROADMAP.md#m2--v02-shared-ips-more-sites-database-upload));
CMS containers (WordPress, Drupal, Joomla) are planned for M3
([ROADMAP.md#m3--v03-cms-containers](ROADMAP.md#m3--v03-cms-containers)); automated site
migration is planned ([ROADMAP.md#later--site-migration-tool](ROADMAP.md#later--site-migration-tool)
and [migration.md](migration.md)).

## Adding a WireGuard peer

Never edit `/etc/wireguard/<interface>.conf` directly and never run `systemctl reload
wg-quick@<interface>`: Debian's reload runs `wg syncconf` with `wg-quick strip`, which
drops the `PostUp`-loaded private key and kills the tunnel (`04-wireguard` masks
`ExecReload=` via a drop-in to prevent this). All peer changes go through `04-wireguard`.

1. **Generate keys on the new peer** (keep its private key on the peer).
2. **Add a `[[wireguard.peers]]` entry** to `config.toml` with a unique `name`, the peer's
   32-byte base64 `public_key`, and an unused `/32` `address` inside the
   `[wireguard].address` subnet (not equal to `[wireguard].address`).
3. **Validate the config:**

       python3 -I -B lib/config.py check config.toml

4. **Apply and confirm over the tunnel:** keep your current SSH session open and run:

       sudo ./install.sh -c config.toml --only 04

   `install.sh` applies the pending WireGuard config under the `[firewall].confirm_timeout_s`
   rollback timer, prints the host's public key, and exits 3. Within the timeout, open a
   **new** SSH session **over the WireGuard tunnel** (to the host's `[wireguard].address`
   IP) and run the same command again (or `sudo phases/04-wireguard.sh -c config.toml
   confirm`). Handing the interface over to `wg-quick@<interface>` causes a brief stall
   while peers re-handshake.
5. **Configure the peer client:** set its private key, `Address` (the peer's `/32`), host
   public key (from `04-wireguard` output or `wg show <interface> public-key`), `Endpoint`
   (`<endpoint_ip>:<listen_port>` from `[wireguard]`), and `AllowedIPs` (the
   `[wireguard].address` subnet and `[backnet].cidr`).
6. **Optional viewer or digest access:** if the new peer will run `clusterwatch`, add its
   SSH public key to `[viewers].authorized_keys_file` and re-run `09-viewers`; if it will
   run `vh-digest`, add its key to `[defcon].pull_authorized_keys_file` and re-run
   `08-defcon`.

**Removing a peer:** delete its `[[wireguard.peers]]` block from `config.toml` and run the
same `04-wireguard` apply and confirm over the tunnel.

**Reachability:** `[wireguard.forward]` (`ssh_to_host`, `znc`, `logmon_ssh`, `ping`)
applies to the entire `[wireguard].interface` (all peers can also reach the internal
canary). Per-peer `role = "viewer"` firewall and sshd restrictions are planned for P2
([ROADMAP.md#p2--customer-console-after-p1](ROADMAP.md#p2--customer-console-after-p1)).

## Upgrades

- **Host OS packages:** `01-base` enables `unattended-upgrades` via
  `/etc/apt/apt.conf.d/20auto-upgrades` when `[host].unattended_upgrades` is `true` and
  enables `apt-daily-upgrade.timer`. Run routine Debian updates on the host as usual and
  reboot when kernel updates require it.
- **Backnet containers (`www`, `ns`, `logmon`, `znc`):** `07-roles` installs Debian
  packages (including Debian's `caddy`, unpinned within the `2.6.` series — `07-roles`
  fails if `caddy version` leaves `2.6.`). `phases/ct.sh` does not install
  `unattended-upgrades` in containers; upgrade container packages inside each container
  with `incus exec <container> -- apt-get update` and `apt-get upgrade` (or `full-upgrade`).
- **Internal canary (`canary`):** the canary has no egress and its `apt-daily.timer` /
  `apt-daily-upgrade.timer` are masked. Run **monthly**:

      sudo phases/07-roles.sh -c config.toml refresh-canary

  This stops OpenCanary, moves the canary temporarily to a dynamic backnet address, runs
  `apt-get update` and `apt-get full-upgrade`, returns it to `[roles.canary].backnet_ip`,
  and re-verifies the OpenCanary venv, configs and listeners.
- **Public honeypot (`honey`) and OpenCanary venv (`honey` and `canary`):** OpenCanary is
  pinned to `[honey].version` in a Python 3.13 venv at `[honey].install_dir` matching
  `[honey].constraints` (`roles/honey/constraints.txt`) exactly. To upgrade OpenCanary,
  test the new freeze in the lab, update `roles/honey/constraints.txt` and
  `[honey].version`, and run `sudo phases/07-roles.sh -c config.toml apply` (which
  temporarily moves `honey`/`canary` for provisioning, rebuilds the venv, verifies the
  exact `pip freeze`, removes `/root/.cache/pip`, and returns the container to its locked
  network). There is no `refresh-honey` subcommand for routine Debian OS package upgrades
  inside `honey` today.
- **defcon (`components/defcon`):** build from a clean git commit on your workstation
  (note that binaries built on a newer distro may require a newer glibc than Debian 13):

      tools/build-defcon.sh [--src DIR] [--fixset DIR] [--tarballs DIR]

  Copy `components/defcon/target/release/defcon` to `[defcon].binary_file` on the host,
  update `[defcon].binary_sha256` (and `[defcon].binary_file` if the version changed) in
  `config.toml`, and run `sudo ./install.sh -c config.toml --only 08`. `08-defcon` checks
  the sha256, pushes `defcon.new` and moves it into place, validates with `--replay
  /dev/null`, and restarts `defcon.service` (restoring `defcon.prev` on failure).
- **vanityhost scripts, templates and viewers:** pull the updated checkout on the host and
  re-run `sudo ./install.sh -c config.toml`. Phases are idempotent; `install.sh` stops for
  a confirm only when 02, 03 or 04 actually change, and finishes with `10-selftest`.
- **Workstation tools:**
  - clusterwatch: `tools/install-clusterwatch.sh [--config FILE] [--no-install]` (builds
    from `components/clusterwatch`, runs `clusterwatch --check 10`, installs via `.new` +
    `mv`, keeps `~/.config/clusterwatch/config.toml`).
  - vh-digest: `tools/install-digest.sh [--name NAME] [--at HH:MM] [--enable]` (replaces
    `~/.local/bin/vh-digest` and the user units; leaves `~/.config/vh-digest/<NAME>.toml`
    untouched).

## Backup and restore

**There is no automated off-box backup tool in vanityhost yet.** Off-box backups and tested
restores are planned ([ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2](ROADMAP.md#p1--first-customer-pilot-between-m1-and-m2)
and [ROADMAP.md#defcon-doctrine-decided-2026-12-01-defcon-041](ROADMAP.md#defcon-doctrine-decided-2026-12-01-defcon-041)).
Incus snapshots live on the same host disk and do not protect against host loss or
compromise.

**What to back up off-box yourself today:**

- **Configuration (git-ignored):** the host's `config.toml` (generated once by
  `tools/new-config`; keep it and never regenerate it for the same host), `private.toml` /
  `docs/private/`, and workstation configs (`~/.config/clusterwatch/config.toml`,
  `~/.config/vh-digest/*.toml`).
- **Secrets (never in `config.toml` or git):** `[wireguard].private_key_file`,
  `[secrets].alerts_file` (inside `logmon`), `[secrets].znc_config_file` (plus live edits
  in `[roles.znc].datadir/configs/znc.conf` and `znc.pem` inside the `znc` container),
  `[secrets].honey_creds_file`, `[viewers].authorized_keys_file`, and
  `[defcon].pull_authorized_keys_file`.
- **Site content and logs:** `[site].web_root` inside `[roles.www].name` (Caddy ACME
  certificates can be re-issued on rebuild, subject to CA rate limits), and
  `[logging].remote_dir` / `[defcon].out_dir` in `logmon` (`vh-digest` already mirrors
  `[defcon].out_dir` into `local_dir` on the workstation).

**Restore / rebuild:** on a clean Debian 13 server, place `config.toml`, the secrets files,
the authorized keys files and the pinned defcon binary (`[defcon].binary_file`), run
`sudo ./install.sh -c config.toml` ([install.md](install.md)), restore `[site].web_root`
content, verify `sudo phases/10-selftest.sh -c config.toml apply --report-only`, and point
DNS to the restored host. After a **DEFCON 1** compromise, do not restore keys or secrets
from the compromised host — rotate every secret and rebuild clean
([runbook.md#what-defcon-1-means-for-you-in-every-case](runbook.md#what-defcon-1-means-for-you-in-every-case)).
