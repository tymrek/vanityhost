# Operating a vanityhost host

Day-to-day operation after [install.md](install.md). Commands are summarised in
[cheatsheet.md](cheatsheet.md); what to do when something fires is in
[runbook.md](runbook.md); moving a site or an entire host is in
[migration.md](migration.md).

## YaLt (formerly clusterwatch)

**YaLt** ("Yet another Log tool", <https://github.com/tymrek/YaLt>, Rust/egui) is the
standalone desktop log viewer for the operator's workstation (split out from
`components/clusterwatch`). With the vanityhost profile
([docs/profiles/vanityhost.toml](https://github.com/tymrek/YaLt/blob/main/docs/profiles/vanityhost.toml)
in the YaLt repository), it opens one tab per source, each fed by a read-only viewer on the host
over SSH:

| Tab | Command on the host | Runs |
|---|---|---|
| Web · www | `weblog -w` | streams (200 lines, then live) |
| Telescope · host | `scopelog` | streams |
| Honeypot · honey | `honeylog` | streams |
| defcon · logmon | `defconlog` | streams |
| Attack check | `attackcheck 10` | every 60 s |
| DNS · ns | `dnscheck` | every 300 s |
| Digest | local `digest_file` (optional) | mtime poll every 60 s (hidden when unset) |

Tabs light up on new activity (red for problems, cleared once viewed; the optional
**Digest** tab turns red when a new digest has DEFCON 3 or worse and shows both the
styled prose and plain facts block, never displaying a half-written file). When a streaming
SSH connection drops and reconnects, YaLt skips the overlapping `-n 20` backlog
lines already shown, inserts a single dim `--- reconnected ---` marker line (without
bumping unread counts), and appends only lines that arrived during the gap or after.
The status bar shows WireGuard, the DEFCON level and disk use from logmon's heartbeat.
Lines can be selected (shift-click for ranges, sweep with the mouse) and go to the
clipboard and X PRIMARY; URLs are underlined (right-click opens or copies); each tab
follows new lines until you scroll away (Home/End/PgUp/PgDn/arrows).

**Settings** come from a config file read at startup: `--config FILE`, else
`~/.config/yalt/yalt.toml` (falling back once to the legacy
`~/.config/clusterwatch/config.toml` with a stderr notice). Every key is documented in the
YaLt repository (and [config-reference.md](config-reference.md#clusterwatch) for legacy
keys). Without a config file YaLt exits (it never guesses where to connect). Use the
vanityhost profile
([docs/profiles/vanityhost.toml](https://github.com/tymrek/YaLt/blob/main/docs/profiles/vanityhost.toml))
for the six viewers above.

> **Migrating an old `clusterwatch` config:** copying an old `clusterwatch` config verbatim gives
> generic tabs (no `[[tabs]]` entries), and running `sed` on `^title` renames every tab's `title`
> too. **Append the `[[tabs]]` from the profile; change only the top-level `title`.**

**Install** on the workstation: `tools/install-yalt.sh` downloads pinned YaLt **v0.2.0**
(`yalt-linux-x86_64`, SHA-256
`0218a7140ab763520c69f0f3ee344e9f1424a71790df65ba05fafcbd1e0d1a34`), verifies its SHA-256
(`sha256sum -c`), checks it with `yalt --check 10` (refusing to install on `FAIL`), installs
`/usr/local/bin/yalt` (sudo; `.new` then `mv`), and keeps `/usr/local/bin/clusterwatch` as a
deprecated symlink alias. For Windows (`yalt-windows-x86_64.exe` v0.2.0, SHA-256
`83786db6e7d8d19dad889e91909a7aa5b40d39059e16e387756f448f4013c380`), see
[customer.md §7 Windows](customer.md#7-windows).

**Check a config** without opening a window:

    yalt --check 10                # runs every tab once (streams for 10 s)

It prints each line as `<tab>⇥<line>`, then one `SUMMARY` line per tab:
`SUMMARY⇥<tab>⇥<lines>⇥<state>⇥<detail>`, where state is

- `OK` — lines arrived;
- `QUIET` — connected (ssh logged in), nothing to show: a stream with no recent activity,
  or a command that exited cleanly without output. Fine.
- `FAIL` — no connection (ssh exited 255, or hadn't logged in by the end: tunnel down or
  stalled), or the viewer failed (non-zero exit: `vh-view: not allowed`, a sudo error, a
  script error). The detail shows the error.

Exit 0 when no tab FAILed, 1 otherwise. A tab with no lines is given at least 12 s.
`tools/install-yalt.sh` refuses to install only on FAIL.

**Source of truth:** the standalone [YaLt](https://github.com/tymrek/YaLt) repository
(v0.2.0 pinned in `tools/install-yalt.sh`; profile at
[docs/profiles/vanityhost.toml](https://github.com/tymrek/YaLt/blob/main/docs/profiles/vanityhost.toml)).

## The viewer user and vh-view

YaLt logs in as the restricted **viewer user** (`[viewers].user`, default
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
all numbers locally, writes `digest-<day>.md` to `digest_dir`, atomically updates
`latest_file` (`~/.local/state/vh-digest/latest.txt`, with a `VH-DIGEST date=… defcon=… style=…`
header), and optionally posts to a Discord webhook (`webhook_file`).

- **Host-side pull access (`08-defcon`):** put the workstation's bare public key(s) in
  `[defcon].pull_authorized_keys_file` on the host, ensure `[wireguard.forward].logmon_ssh`
  is `true`, and run `sudo ./install.sh -c config.toml --only 08`. `08-defcon` creates
  `[defcon].pull_user` (default `spool`) in `logmon` with keys forced to
  `restrict,command="/usr/bin/rrsync -ro <[defcon].out_dir>"`.
- **Prose generation & styles:** `[llm].provider` defaults to `"none"` (deterministic plain-text
  template; nothing leaves the workstation). `ollama`, `openai-compatible` and `anthropic`
  are opt-in and receive only aggregated counts, rule names and validated IP addresses —
  never raw log lines, URIs or attacker-controlled text. `[llm].style` supports voice-based
  styles (`"shipping forecast"`, `"captain's log"`, `"noir detective"`, `"nature documentary"`,
  `"haiku"` headline) or `"random"` (deterministic per date from `[llm].styles`, never
  repeating two days running); if the model drops or alters any fact number, vh-digest falls
  back to plain template prose and says so in the footer.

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
Security updates inside the containers are 12-updates' job: every night at 03:30 (after the
snapshots) www, ns, znc and logmon get Debian's security updates; the canary and honey are
only counted (`refresh-canary` monthly; honey is rebuilt clean). Nothing reboots the host:
`host-reboot-pending` tells you when it needs one. See
[runbook.md#container-updates-behind](runbook.md#container-updates-behind).

13-disk watches it: every 15 minutes `vh-diskcheck` measures the filesystems and every
container's live rootfs and snapshots, and defcon alerts before the disk fills (the fill
date comes from live growth, so the snapshot ramp of the first week never alarms; a disk too
small for the retention raises `disk-steady-state`). See
[runbook.md#disk-space](runbook.md#disk-space).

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
6. **Optional viewer or digest access:** if the new peer will run `yalt` (formerly `clusterwatch`), add its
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
  - YaLt (formerly clusterwatch): `tools/install-yalt.sh [--config FILE] [--no-install]`
    (downloads the pinned YaLt release, verifies SHA-256, runs `yalt --check 10`, installs
    `/usr/local/bin/yalt` via `.new` + `mv`, keeps a deprecated `clusterwatch` symlink alias
    and leaves `~/.config/yalt/yalt.toml` untouched).
  - vh-digest: `tools/install-digest.sh [--name NAME] [--at HH:MM] [--enable]` (replaces
    `~/.local/bin/vh-digest` and the user units; leaves `~/.config/vh-digest/<NAME>.toml`
    untouched).

## File integrity: auditd and AIDE (14-integrity)

The host's auditd watches the files an intruder changes to stay (keys, accounts, sudoers,
PAM, units, cron, `/usr/local`, rsyslog, and per tree the firewall, `/etc/audit`, defcon's
configuration, the zones) on the host **and inside every container** (through its rootfs
path; the key `vh-<group>:<where>` names the tree). A write is a DEFCON 2 `file-changed`
within seconds, or a DEFCON 4 `file-changed-planned` while a phase, `vh-ct-update` or a dpkg
run on the host is working. At 04:30 `vh-aide` runs AIDE over the same paths plus
`/usr/bin`, `/usr/sbin`, `/etc/systemd` and `/etc/rsyslog.d`: what a package update explains
(dpkg verifies the checksum) is accepted, anything else is a DEFCON 2 `aide-diff`, once.
Nothing is installed in the containers.

- `sudo phases/14-integrity.sh -c config.toml status`: the lock, loaded vs installed rules,
  the timer, last night's run.
- `sudo ausearch -k vh-sudo:www -i --start today`: the full records for one group and tree.
- `sudo journalctl -t vh-aide --since today`: last night's verdicts.
- Changing a watched file by hand on purpose: expect the page, acknowledge it; better, make
  the change with the phase that owns the file.

### Changing the audit rules

The rules are **locked** (`-e 2`, the last line of `/etc/audit/rules.d/50-vanityhost.rules`):
until the next reboot nothing, not even root, can remove a watch, add one, or switch auditing
off. Every attempt is refused and pages (`audit-locked-change`, DEFCON 2). So a rule change
is a planned reboot:

1. Change the config (a new container, a renamed role, `[integrity]`) and run
   `sudo phases/14-integrity.sh -c config.toml apply`. It installs the new rules file and
   says `WARNING: the audit rules are locked ... they load at the next reboot`; the
   self-test's 88-integrity FAILs ("a reboot is pending") until then.
2. Tell yourself the reboot is planned (the host's `auditd-stopped` DEFCON 3 and the
   containers' `host-silence` while they start are expected), then `sudo reboot`.
3. After the reboot: `sudo phases/14-integrity.sh -c config.toml status` says the loaded
   watches equal the file; `sudo phases/10-selftest.sh -c config.toml` passes 88-integrity.

A container deleted and relaunched (`incus delete` + 07-roles) also needs this reboot: its
watches pointed at the old rootfs directory (`audit-rule-removed` says so).

## Backup and restore

The host exports every night; your puller keeps the history ([install.md#11-backup](install.md#11-backup),
[install.md#the-backup-puller-vh-backup](install.md#the-backup-puller-vh-backup); the design:
[design/backup.md](design/backup.md)). Incus snapshots are not a backup: they live on the same
disk.

**Daily:** nothing, while nothing alerts. The host's side alerts through defcon
([backup-export-failed](runbook.md#backup-export-failed), [backup-overdue](runbook.md#backup-overdue));
the puller's side posts its own ([backup-failed](runbook.md#backup-failed),
[backup-anomaly](runbook.md#backup-anomaly)). The digest shows `backup: last good …` when it
runs on the puller.

**Monthly:** `vh-backup --config ~/.config/vh-backup/<name>.toml status` (the last check
`ok`); a test restore of the latest snapshot into `/tmp` (step 1 below, with the YubiKey),
then `shred -u` the secrets. **Yearly:** the same with the paper key.

What's in the export, and what isn't: [install.md#11-backup](install.md#11-backup). Received
logs (`[logging].remote_dir`) are not backed up; after an incident, copy them as evidence
([runbook.md#defcon-1](runbook.md#defcon-1)). Also keep, outside the backup: the pinned defcon
binary (its source tarball is in `~/cluster_docs`), and for a YubiKey recipient the pinned
age-plugin-yubikey binary for the host.

## Restore

The same steps whether the old server died or you move to new hardware. On new hardware with
a new /29, edit the restored config first ([migration.md](migration.md), part B).

1. **On the puller** (or your workstation with the same config): restore a snapshot and decrypt
   its secrets with the YubiKey (or the paper key):

       vh-backup --config ~/.config/vh-backup/<name>.toml restore --to /tmp/r --secrets ~/.config/vh-backup/yubikey-identity.txt
       # a given snapshot: --snapshot ID (restic snapshots: see below); the default is latest

   It checks every file against the manifest, decrypts `secrets-*.age` into `/tmp/r/secrets/`
   (0700) and says that the directory holds every secret of the host.
2. **On the new server**, fresh Debian 13: clone vanityhost at the manifest's version
   (`grep '"vanityhost"' /tmp/r/manifest.json`), copy `/tmp/r` over (`rsync -a` over SSH, into a
   0700 directory, e.g. `/root/restore`), then put the files back before installing:

       sudo phases/restore.sh -c /root/restore/config/files/etc/vanityhost/backup/config.toml files --from /root/restore

   It puts the config copy, the WireGuard conf, the authorized-keys and recipients files and
   the host's secrets (the WireGuard private key, ZNC and honey secrets: 0600 root) back where
   the config names them; a different existing file is refused unless `--force`. Then place
   the pinned defcon binary at `[defcon].binary_file` (and the age-plugin-yubikey binary at
   `[backup].yubikey_plugin_file`). With the old WireGuard key back, your tunnel config works
   unchanged.
3. `sudo ./install.sh -c /etc/vanityhost/backup/config.toml` (the normal install, with its
   confirms; [install.md](install.md)).
4. Into the containers:

       sudo phases/restore.sh -c /etc/vanityhost/backup/config.toml apply --from /root/restore

   web_root with its owners and modes (refused if web_root holds something else, unless
   `--force`); Caddy's data (its ACME account and certificates: no new certificates, no CA
   rate limits); the zone, its serial raised to max(backup + 1, today's YYYYMMDD01, the
   installed + 1) so the secondaries take it, checked with `named-checkzone` and served;
   ZNC's live config; the alerts file; defcon's summaries (missing ones only). A second run
   changes nothing.
5. `sudo phases/10-selftest.sh -c /etc/vanityhost/backup/config.toml apply`, then point DNS at
   the host if its address changed.
6. `shred -u` everything under `/root/restore/secrets` and `/tmp/r/secrets`.

**After DEFCON 1** ([runbook.md#what-defcon-1-means-for-you-in-every-case](runbook.md#what-defcon-1-means-for-you-in-every-case)):
rebuild clean, don't restore the compromise. Restore **without `--secrets`** from a snapshot
taken **before** the earliest suspicious event, and read `restic diff` from it to the newest
before anything goes live:

    restic -r <repository> snapshots                 # with RESTIC_PASSWORD_FILE or _COMMAND as in the config
    restic -r <repository> diff <before> <latest>    # what changed in site/ since
    vh-backup --config … restore --snapshot <before> --to /tmp/r

Then new keys and credentials for everything (a new WireGuard key: every peer gets a new
config; new Discord, ntfy, ZNC and honey credentials; `restore.sh files` skips the host
secrets it doesn't have and says so), Caddy gets new certificates by itself, and the rest is
steps 2–6.
