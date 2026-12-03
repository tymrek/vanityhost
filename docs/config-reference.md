# Configuration reference

Two configuration files:

- **the host config** (`config.toml`; `config.example.toml` in the repository shows every
  key with a comment; real values in the git-ignored `private.toml`), read by every phase;
- **clusterwatch's config** on the workstation (`~/.config/clusterwatch/config.toml`).

This reference grows phase by phase (see CLAUDE.md: docs are part of done). Sections not
yet written here are documented by the comments in `config.example.toml`.

---

## clusterwatch

File: `--config FILE`, else `$XDG_CONFIG_HOME/clusterwatch/config.toml`
(`~/.config/clusterwatch/config.toml`). Read once at startup; a missing file stops
clusterwatch with a hint, an unknown key is refused by name. Every key is optional; the
defaults are the example values (`components/clusterwatch/clusterwatch.example.toml`).
`~` at the start of a path is expanded (in `heartbeat_key` and in `ssh_args`).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `title` | string | `"clusterwatch · example.com"` | Window title. |
| `ssh_host` | string | `"viewer@10.20.0.1"` | What `ssh` connects to: an alias from `~/.ssh/config` or `user@address`. On a vanityhost install, the viewer user at the host's WireGuard address. |
| `ssh_args` | list of strings | `[]` | Extra `ssh` arguments, placed before `ssh_host`, e.g. `["-i", "~/.ssh/viewer_ed25519"]`. clusterwatch always adds `-T -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3`. |
| `wg_interface` | string | `"wg0"` | The WireGuard interface the host is reached through. Tabs wait while it is down. `""` = don't check. |
| `wg_unit` | string | `"wg-quick@wg0"` | Started (`systemctl start`, via polkit) when `wg_interface` is down at launch. `""` = never start anything. |
| `heartbeat_remote` | string | `"logmon@10.10.10.224:defcon/heartbeat"` | `rsync` source of logmon's heartbeat file (DEFCON level, disk use) for the status bar. `""` = no health data. |
| `heartbeat_key` | string | `"~/.ssh/logmon_ed25519"` | SSH key for that `rsync`. |

---

## Host config: `[viewers]` (09-viewers)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `install` | bool | `true` | Install the viewers at all. |
| `passwordless_sudo` | bool | `true` | `[host].admin_user` may run the viewers as root without a password (`/etc/sudoers.d/viewers`). |
| `user` | string | `"viewer"` | The restricted read-only viewer user (SSH keys only, forced command `vh-view`). A new plain name, not root, not the admin user. `""` = no viewer user. |
| `authorized_keys_file` | path | `"/etc/vanityhost/viewer_authorized_keys"` | On the host: the viewer user's public keys, one per line, no options (09 adds `restrict,command="/usr/local/bin/vh-view"`; a line with its own options is refused). Missing = the user exists, nobody can log in. |
| `default_lines` | int | `10` | `-n` default of weblog, scopelog, honeylog, defconlog. |
| `attackcheck_default_minutes` | int | `10` | attackcheck's window when called without an argument. |
| `attackcheck_web_tail_lines` | int | `200000` | Access-log lines attackcheck scans per run. |
| `attackcheck_honey_tail_lines` | int | `50000` | opencanary.log lines attackcheck scans per run. |
| `attackcheck_bandwidth_sample` | int (s) | `5` | Seconds attackcheck samples the uplink's traffic. |
| `weblog_uri_width` | int | `40` | Plain `weblog` trims the path to fit 80 columns. |
| `weblog_ua_width` | int | `70` | Plain `weblog` trims the user agent; `weblog -w` never trims. |

### `[viewers.dnscheck]`

Installed only when `roles.ns` is enabled. The timer runs `dnscheck --syslog`; findings go
to syslog (local6, tag `dnscheck`), which defcon turns into `dns-secondary-stale` (3),
`dns-xfer-fail` (3), `dns-primary-down` (2) and `dns-secondary-unreachable` (4).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | Install dnscheck and its timer. |
| `stale_minutes` | int | `60` | A secondary still behind this long after a new serial is a finding. |
| `timer_interval` | systemd time | `"15min"` | `OnUnitActiveSec`. |
| `timer_on_boot` | systemd time | `"5min"` | `OnBootSec`. |
| `timer_accuracy` | systemd time | `"1min"` | `AccuracySec`. |

---

## Host config: `[defcon]` (08-defcon)

defcon runs in logmon; 08 renders `/etc/defcon/defcon.toml` with every key explicit.
Alerts name their runbook entry ([runbook.md](runbook.md); defcon ≥ 0.4.2).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `binary_file` | path | `"/usr/local/lib/vanityhost/defcon-0.4.2"` | On the host: the defcon binary 08 installs into logmon. Build it with `tools/build-defcon.sh`. |
| `binary_sha256` | string | `""` | The binary's sha256; 08 refuses any other (and an empty pin). `tools/build-defcon.sh` writes it into private.toml. |
| `dry_run` | bool | `false` | `--dry-run`: alerts go to defcon's journal, never to Discord/ntfy (the lab sets it). |
| `out_dir` | path | `"/var/spool/logmon/defcon"` | In logmon: hourly summaries and the heartbeat file crash pulls. |
| `state_dir` | path | `"/var/lib/defcon"` | In logmon: the `level` file. Must be `/var/lib/<name>` (systemd StateDirectory). |
| `extra_trusted` | list | `[]` | Sources trusted in addition to the generated list (`[admin].home_ip`, the WireGuard network, the backnet, 127.0.0.0/8). `internal` (backnet, honeynet, WireGuard) and `containers` (backnet, honeynet) are generated. |
| `silence_minutes` | int | `15` | No log line at all for this long → `log-silence` (DEFCON 2). |
| `batch_minutes` | int | `15` | DEFCON 3 summary interval. |
| `suppress_hours` | int | `6` | After an ack or a summary, the same rule and key stay quiet this long unless they get worse. |
| `d2_repeat_minutes` | int | `30` | Unacknowledged DEFCON 2 repeats. |
| `d2_escalate_minutes` | int | `60` | Unacknowledged DEFCON 2 escalates to ntfy priority 5. |
| `d1_repeat_minutes` | int | `5` | Unacknowledged DEFCON 1 repeats. |
| `ack_poll_seconds` | int | `30` | How often Discord is polled for ✅. |
| `keep_days` | int | `30` | Hourly summaries kept. |
| `honey_out_ignore_ports` | list of int | `[53, 123]` | HONEY-OUT destination ports that aren't `honeypot-egress` (DNS, NTP). |
| `attack_paths` | list | (the probe list) | Lowercase request-URI substrings that mark a `web-probe`. |
| `crawlers` | list | (the crawler list) | Lowercase user-agent substrings of well-behaved crawlers (`web-crawler`). |

`[defcon.thresholds]`: `scanner_per_ip_10m` (200), `telescope_global_1m` (1000),
`web_4xx_per_ip_5m` (60), `web_probe_per_ip_10m` (15), `web_5xx_global_5m` (20),
`honey_logins_per_ip_10m` (25 by default; production 250), `dns_drops_per_min` (300),
`dns_refused_per_min` (200) — the counts behind `scanner`, `telescope-surge`,
`web-4xx-burst`, `web-probe-burst`, `web-5xx-burst`, `honey-brute`, `dns-flood` and
`dns-refused-burst`.

`[defcon.expect_hosts]`: `<host> = <minutes>` overrides the allowed silence per host
(`host-silence`); the table is generated from the host and every enabled role except logmon
(15 min each).

`[defcon.service]`: `memory_max` (`"64M"`), `cpu_quota` (`"25%"`), `restart_sec` (10) for
defcon.service. `[defcon.heartbeat]`: `interval` (`"2min"`), `on_boot` (`"1min"`),
`accuracy` (`"10s"`) of defcon-heartbeat.timer, which writes the status file the dead-man
switch on crash reads ([runbook.md#dead-man-switch](runbook.md#dead-man-switch)).
