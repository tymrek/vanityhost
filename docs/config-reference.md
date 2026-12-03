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
