# Configuration reference

Three configuration files:

- **the host config** (`config.toml`; `config.example.toml` in the repository shows every
  key with a comment; real values in the git-ignored `private.toml`), read by every phase;
- **clusterwatch's config** on the workstation (`~/.config/clusterwatch/config.toml`);
- **vh-digest's config** on the workstation (`~/.config/vh-digest/<name>.toml`; full guide
  in [digest.md](digest.md)).

---

## Generated configs (tools/new-config)

A new host's config is made once, by `tools/new-config -i INPUT -o config.toml`. INPUT is
`config.example.toml` with the operator's facts filled in. new-config draws everything that
would otherwise be identical on every install, writes the result (0600), and refuses to
overwrite an existing config: a host is randomised once, at creation; install.sh never draws
anything. `--avoid OTHER.toml` (e.g. your other host) makes every drawn value differ from
that config's where the pool allows. The pools are in `lib/profiles.toml`.

| Drawn | Keys |
|---|---|
| Names (one naming scheme per install; none says what the machine does) | `[host].hostname`, `[roles.<r>].name` (container name = its hostname), `[dns].host_name` (if set) |
| Ranges: random /24s in 10.0.0.0/8, clear of the uplink, each other, `[admin].routed_networks` and common defaults | `[backnet].cidr`, `[honeynet].cidr`, the net of `[wireguard].address` |
| Every address in them | `[backnet].host_ip`, `[honeynet].host_ip`, `[roles.<r>].backnet_ip` (the canary's too), `[roles.honey].honeynet_ip`, `[wireguard].address`, each `[[wireguard.peers]].address` |
| Ports and public addresses | `[wireguard].listen_port`; which free address of `[uplink].block` carries `[roles.www]`, `[roles.ns]`, `[roles.honey]` `.public_ip` and `[wireguard].endpoint_ip` |
| The public honeypot: a profile (a coherent machine: services, ports, banners/versions; Linux machines only — legacy-lamp, db-server, nas, dev-box, edge-device — since the decoy's TCP/IP stack is Linux and `nmap -O` says so) | `[honey.services.*]`, `[honey].node_id`, `[honey].cred_usernames`, `[roles.honey].dns_name` |
| The internal canary: a profile | `[canary.services.*]` (smb and http always), `[canary].node_id`, `smb_share`, `smb_workgroup`, `smb_netbios_name` (its container name), `smb_server_string`, `decoy_files` |
| The web front (an ordinary Caddy on Debian; TLS and error pages stay Caddy's defaults) | `[site.headers]`, `[site].strip_server_header`, `[site].encode`, `[roles.www].ping_limit_per_sec` |
| Follows the names | `[defcon.expect_hosts]` (the new host name + the roles) |

It prints what you set on your side: each peer's tunnel address, the endpoint and port, and
the hidden primary's address for the DNS secondaries.

### `[generated]`

Written by new-config, never by hand: `by`, `date`, `naming`, `honey_profile`,
`canary_profile`. Its presence makes the config **neutral**:

- `lib/render.py` writes the files of every container except logmon without comment lines,
  and refuses to render one whose path or content still says honey, canary, logmon or
  vanityhost (the two decoys may name their own software, OpenCanary);
- `config.py check` (install.sh runs it first) FAILs a config that names a role or carries a
  shipped default (`10.10.10.0/24`, port 51820, node ids `sql01`/`fs01`, ...) where an
  attacker could read it: names, decoy identities, banners, headers;
- 10-selftest's `70-fingerprint` checks the installed containers (hostnames, every readable
  file); `lab/test-new-config.sh` checks the outside view.

A hand-written config (production's as-built `private.toml`) has no `[generated]`: it renders
exactly as before, and check WARNs that role names and shipped defaults are visible.

### New keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `[roles.<r>].name` | string | the role name | The role's container name, also its hostname. Lowercase letters, digits, `-`. On logmon, logs are still filed under the role name (keyed to the source address): only logmon sees role names. |
| `[admin].routed_networks` | list of CIDRs | `[]` | Networks you already route elsewhere; new-config draws clear of them, check FAILs an overlap (`config.routed`). |
| `[honey].cred_usernames` | list | `["admin"]` | Users of the telnet honeycreds file 07 creates when it's missing (random passwords; the file is never printed). |
| `[canary].smb_server_string` | string | `"File Server"` | Samba's `server string`. |
| `[canary].decoy_files` | list | `["payroll-2026.xlsx", "vpn-accounts.kdbx", "README.txt"]` | Files 07 puts in the share once (random bytes; a `.txt` says "see" another file). Existing files are never rewritten. |
| `[canary.services.<svc>]` | tables | ssh, smb, mysql, http | The canary's services (each listed one is on); `smb` (Samba, 445) and `http` are required (`config.canary`). |
| `[honey.services.<svc>]` | tables | ftp, ssh, telnet, http, mssql, mysql, rdp, redis | The honeypot's OpenCanary modules: each listed one with `enabled = true` is on, **every module not listed is off** (since 2026-12-03; before, the template's own defaults stayed on). Any OpenCanary key of the module can be set (`port`, `banner`, `version`, …). |

OpenCanary won't start if two modules share a port, even a disabled one ("More than one
service uses this port"); the renderer moves a disabled module off any port an enabled one
uses, so e.g. `http` on 8080 works although `httpproxy` (off) defaults to 8080.

---

## clusterwatch

File: `--config FILE`, else `$XDG_CONFIG_HOME/clusterwatch/config.toml`
(`~/.config/clusterwatch/config.toml`). Read once at startup; a missing file stops
clusterwatch with a hint, an unknown key is refused by name. Every key is optional; the
defaults are the example values (`components/clusterwatch/clusterwatch.example.toml`).
`~` at the start of a path is expanded (in `heartbeat_key`, `digest_file`, and `ssh_args`).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `title` | string | `"clusterwatch · example.com"` | Window title. |
| `ssh_host` | string | `"viewer@10.20.0.1"` | What `ssh` connects to: an alias from `~/.ssh/config` or `user@address`. On a vanityhost install, the viewer user at the host's WireGuard address. |
| `ssh_args` | list of strings | `[]` | Extra `ssh` arguments, placed before `ssh_host`, e.g. `["-i", "~/.ssh/viewer_ed25519"]`. clusterwatch always adds `-T -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3`. |
| `wg_interface` | string | `"wg0"` | The WireGuard interface the host is reached through. Tabs wait while it is down. `""` = don't check. |
| `wg_unit` | string | `"wg-quick@wg0"` | Started (`systemctl start`, via polkit) when `wg_interface` is down at launch. `""` = never start anything. |
| `heartbeat_remote` | string | `"logmon@10.10.10.224:defcon/heartbeat"` | `rsync` source of logmon's heartbeat file (DEFCON level, disk use) for the status bar. `""` = no health data. |
| `heartbeat_key` | string | `"~/.ssh/logmon_ed25519"` | SSH key for that `rsync`. |
| `digest_file` | string | `""` | Path to the local digest file written atomically by `vh-digest` (e.g. `"~/.local/state/vh-digest/latest.txt"`). When set, adds a non-scrolling **Digest** tab polled every 60 s that turns red on a new DEFCON 3 or worse digest until viewed (the seen SHA-256 hash is persisted in `$XDG_STATE_HOME/clusterwatch/digest-seen` / `~/.local/state/clusterwatch/digest-seen` on Linux, `%LOCALAPPDATA%\clusterwatch\digest-seen` on Windows); when empty (`""`), the tab is hidden (keeps customer/Windows builds free of an empty tab). |

---

## Host config: `[viewers]` (09-viewers)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `install` | bool | `true` | Install the viewers at all. |
| `passwordless_sudo` | bool | `true` | `[host].admin_user` may run the viewers as root without a password (`/etc/sudoers.d/viewers`). |
| `user` | string | `"viewer"` | The restricted read-only viewer user (SSH keys only, forced command `vh-view`). A new plain name, not root, not the admin user. `""` = no viewer user. |
| `authorized_keys_file` | path | `"/etc/vanityhost/viewer_authorized_keys"` | On the host: the viewer user's public keys, one per line, no options (09 adds `restrict,command="/usr/local/bin/vh-view"`; a line with its own options is refused). Missing = the user exists, nobody can log in. Key types: ed25519, ECDSA, security keys (`sk-…`), or RSA of at least 3072 bits (SR-26: a shorter RSA key fails the phase). |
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
Alerts name their runbook entry ([runbook.md](runbook.md); defcon ≥ 0.4.2). A repeat folded into an open or suppressed incident is written to defcon's journal as a `counted` line (defcon ≥ 0.4.3; [runbook.md#counted](runbook.md#counted)).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `binary_file` | path | `"/usr/local/lib/vanityhost/defcon-0.6.0"` | On the host: the defcon binary 08 installs into logmon. Build it with `tools/build-defcon.sh`. |
| `binary_sha256` | string | `""` | The binary's sha256; 08 refuses any other (and an empty pin). `tools/build-defcon.sh` writes it into private.toml. |
| `dry_run` | bool | `false` | `--dry-run`: alerts go to defcon's journal, never to Discord/ntfy (the lab sets it). |
| `pull_user` | string | `"spool"` | In logmon: the user the operator's digest pulls `out_dir` as (its own group, the only one it is in; `out_dir` is `defcon:<pull_user>` 2750, so it reads the summaries and nothing of defcon's, not the alerts file: SR-17; only `rrsync -ro out_dir`, by key, over WireGuard). [digest.md](digest.md). |
| `pull_authorized_keys_file` | path | `""` | On the host: bare public keys (one per line) for `pull_user`; 08 adds `restrict,command="/usr/bin/rrsync -ro <out_dir>"` to each. `""` = no pull access (08 warns). Key types: ed25519, ECDSA, security keys (`sk-…`), or RSA of at least 3072 bits (SR-26: a shorter RSA key fails the phase). |
| `out_dir` | path | `"/var/spool/logmon/defcon"` | In logmon: hourly summaries and the heartbeat file the digest and the dead-man switch pull. |
| `state_dir` | path | `"/var/lib/defcon"` | In logmon: the `level` file and (defcon ≥ 0.5.0) `offsets.json`, the position in every log, so a restart resumes where it stopped (deleting it makes the next start skip to the end of every log). Must be `/var/lib/<name>` (systemd StateDirectory). |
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
`dns_refused_per_min` (200), `internal_stale_per_ip_5m` (100, defcon ≥ 0.8.6) — the counts
behind `scanner`, `telescope-surge`, `web-4xx-burst`, `web-probe-burst`, `web-5xx-burst`,
`honey-brute`, `dns-flood`, `dns-refused-burst` and `internal-stale-burst`.

defcon.toml also gets, from `[backup]` (defcon ≥ 0.4.4): `backup_pull_user` (the pull user
when `[backup].enabled`, else `""`: no pull rule) and `backup_overdue_hours`
(`[backup].overdue_hours`): the rules `backup-export-failed`, `backup-overdue`,
`backup-export-ok` and `backup-pull` ([runbook.md](runbook.md#backup-export-failed)).

defcon.toml also gets (defcon ≥ 0.5.0) `host_name` (`[host].hostname`: the host's log-source
name, the only source a disk `CLEAR` is accepted from) and `disk_overdue_minutes`
(`[disk].overdue_minutes` when `[disk].enabled`, else `0`: no overdue rule); (defcon ≥ 0.5.1)
`updates_overdue_hours` (`[updates].overdue_hours` when `[updates].enabled`, else `0`).

defcon.toml also gets (defcon ≥ 0.5.0) `[[expected_accounts]]` and `[[expected_groups]]`,
derived from the config, never hand-kept (there is no setting for extra entries):
`viewer` on the host (`[viewers].user`, when `[viewers].install`; UID 1000–60000,
`/home/<user>`, `/bin/sh`), the pull user on the host (`[backup].pull_user`, when
`[backup].enabled`; UID 100–999, `/var/lib/<pull_user>`, `/bin/sh`), `defcon` in logmon
(`/nonexistent`, `/usr/sbin/nologin`), the digest pull user in logmon (`[defcon].pull_user`,
when `[defcon].pull_authorized_keys_file` is set; home `[defcon].out_dir`, `/bin/sh`) and
`znc` (`[roles.znc].datadir`, `/usr/sbin/nologin`); groups: `[host].admin_user` in `sudo` on
the host, `defcon` in `adm` in logmon. A matching `useradd` is
[user-added-expected](runbook.md#user-added-expected) (DEFCON 4); anything else stays
[user-added](runbook.md#user-added); `usermod` and `userdel`:
[user-modified](runbook.md#user-modified), [user-deleted](runbook.md#user-deleted).

`ignore_programs` (defcon ≥ 0.6.0; list; default the nine in config.example.toml, each with
its reason): programs that log but carry no security signal. Any other program no rule
handles raises [unknown-log-program](runbook.md#unknown-log-program) (DEFCON 3, SR-15). An
entry `host:program` (defcon ≥ 0.7.1, SR-33) is ignored from that host only; the render
writes the honeypot's quarantine as `<honey container>:honey-untrusted`.

defcon ≥ 0.7.1 also gets, from the render: `self_name` (logmon's container name: only its own
`defcon` lines are dropped, SR-33) and `bridges` (`[backnet].bridge` and, with the honeypot,
`[honeynet].bridge`: an IPv6 `FWD-DROP` that came in on one, or on a veth port, is a
container, SR-34). `privileged_gids` (defcon.toml only; default Debian's static root 0, adm 4,
disk 6, kmem 15, sudo 27, shadow 42, staff 50): a group created or moved onto one, or an
account's primary group set to one, is DEFCON 2 (add a host's dynamic `incus-admin` GID by
hand if wanted).

defcon ≥ 0.6.0 also gets `[[expected_sudo]]` (`host`, `user`, `commands`; SR-06), derived the
same way: `[host].admin_user` on the host with `commands = []` (anything), and
`[viewers].user` on the host with exactly the installed viewer commands
(`/usr/local/bin/<viewer>`, the same list as `sudoers.d/viewers`). Any other sudo that runs,
by a user other than root, is [sudo-unexpected](runbook.md#sudo-unexpected) (DEFCON 2).

`[defcon.expect_hosts]`: `<host> = <minutes>` overrides the allowed silence per host
(`host-silence`); the table is generated from the host and every enabled role except logmon
(15 min each).

`[defcon.service]`: `memory_max` (`"64M"`), `cpu_quota` (`"25%"`), `restart_sec` (10) for
defcon.service. `[defcon.heartbeat]`: `interval` (`"2min"`), `on_boot` (`"1min"`),
`accuracy` (`"10s"`) of defcon-heartbeat.timer, which writes the status file the dead-man
switch on crash reads ([runbook.md#dead-man-switch](runbook.md#dead-man-switch)).

---

## Host config: `[host]` (01-base)

Top-level `schema_version` must be `1` (`config.py check` rejects any other value).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `hostname` | string | `"irc"` | Short hostname (also `/etc/hosts` and the host's log source name on logmon). |
| `admin_user` | string | `"admin"` | Non-root sudo admin user; admitted by sshd `AllowUsers`. |
| `admin_dotfiles` | list of paths | `["/home/admin/.zshrc"]` | Files `ctinit` pushes to `/root` in containers. |
| `admin_shell` | string | `"zsh"` | Shell `ctinit` installs in containers (`""` = skip rendering `ctinit`). |
| `unattended_upgrades` | bool | `true` | Writes `/etc/apt/apt.conf.d/20auto-upgrades` (`1` or `0`) and enables `apt-daily-upgrade.timer` when `true`. |

`[host.sshd]` (rendered to `/etc/ssh/sshd_config.d/10-hardening.conf`):
`password_authentication` (`false`), `kbd_interactive_authentication` (`false`),
`permit_root_login` (`false`), `x11_forwarding` (`false`), `allow_tcp_forwarding` (`false`),
`service_users_wireguard_only` (`true`: `AllowUsers` admits the viewer user and the backup pull
user only from the WireGuard network, `user@<[wireguard].address network>`; the admin from
wherever the firewall lets sshd be reached; SR-21).
Always written (SR-21): `AllowAgentForwarding no`, `AllowStreamLocalForwarding no` (the Incus
socket), `PermitTunnel no`, `LogLevel VERBOSE` (key fingerprints in the auth
log), and `AuthenticationMethods publickey` when both password settings are `false`. `MaxAuthTries` stays at OpenSSH's 6: 01 reloads sshd without a rollback timer, and an agent offering more keys than the limit before the right one would lock the admin out. (Accepted by the operator 2026-12-04; to tighten it, first give 01-base's sshd reload a rollback timer.)

`[host.sysctl]` (rendered to `/etc/sysctl.d/90-quic.conf`): sysctl key/value pairs;
defaults set `"net.core.rmem_max" = 7500000` and `"net.core.wmem_max" = 7500000` for
Caddy HTTP/3 UDP buffers.

---

## Host config: `[uplink]` (02-uplink)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `interface` | string | `"enp5s0f0"` | Public uplink NIC (`PUBIF`). |
| `block` | CIDR | `"198.51.100.216/29"` | Provider's routed public IPv4 block. |
| `gateway` | IPv4 | `"198.51.100.217"` | Default gateway on `interface`. |
| `host_ip` | IPv4 | `"198.51.100.218"` | Primary host address on `interface` (never modified by `02-uplink`). |
| `resolvers` | list of IPv4 | `["8.8.8.8"]` | `dns-nameservers` line in `/etc/network/interfaces`. |
| `dns_search` | string | `[site].domain` | `dns-search` line in `/etc/network/interfaces`. |

---

## Host config: `[backnet]`, `[honeynet]` and `[incus]` (05-incus)

| Section / Key | Type | Default | Meaning |
|---|---|---|---|
| `[backnet].bridge` | string | `"incusbr0"` | Managed Incus bridge for backnet containers (`www`, `ns`, `logmon`, `canary`, `znc`). |
| `[backnet].cidr` | CIDR | `"10.10.10.0/24"` | Backnet IPv4 range (IPv6 disabled). |
| `[backnet].host_ip` | IPv4 | `"10.10.10.218"` | Bridge address on the host. |
| `[backnet].nat` | bool | `false` | `ipv4.nat` on the backnet bridge. `false` (Decision #1): no bridge NAT; 03-firewall forwards www, ns, znc, logmon and the DHCP pool to the uplink only, each SNAT'd there to `[uplink].host_ip` (nothing toward WireGuard or another bridge is translated). `true`: Incus's bridge-wide masquerade (the 2026-11-29 production shape). |
| `[backnet].dhcp_range` | `"A-B"` | offsets .100–.199 of the cidr | `ipv4.dhcp.ranges`: dnsmasq's dynamic pool. Every container has a fixed address (a dhcp-host reservation, valid outside the pool), so the pool only serves a container launched without one, and must not hold a reserved address: `config.py check` FAILs a fixed address (the host, any `[roles.*]` `*_ip` in the net) inside it, `tools/new-config` never draws one there, 30-containers checks the live setting and that no container is in or from the pool. A private role bridge (`vhp<label>`, a /29) gets its last usable address as its pool; lib/mroles.py refuses a role address there. |
| *(not a key)* | | | 05-incus sets `raw.dnsmasq` on the backnet to `stop-dns-rebind` + `rebind-domain-ok=/[site].domain/`: an upstream answer with a private address is refused (DNS rebinding; the role template's Decision #6). 10-firewall checks it. |
| `[honeynet].bridge` | string | `"honeynet"` | Isolated bridge for `honey` (`ipv4.nat` is always `false` and `dns.mode=none` and `raw.dnsmasq=port=0`: no DNS server for the honeypot, SR-16; not configurable). |
| `[honeynet].cidr` | CIDR | `"10.10.20.0/24"` | Honeynet IPv4 range. |
| `[honeynet].host_ip` | IPv4 | `"10.10.20.218"` | Honeynet bridge address on the host. |
| `[honeynet].dhcp_range` | `"A-B"` | offsets .100–.199 | As `[backnet].dhcp_range`. |
| `[incus].storage_pool` | string | `"default"` | Incus storage pool name (driver must be `dir`). |
| `[incus].image` | string | `"images:debian/13"` | Container image used to create new containers. |
| `[incus].autostart` | bool | `true` | `boot.autostart` on Incus `default` profile. |
| `[incus].snapshot_schedule` | string | `"@daily"` | `snapshots.schedule` on Incus `default` profile. |
| `[incus].snapshot_expiry` | string | `"7d"` | `snapshots.expiry` on Incus `default` profile. |

---

## Host config: `[roles.*]` (06-logmon, 07-roles)

Every role table supports `enabled` (bool) and `name` (container name and hostname;
default is the role name; drawn by `tools/new-config`). `roles.logmon` and `roles.canary`
are mandatory (`config.py check` and `render.py` fail if either is disabled).

| Table | Keys and defaults |
|---|---|
| `[roles.www]` | `enabled` (`true`), `public_ip` (`"198.51.100.219"`), `backnet_ip` (`"10.10.10.219"`), `tcp_ports` (`[80, 443]`), `udp_ports` (`[443]`), `ping_limit_per_sec` (`5`; `0` = drop). |
| `[roles.ns]` | `enabled` (`true`), `public_ip` (`"198.51.100.221"`, also SNAT source for NOTIFYs), `backnet_ip` (`"10.10.10.221"`). |
| `[roles.logmon]` | `enabled` (`true`, required), `backnet_ip` (`"10.10.10.224"`). |
| `[roles.znc]` | `enabled` (`true`), `backnet_ip` (`"10.10.10.223"`), `port` (`6697`), `datadir` (`"/var/lib/znc"`). |
| `[roles.canary]` | `enabled` (`true`, required), `backnet_ip` (`"10.10.10.230"`), `hwaddr` (`"10:66:6a:76:63:01"`: its fixed MAC, set by 07; the firewall's canary rules match its IPv6 by it, SR-18; unique on the bridge, lowercase unicast), `limits_memory` (`"512MiB"`), `limits_cpu` (`"1"`), `limits_processes` (`256`): Incus limits set live by 07 (SR-29: a flood against a decoy can't take the host's memory, CPU or PIDs). |
| `[roles.honey]` | `enabled` (`true`), `public_ip` (`"198.51.100.220"`), `honeynet_ip` (`"10.10.20.220"`), `dns_name` (`"sql"`, lure A record, `limits_memory` (`"512MiB"`), `limits_cpu` (`"1"`), `limits_processes` (`256`): Incus limits set live by 07 (SR-29: a flood against a decoy can't take the host's memory, CPU or PIDs). |

---

## Host config: `[admin]` and `[wireguard]` (03-firewall, 04-wireguard)

| Section / Key | Type | Default | Meaning |
|---|---|---|---|
| `[admin].home_ip` | IPv4 | `"203.0.113.10"` | Trusted by defcon; source for break-glass SSH when `home_ssh_fallback = true`. |
| `[admin].home_ssh_fallback` | bool | `false` | Admit direct SSH from `home_ip` to `[uplink].host_ip:22` in `inet edge`. |
| `[admin].routed_networks` | list of CIDRs | `[]` | Networks already routed elsewhere (`new-config` avoids them; `check` fails overlaps). |
| `[admin].workstation_wg_interface` | string | `"wg0"` | Workstation tunnel name guarded by `lab/route-guard.sh`. |
| `[wireguard].interface` | string | `"wg0"` | Host WireGuard interface name (`wg-quick@<interface>`). |
| `[wireguard].address` | IPv4/prefix | `"10.20.0.1/24"` | Host tunnel address and subnet (trusted by defcon; `04-wireguard confirm` requires a session inside this subnet). |
| `[wireguard].listen_port` | int | `51820` | UDP listen port on `endpoint_ip`. |
| `[wireguard].endpoint_ip` | IPv4 | `"198.51.100.222"` | Public address accepting `listen_port`/udp. |
| `[wireguard].private_key_file` | path | `"/etc/wireguard/host.key"` | Host private key (0600, generated by `04-wireguard` if absent, loaded by `PostUp`). |
| `[[wireguard.peers]]` | array of tables | — | Each peer has `name` (unique string), `public_key` (32-byte base64 WireGuard public key), `address` (unique `/32` inside `[wireguard].address` subnet). |
| `[wireguard.forward]` | table of bools | all `true` | Interface-wide forwards from `[wireguard].interface`: `ssh_to_host`, `znc`, `logmon_ssh`, `ping`. |

---

## Host config: `[site]` and `[dns]` (07-roles)

| Section / Key | Type | Default | Meaning |
|---|---|---|---|
| `[site].domain` | string | `"example.com"` | Site and BIND zone domain. |
| `[site].canonical` | string | `"www"` | Subdomain Caddy serves on (`""` = serve on the apex itself). |
| `[site].apex_redirect` | bool | `true` | Permanent redirect from `<domain>` to `https://<canonical>.<domain>{uri}` when `canonical` is non-empty. The 301 imports the same `(security_headers)` snippet as the site (`[site.headers]`, and no `Server` header with `strip_server_header`; 2026-12-16, before it the apex answered without them). |
| `[site].acme_email` | string | `"hostmaster@example.com"` | Caddy global `email`. |
| `[site].tls` | string | `"acme"` | `"acme"` (public ACME certificates) or `"internal"` (Caddy `local_certs` CA, no ACME traffic). |
| `[site].web_root` | path | `"/srv/www"` | Document root inside the `www` container (created `0755 root:root`, contents untouched). |
| `[site].encode` | list of strings | `["zstd", "gzip"]` | Caddy `encode` directive order. |
| `[site].strip_server_header` | bool | `true` | Adds `-Server` to Caddy's `(security_headers)` snippet. |
| `[site.headers]` | table | HSTS, `nosniff`, `Referrer-Policy` | Response headers applied to normal responses and `handle_errors`. |
| `[site.svg].content_security_policy` | string | `"script-src 'none'"` | CSP header applied to `*.svg` requests (`""` disables). |
| `[site.access_log]` | table | `path = "/var/log/caddy/access.log"`, `roll_size = "50MiB"`, `roll_keep = 10` | Caddy JSON access log path and rotation (also read by `40-caddy.conf`, `weblog` and `attackcheck`). |
| `[dns].ttl` | int | `300` | Zone `$TTL` in seconds. |
| `[dns].soa_*` | strings / ints | `soa_mname = "ns1"`, `soa_contact = "hostmaster@example.com"`, `soa_refresh = 3600`, `soa_retry = 600`, `soa_expire = 1209600`, `soa_negative_ttl = 300` | Zone SOA fields (serial is generated as `YYYYMMDDnn` at render time and auto-incremented by `07-roles`). |
| `[dns].ns_records` | list of FQDNs | `["ns1.he.net.", …, "ns5.he.net."]` | Published NS records in the zone (and targets queried by `dnscheck`). |
| `[dns].transfer_from` | list of IPv4 | `["216.218.133.2"]` | BIND `allow-transfer` ACL and part of firewall `@dns_secondaries`. |
| `[dns].notify_to` | list of IPv4 | `["216.218.130.2"]` | BIND `also-notify` targets and part of firewall `@dns_secondaries`. |
| `[dns].primary_ns_name` | string | `"ns1"` | `A` record pointing to `[roles.ns].public_ip`. |
| `[dns].host_name` | string | `"irc"` | `A` record pointing to `[uplink].host_ip` (`""` omits it). |
| `[dns].recursion`, `hide_version`, `listen_ipv6`, `rate_limit_rps`, `log_queries`, `syslog_facility` | bools / int / string | `false`, `true`, `false`, `10`, `false`, `"local5"` | BIND options and syslog logging channel. |
| `[dns.mail]` | table | `mx`, `spf`, `dmarc` | Apex `MX`, apex `SPF` TXT, and `_dmarc` TXT records (empty omits). |
| `[dns.caa].issue` | list of strings | `["letsencrypt.org"]` | Apex `CAA 0 issue` records. |
| `[dns].extra` | list of strings | `[]` | Verbatim zone lines appended to `/var/lib/bind/db.<domain>`. |

---

## Host config: `[firewall]` and `[logging]` (03-firewall, 06-logmon, 07-roles)

| Section / Key | Type | Default | Meaning |
|---|---|---|---|
| `[firewall].telescope_log_per_sec` | int | `20` | `TELESCOPE:` log rate limit per second. |
| `[firewall].fwd_drop_log_per_sec` | int | `10` | `FWD-DROP:` log rate limit per second in `inet edge`. |
| `[firewall].isolate_log_per_sec` | int | `5` | `FWD-DROP:` log rate limit per second in `bridge isolate`. |
| `[firewall].honey_out_log_per_sec` | int | `5` | `HONEY-OUT:` and `CANARY-OUT:` log rate limit per second. |
| `[firewall].confirm_timeout_s` | int | `120` | Auto-revert timeout (seconds) for `02-uplink`, `03-firewall` and `04-wireguard`. |
| `[logging].port` | int | `514` | TCP syslog receiver port on `logmon`. |
| `[logging].max_message_size` | string | `"64k"` | rsyslog `$MaxMessageSize` on `logmon`. |
| `[logging].remote_dir` | path | `"/var/log/remote"` | Received logs directory on `logmon` (`<host>/<program>.log`). |
| `[logging.forward]` | table | `facilities = ["auth", "authpriv", "kern", "local5", "local6"]`, `programs = ["znc", "sshd"]`, `queue_max_disk = "100m"`, `resume_interval_s = 2`, `resume_interval_max_s = 30` | `/etc/rsyslog.d/50-forward.conf` on host and non-logmon containers. `"sshd"` in `programs` also forwards `sshd-session` and `sshd-auth` (OpenSSH 10's names for logins and authentication, SR-04). `resume_interval_s` (`1..300`) and `resume_interval_max_s` (`resume_interval_s..3600`) set rsyslog's `action.resumeInterval` and `action.resumeIntervalMax` so queued logs drain promptly after `logmon` returns without changing `queue_max_disk`. |
| `[logging.receive_rotate]` | table | `frequency = "daily"`, `maxsize = "500M"`, `rotate = 30`, `compress = true` | `/etc/logrotate.d/remote` on `logmon`. |
| `[logging.local]` | table | `journal_max_use = "200M"`, `rotate_files`, `rotate = 3`, `frequency = "daily"`, `maxsize = "100M"`, `compress = true`, `logrotate_timer = "hourly"` | Local journald and logrotate caps on host and every container. |
| `[logging.heartbeat]` | table | `interval = "5min"`, `on_boot = "1min"`, `accuracy = "15s"`, `message = "alive"` | Per-host heartbeat timer (`local6.info`, tag `heartbeat`) on host and non-logmon containers. |

---

## Host config: `[alerts]`, `[secrets]`, `[honey]`, `[canary]` and `[preflight]`

| Section / Key | Type | Default | Meaning |
|---|---|---|---|
| `[alerts].discord`, `[alerts].ntfy` | bool | `true`, `true` | Alert channel switches (`preflight.sh` checks `discord.com` reachability when `discord = true`; `defcon` reads all four credentials from `[secrets].alerts_file`). |
| `[secrets].alerts_file` | path | `"/etc/vanityhost/secrets/defcon.toml"` | Inside `logmon`: defcon secrets (`discord_token`, `discord_channel`, `discord_user`, `ntfy_url`; must not be under `/home`, `/root` or `/run/user`). |
| `[secrets].znc_config_file` | path | `"/etc/vanityhost/secrets/znc.conf"` | On host (0600): source `znc.conf` pushed to `znc` when its sha256 changes. |
| `[secrets].honey_creds_file` | path | `"/etc/vanityhost/secrets/honeycreds.json"` | On host (0600): JSON list of `{username, password}` objects for OpenCanary telnet (generated if absent). |
| `[honey]` | table | `node_id = "sql01"`, `install_dir = "/opt/opencanary"`, `version = "0.9.10"`, `constraints = "roles/honey/constraints.txt"`, `log_file = "/var/log/opencanary.log"`, `cred_usernames = ["admin"]` | Public honeypot OpenCanary settings (venv `install_dir`, `version` and `constraints` are shared with `canary`; `constraints` is the venv's exact `pip freeze`, and `requirements.lock` next to it pins every file by sha256: 07 installs with `pip install --require-hashes --no-deps`, regenerate the lock with `python3 -I lib/lockhoney.py` after editing the constraints (SR-23); Twisted is 26.10.0 although OpenCanary 0.9.10 pins 26.4.0 (SR-29)); `[honey.services.<svc>]` configures enabled modules (see [New keys](#new-keys)). |
| `[canary]` | table | `node_id = "fs01"`, `log_file = "/var/log/opencanary.log"`, `smb_share = "finance"`, `smb_workgroup = "OFFICE"`, `smb_netbios_name = "FILESRV01"`, `smb_server_string = "File Server"`, `decoy_files` | Internal canary OpenCanary and Samba share settings; `[canary.services.<svc>]` must include `smb` and `http` (see [New keys](#new-keys)). |
| `[preflight]` | table | `min_disk_free_gb = 10`, `warn_disk_free_gb = 20`, `min_ram_mb = 1024`, `warn_ram_mb = 2048`, `warn_clock_skew_s = 5`, `max_clock_skew_s = 60`, `net_timeout_s = 5`, `reachability_urls` | Read-only thresholds for `preflight.sh`. |

---

## Host config: `[backup]` (11-backup)

The host side of the off-box backup ([install.md#11-backup](install.md#11-backup)). `config.py
check` validates it when `enabled` (absolute paths, the pull user's name, HH:MM, hours > 0).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | The nightly export and the pull user. `false`: 11 stops and disables the timer, nothing else. Required for P1 customers. |
| `schedule` | `"HH:MM"` | `"02:30"` | `OnCalendar` of `vh-backup-export.timer` (host time; `RandomizedDelaySec=15min`, `Persistent=true`). |
| `outbox_dir` | path | `"/var/backups/vanityhost"` | The one current export (`current/`), `root:<pull_user> 0750`. |
| `recipients_file` | path | `"/etc/vanityhost/backup_recipients"` | age **public** recipients, one per line (the YubiKey's `age1yubikey1…` and the paper key's `age1…`); a secret key in it is refused. |
| `pull_user` | string | `"vhbackup"` | The puller's user: forced `vh-backup-serve outbox_dir` (`rrsync -ro`, then a `vh-backup-pull` OK/FAILED line: defcon counts only OK as a pull, SR-11), in sshd's AllowUsers. Not the admin or viewer user, not root. |
| `pull_authorized_keys_file` | path | `"/etc/vanityhost/backup_authorized_keys"` | Bare public keys (one per line) of the puller(s). Key types: ed25519, ECDSA, security keys (`sk-…`), or RSA of at least 3072 bits (SR-26: a shorter RSA key fails the phase). |
| `overdue_hours` | number | `36` | No completed pull for this long: `backup-overdue` at DEFCON 3; twice this, DEFCON 2. |
| `max_stream_mib` | int, 16–1048576 | `1024` | The most one container may send in one stream of the export (www's web_root, logmon's summaries, the zone, a sealed part, a manifest role's backup path or database dump). Past it `vh-untar` kills the stream and the export fails ([backup-export-failed](runbook.md#backup-export-failed)). Bounds the disk (and for a dump, RAM) a compromised container can take; raise it only for a site that really is bigger. 1 GiB: the same bound as the in-memory sealed part of a role, far above a vanity site. Written to `backup.env` as `MAX_STREAM_BYTES` ([security.md](security.md#backup-trust-boundary)). |
| `yubikey_plugin_file` | path | `"/usr/local/lib/vanityhost/age-plugin-yubikey-0.5.1"` | The pinned age-plugin-yubikey binary for the host's architecture, placed by you; needed only with a YubiKey recipient (to encrypt). |
| `yubikey_plugin_sha256` | string | `""` | Its sha256; 11 refuses any other. |

## Host config: `[updates]` (12-updates)

Container security updates ([design/container-updates.md](design/container-updates.md),
[install.md#12-updates](install.md#12-updates)). Every key has a default. `config.py check`
validates it when `enabled`: integers ≥ 1, escalate ≥ stale (both pairs), HH:MM, an
http(s) proxy URL; **WARN** when `schedule` is within 30 min
of the 00:00 snapshots or `[backup].schedule`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | 12-updates: the drop-ins in www/ns/znc/logmon, apt timers masked everywhere, `vh-ct-update.timer`. `false`: 12 stops and disables the timer; defcon.toml gets `updates_overdue_hours = 0`. |
| `schedule` | `"HH:MM"` | `"03:30"` | `OnCalendar` of `vh-ct-update.timer` (`RandomizedDelaySec=15min`, `Persistent=true`): after the 00:00 snapshots (a clean rollback point) and the 02:30 backup export. |
| `needrestart` | bool | `true` | needrestart in the updated containers, restarting services that map an upgraded library (`$nrconf{restart} = 'a'`). |
| `stale_days` · `escalate_days` | int | `7` · `14` | www/ns/znc/logmon: security updates pending this long: `container-updates-behind` DEFCON 3 · 2. |
| `decoy_stale_days` · `decoy_escalate_days` | int | `35` · `60` | The same for the canary and honey (never updated automatically: `refresh-canary`, rebuild honey). |
| `host_reboot_days` | int | `14` | `/run/reboot-required` on the host this long: `host-reboot-pending` DEFCON 3. |
| `overdue_hours` | int | `36` | defcon's `updates_overdue_hours`: no `vh-updates` line this long, `updates-check-overdue` DEFCON 3; 2×, DEFCON 2. |
| `apt_proxy` | URL | `""` | `Acquire::http::Proxy` in the containers' drop-in; optional: backnet containers reach the mirrors through the host's uplink SNAT (or the bridge NAT); a manifest role off the backnet without egress needs it. |
| `pin_stale_days` | int | `180` | A pin outside apt (a role manifest's `[[artefacts]]` / `[[nesting.images]]` `pinned_date`) older than this: vh-ct-update logs `PIN-STALE`, defcon ≥ 0.8.0 [pin-stale](runbook.md#pin-stale) DEFCON 3, the digest a bold pin line. `0` turns it off. |

## Host config: `[disk]` (13-disk)

Disk alerting ([design/disk-alerting.md](design/disk-alerting.md),
[install.md#13-disk](install.md#13-disk)). Every key has a default: a config without `[disk]`
gets alerting with these values. `config.py check` validates it when `enabled` (positive
integers, warn < crit ≤ 100 for bytes and inodes, hysteresis below both warn thresholds,
projected_crit_days < projected_clear_days, a systemd interval, absolute extra mounts, caps
only for known roles).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | vh-diskcheck and its timer on the host. `false`: 13 stops and disables the timer; defcon.toml gets `disk_overdue_minutes = 0`. |
| `interval` | `"15min"` | `"15min"` | `OnUnitActiveSec` of `vh-diskcheck.timer` (`s`, `min`, `h`). df runs every time. |
| `du_interval_minutes` | int | `60` | Per-container du at most this often (cached in between; a changed snapshot count forces it). |
| `warn_pct` | int | `80` | Bytes used %: `disk-space` at DEFCON 3; also the steady-state threshold (`disk-steady-state`). |
| `crit_pct` | int | `90` | Bytes used %: `disk-space` at DEFCON 2. |
| `inode_warn_pct` · `inode_crit_pct` | int | `80` · `90` | `disk-inodes` at DEFCON 3 · 2. |
| `clear_hysteresis_pct` | int | `5` | An alert clears only this far below its warn threshold (no flapping). |
| `projected_crit_days` | int | `7` | Live growth fills the filesystem in fewer days: `disk-projected`, DEFCON 2. |
| `projected_clear_days` | int | `14` | ... clears at this many days or more. |
| `trend_window_days` | int | `14` | The live-growth trend window (at least 2 × `snapshot_expiry` is used). |
| `fast_fill_min_mb` | int | `256` | Live growth in the last hour above this: its rate counts too (a log flood). |
| `extra_mounts` | list of paths | `[]` | More host mountpoints to check (`/` and the pool's are always checked). |
| `overdue_minutes` | int | `60` | defcon's `disk_overdue_minutes`: no `vh-disk` line for this long, `disk-check-overdue` DEFCON 3; 3×, DEFCON 2. |
| `container_warn_mb` | table role = MB | `{}` | Per-role live-size caps: `disk-container` DEFCON 3 at the cap, DEFCON 2 at cap × crit_pct / warn_pct. Empty: measured and reported only. |

## Host config: `[integrity]` (14-integrity)

File watches and the nightly AIDE run ([install.md#14-integrity](install.md#14-integrity),
[security-review.md §2b](security-review.md)). Every key has a default: a config without
`[integrity]` gets both. What is watched is not configurable: it follows the roles (every
enabled container, logmon and canary always) and the users (`[host].admin_user`,
`[viewers].user`, `[backup].pull_user`). `config.py check` validates it when `enabled`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | 14-integrity installs auditd's rules (locked until reboot) and vh-aide. `false`: nothing is installed; defcon.toml gets `aide_overdue_hours = 0`. Already installed: the locked rules stay until a reboot; remove the packages by hand. |
| `aide_time` | `"HH:MM"` | `"04:30"` | `OnCalendar` of `vh-aide.timer` (host time): after the updates (`[updates].schedule`), before the digest. |
| `overdue_hours` | int ≥ 25 | `26` | defcon's `aide_overdue_hours`: no `vh-aide` line for this long, `aide-overdue` DEFCON 3; 2×, DEFCON 2. |

defcon.toml (rendered by 08-defcon): `aide_overdue_hours` (defcon ≥ 0.7.0). The rules
`file-changed`, `file-changed-planned`, `audit-locked-change`, `audit-rule-removed`,
`auditd-stopped`, `aide-diff`, `aide-accepted`, `aide-failed`, `aide-overdue` need
`host_name` set (lines from any other source are ignored: a container can't forge them).

## Manifest roles

A role under `roles/<name>/manifest.toml` (the schema: `docs/design/role-template.md` §1; every
change since: `docs/design/role-framework-changes.md`; neon's guide: `docs/role-developer-guide.md`)
is switched on and given its values in this config:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `[roles.<name>].enabled` | bool | `false` | install the role (07-roles) |
| `[roles.<name>].name` | string | `<name>` | the container name; with `[[containers]]`, `<name>` for the unsuffixed one and `<name>-<suffix>` for the others |
| `[roles.<name>].<key>` | as declared | | every `config_schema.role_keys` entry: the containers' addresses (`ip_key` of each NIC, inside its bridge's range and used by nothing else), a private bridge's `cidr`/`host_ip` |
| `[<section>].<key>` | as declared | | every `config_schema.keys` entry, in the table `config_schema.section` names |

`lib/config.py check` (`config.roles-manifest`) refuses a missing or unknown key, a wrong type, an
address outside its bridge or taken twice, a private bridge overlapping the backnet, honeynet,
WireGuard or another role's, and a container name that is taken.

**Private bridges** (`network.private_bridges`, a `[[containers]]` role): an Incus bridge named
`vhp<label>` at `host_ip/<prefix of cidr>`, **never NAT'd**, no IPv6, dnsmasq with
`stop-dns-rebind`, and a `bridge`-family block in `nftables-isolate.nft`: ARP, replies, the pairs
the containers' `egress.allow` entries with `dest = "container:<suffix>"` declare, then log
(the role's `log_prefix`) and drop. Logs from a container without a backnet NIC reach logmon
routed (one accept to logmon's `logging.port`); logmon names it by its own address.

**Egress** (each container's `network.egress`, default `"none"`): rendered into the `inet edge`
forward chain before the backnet's general rule: explicit destinations, then (`deny_private`)
RFC 1918, CGNAT, loopback, link-local, multicast and `[uplink].block` logged and dropped, then the
internet accepts, then log and drop. A container with internet egress on a bridge that doesn't
NAT gets one SNAT rule: its own address, out of the uplink only, to `[uplink].host_ip`; nothing
it sends to logmon or another bridge is translated.

**Updates and packages**: a container whose egress isn't `"internet"` and whose
`updates.apt_strategy` is `auto` or `manual-refresh` needs `[updates].apt_proxy` (07-roles
installs its packages through it too; the config check FAILs without it). On a host address
(the backnet's or a private bridge's) the input chain admits that container to the proxy port;
elsewhere the forward chain does.

## vh-backup (the puller)

File: `--config FILE`, else `~/.config/vh-backup/config.toml`; installed per cluster by
`tools/install-backup.sh --name NAME` (from `components/backup/config.example.toml`). Unknown
keys are a config error (exit 2). Setup: [install.md#the-backup-puller-vh-backup](install.md#the-backup-puller-vh-backup).

| Key | Default | Meaning |
|---|---|---|
| `title` | `"cluster"` | Names the cluster in alerts; restic's `--host`. |
| `remote` | `"vhbackup@10.20.0.1:./"` | The host's pull user over WireGuard (or a local directory holding `current/`). |
| `ssh_key`, `known_hosts` | `"~/.ssh/vhbackup_ed25519"`, `""` | The pull key; the host's key (`""` = ssh's own known_hosts). |
| `staging_dir`, `state_file` | `~/vh-backup/<name>/staging`, `~/.local/state/vh-backup/<name>.json` | A fixed staging path (restic's parent); the state file (last good, snapshot, size, check, last error). |
| `restic_binary` | `"~/.local/lib/vh-backup/restic"` | The pinned restic. |
| `[restic_sha256]` | `x86_64`, `aarch64` | sha256 of the restic binary per architecture (`uname -m`); any other binary is refused. |
| `repository` | (required) | A path, or `sftp:`, `rest:`, `s3:`, `b2:`. |
| `password_command` / `password_file` | `""` | Exactly one. The file must be yours and 0600/0400. Headless: the file or systemd-creds. |
| `copy_to` | `""` | The second repository (S3-compatible bucket with versioning and object lock; B2 by default). |
| `copy_password_command` / `copy_password_file` | `""` | Exactly one when `copy_to` is set. |
| `copy_env_file` | `""` | `KEY=value` lines for the copy (e.g. `AWS_ACCESS_KEY_ID`), 0600. |
| `require_copy` | `false` | `true` (P1 customers): a config without `copy_to` is an error; a failed copy fails the run. |
| `keep_daily`, `keep_weekly`, `keep_monthly` | `14`, `8`, `12` | `restic forget --prune` policy, after each run. |
| `check_subset`, `check_every_days` | `"5%"`, `7` | `restic check --read-data-subset`, this often. |
| `stale_hours` | `36` | An export older than this is `backup-failed` (the host's export isn't running). |
| `max_pull_mb_hard`, `max_pull_factor`, `max_pull_mb_min` | `20480`, `10`, `100` | The pull cap: never more than `max_pull_factor` × the previous export (at least `max_pull_mb_min`), never more than `max_pull_mb_hard` MB. Checked from the listing before anything is transferred. |
| `anomaly_files_pct`, `anomaly_size_pct` | `50`, `50` | More than this % of site files removed or replaced, or the site's size down more than this %: `backup-anomaly` (the snapshot is stored anyway, tagged `anomaly`). |
| `webhook_file`, `ntfy_file` | `""` | Files holding a Discord webhook URL / an ntfy topic URL. |
| `age_binary` | `"/usr/bin/age"` | For `restore --secrets`. Must be an absolute path (SR-23: no PATH lookup). |
| `age_plugin_dir` | `"~/.local/bin"` | The only non-system directory age searches for plugins (`age-plugin-yubikey`; tools/install-backup.sh --yubikey puts it there): age runs with PATH = this, /usr/bin, /bin. Empty: system directories only. |

## vh-digest

File: `--config FILE`, else `~/.config/vh-digest/config.toml` (installed per cluster by
`tools/install-digest.sh --name NAME`). Unknown keys are a config error (exit 2). Full
details and setup: [digest.md#config-keys-configvh-digestnametoml](digest.md#config-keys-configvh-digestnametoml).

Top-level keys: `title` (`"cluster digest"`), `remote` (`"spool@10.10.10.224:./"`),
`ssh_key` (`"~/.ssh/logmon_ed25519"`), `known_hosts` (`""`), `local_dir`
(`"~/vh-digest/spool"`), `digest_dir` (`"~/vh-digest/digests"`), `latest_file`
(`"~/.local/state/vh-digest/latest.txt"`: atomic latest digest with `VH-DIGEST date=… defcon=… style=…` header; `""` = off), `webhook_file` (`""`),
`host_label` (`"host"`), `backup_state_file` (`""`: vh-backup's state file on the same
machine, for the `backup:` line), `backup_stale_hours` (`36`: older is `**backup: NONE …**`).

`[llm]` keys: `provider` (`"none"` | `"ollama"` | `"openai-compatible"` | `"anthropic"`),
`endpoint`, `model`, `api_key_file` (`""`), `style` (`""` | `"random"` | `"shipping forecast"` | `"captain's log"` | `"noir detective"` | `"nature documentary"` | `"haiku"` | custom voice; missing/changed numbers fall back to plain template prose), `styles` (`[]`: pool for `style = "random"`, deterministic per date, never repeats two days running), `timeout_s` (`300`),
`wait_hours` (`0`), `check_minutes` (`10`).

---

## roles-ircbot

Optional two-container IRCv3 bot (`roles/ircbot/manifest.toml`, `docs/design/ircbot.md`).
Disabled by default (`[roles.ircbot].enabled = false`).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `[roles.ircbot].enabled` | bool | `false` | Install `ircbot` and `ircbot-fetch` on `private:ircbot` (`05-incus`, `07-roles`). |
| `[roles.ircbot].backnet_ip` | IPv4 | — | Primary `ircbot` container's `eth0` address on `backnet`. |
| `[roles.ircbot].private_cidr` | CIDR | — | Private per-role bridge `vhpircbot` subnet (e.g. `"10.10.30.0/29"`). |
| `[roles.ircbot].private_host_ip` | IPv4 | — | Host gateway address on `vhpircbot` (e.g. `"10.10.30.1"`). |
| `[roles.ircbot].private_ip` | IPv4 | — | `ircbot` `eth1` address on `vhpircbot` (e.g. `"10.10.30.2"`). |
| `[roles.ircbot].fetch_private_ip` | IPv4 | — | `ircbot-fetch` `eth0` address on `vhpircbot` (e.g. `"10.10.30.3"`). |
| `[secrets].ircbot_auth_file` | path | — | Host-only TOML (`0600 root:root`) holding `znc_user`, `znc_network`, `znc_password`, `znc_cert_sha256`; installed into `ircbot` as `0600 ircbot:ircbot`. |
| `[ircbot].binary_file`, `binary_sha256` | str | — | Host path and SHA-256 of the pinned `ircbot` binary. |
| `[ircbot].fetch_binary_file`, `fetch_binary_sha256` | str | — | Host path and SHA-256 of the pinned `ircbot-fetch` binary. |
| `[ircbot].znc_host`, `znc_port` | IPv4 / port | — / `6697` | ZNC backnet IP and TLS port. |
| `[ircbot].fetch_ipc_port` | port | `9100` | TCP IPC port on `vhpircbot`. |
| `[ircbot].bot_nick`, `bot_channels` | str | placeholders | Bot IRC nick and comma-separated channel list (e.g. `"#general,#ops"`). |
| `[ircbot].bot_operator_accounts` | str | `""` | Comma-separated verified IRCv3 `@account` names allowed to run `!bot ...`. |
| `[ircbot].bot_ignore_nicks` | str | `""` | Comma-separated nicks ignored by public commands and URL expansion. |
| `[ircbot].bot_discord_link` | str | `""` | Optional read-only reply for `!discord` (empty disables `!discord`). |
| `[ircbot].seen_retention_days`, `seen_store_snippet` | int / str | `180` / `"false"` | `!seen` retention and opt-in snippet storage (`"false"` stores timestamp + event + channel only). |
| `[ircbot].memo_ttl_days` | int | `30` | Pending `!tell` memo expiry in days. |
| `[ircbot].url_titles_enabled`, `max_urls_per_message`, `bot_user_agent` | str / int / str | `"true"` / `1` / `"ircbot/0.1"` | URL title expansion controls. |

---

## roles-tarpit

*(Last updated: 2026-12-12T22:53:00-05:00.)*

Optional SSH tarpit decoy (`roles/tarpit/manifest.toml`, `kind = "decoy"`). Runs the pinned
`tarssh` binary (`v0.7.6-vh.1`, built by `tools/build-tarssh.sh`) in a single container on `honeynet` with no NAT, no egress,
no DNS to the host (`SR-16`), no backup, `rebuild-only` apt strategy, strict systemd
sandboxing, and `tarssh`'s built-in Landlock + seccomp sandbox (`--linux-sandbox strict`).

Table: `[roles.tarpit]` in `config.toml`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | `bool` | `false` | Enable the tarpit container. |
| `name` | `str` | `"tarpit"` | Container name (also its hostname and `logmon` sender name). |
| `honeynet_ip` | `ipv4` | (required) | Static IPv4 inside `[honeynet].cidr` (distinct from `[roles.honey].honeynet_ip`). |
| `binary_file` | `str` | (required) | Host path to the pinned `tarssh` binary (`v0.7.6-vh.1` from `tools/build-tarssh.sh`; verified against the manifest SHA-256). |
| `max_clients` | `int` | `1024` | Maximum concurrent trapped clients passed to `tarssh --max-clients`. |
| `delay_ms` | `int` | `10000` | Milliseconds between banner lines (`tarssh --delay-ms`, 10 s default). |
| `write_timeout` | `int` | `30` | Per-client write timeout in seconds (`tarssh --timeout`). |
| `rotating_count` | `int` | `8` | Number of rotating unprivileged TCP ports drawn by `tools/tarpit-ports`. |
| `rotation_period` | `str` | `"weekly"` | Port rotation cadence (`weekly` ISO week, `daily`, or `monthly`). |
| `seed` | `str` | `""` | Optional install seed for `tools/tarpit-ports` (when empty, derived from `[generated].seed` or host identity). |

