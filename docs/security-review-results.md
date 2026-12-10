# Static security review results (pre-go-live)

Date: **2026-12-03** · Baseline: **`045be6d` / `7a014bd`** (`defcon 0.5.0`, branch
`neon/security-static`) · Scope: static checks of `docs/security-review.md` §4 requiring
no lab VM, no `sudo`, and no network access.

Placeholders used throughout: `example.com`, `198.51.100.216/29`. Findings continue the
`SR-nn` numbering from `docs/security-review.md` §6 (`SR-01`–`SR-15`), starting at
**`SR-16`**.

## Tooling availability

| Tool | Status on workstation | Result |
|---|---|---|
| `python3 -I tools/check-private.py commits --all` | Installed | **PASS** (87 commits, 8 address ranges, 4 words — clean) |
| `python3 -I tools/test-golden-diff-mask.py` | Installed | **PASS** (19/19 checks) |
| `python3 -I -B lib/render.py config.example.toml` | Installed | **PASS** (93 files rendered cleanly) |
| `gitleaks` | Installed (2026-12-03) | **Run 2026-12-04:** 2 hits, both false positives (see §7); clean with `.gitleaksignore` |
| `cargo-audit` | Installed (2026-12-03), 0.23.0 | **Run 2026-12-04:** defcon 0 advisories; clusterwatch 0 vulnerabilities, 3 warnings (§7) |
| `pip-audit` | **Not on crash** (and no `python3-venv` without sudo); run in the lab VM, 2.10.1 | **Run 2026-12-04:** 16 known vulnerabilities in 4 packages (§7, **SR-29**, **SR-30**) |

---

## 1. Secrets scan

1. **Full git history (`tools/check-private.py commits --all`):**
   - Output: `check-private: clean: 87 commit(s), 8 address range(s) and 4 word(s) from private.toml checked.`
   - Verified across all local branches (using git-ignored `private.toml`).
2. **Masking regression tests (`tools/test-golden-diff-mask.py`):**
   - Output: `all checks passed (19)`.
3. **`gitleaks`:**
   - Not installed on this workstation (not installed per review rules; must be run before the
     go-live gate — **SR-28**).
4. **Template and example-config grep:**
   - Grepped `templates/`, `config.example.toml`, `components/backup/config.example.toml`,
     `components/digest/config.example.toml`, and
     `components/clusterwatch/clusterwatch.example.toml` for private keys (`BEGIN .* KEY`,
     `AGE-SECRET-KEY-`), Discord/ntfy URLs, password hashes (`$6$`/`$y$`/`$2b$`/`sha256#`),
     API tokens, and real WireGuard/SSH keys.
   - Result: **0 real secrets found.** Only setting names, documentation comments, and
     explicit placeholders (`REPLACE_WITH_PEER_PUBLIC_KEY=`, `REPLACED_AT_INSTALL`).
   - Verified that `phases/11-backup.sh:144` includes `/etc/wireguard/wg0.conf` in
     unencrypted `CONFIG_FILES`, which is safe because `templates/host/etc/wireguard/wg.conf`
     contains no `PrivateKey` (`PostUp` loads it from `[wireguard].private_key_file`, which
     is sealed in `secrets-host.age` via `HOST_SECRETS`).

---

## 2. Dependencies and binary pins

### 2.1 Rust components

| Component | Version | `Cargo.lock` | Direct dependencies | Key resolved crates | `cargo-audit` |
|---|---|---|---|---|---|
| `components/defcon` | `0.5.0` | Present (90 packages) | `serde 1`, `serde_json 1`, `toml 0.8`, `regex 1`, `ureq 2` | `ureq 2.12.1`, `rustls 0.23.46`, `rustls-webpki 0.103.17`, `ring 0.17.14`, `webpki-roots 1.0.12`, `regex 1.13.2` | **Missing** (**SR-28**) |
| `components/clusterwatch` | `0.1.9` | Present (325 packages) | `eframe 0.31`, `arboard 3.7`, `serde 1`, `toml 0.8` | `eframe 0.31.1`, `egui 0.31.1`, `winit 0.30.13`, `glutin 0.32.3`, `arboard 3.7.0` | **Missing** (**SR-28**) |

- **Lockfile enforcement gap (SR-23):** Neither `tools/build-defcon.sh:44-45` (`cargo test --release`,
  `cargo build --release`) nor `tools/install-clusterwatch.sh:45` (`cargo build --release`)
  passes `--locked`, so a build can silently update `Cargo.lock` instead of failing on drift.

### 2.2 Python components

- **Repo tools and workstation scripts (`lib/*.py`, `tools/*.py`, `tools/new-config`,
  `components/digest/vh-digest`, `components/backup/vh-backup`):** 100% Python standard
  library (zero third-party PyPI dependencies).
- **OpenCanary venv (`roles/honey/constraints.txt`, used by `honey` and `canary`):**
  - 36 packages pinned with `==`, including `opencanary==0.9.10`, `Twisted==26.4.0`,
    `cryptography==50.0.2`, `pyOpenSSL==26.4.0`, `passlib==1.7.1`, `bcrypt==3.2.0`,
    `requests==2.33.0`, `urllib3==2.7.0`, `Jinja2==3.1.6`.
  - `pip-audit` is not installed (**SR-28**).
  - `phases/07-roles.sh:165-195,221,303-309` enforces an exact `pip freeze` match against
    `roles/honey/constraints.txt` and removes `/root/.cache/pip` (`no_pip_cache`), **but**
    `pip install -c constraints.txt` pins version numbers only — it does not use
    `--require-hashes` sha256 wheel digests (**SR-23**).

### 2.3 Pinned binaries inventory

| Binary / artifact | Where pinned | Where verified / enforced | Assessment |
|---|---|---|---|
| `defcon` (`0.5.0`) | `[defcon].binary_sha256` (`config.example.toml:306`, set by `tools/build-defcon.sh:50-76`) | `phases/08-defcon.sh:117-122` (refuses empty or mismatch) and re-checked inside `logmon` after `incus file push` (`08-defcon.sh:157`) | **Strong** at deploy; build script lacks `--locked` (**SR-23**) |
| `restic` (`0.19.1`, `x86_64` & `aarch64`) | Download `.bz2` sha256 in `tools/install-backup.sh:32-35`; unpacked binary sha256 in `components/backup/config.example.toml:47-49` and `tools/install-backup.sh:33,35` | Verified on download (`install-backup.sh:86-90`) AND verified at every `vh-backup` execution (`components/backup/vh-backup:145-156`) | **Strong** (both install-time and runtime enforcement) |
| `age-plugin-yubikey` (`0.5.1`) — **host** | `[backup].yubikey_plugin_sha256` (`config.example.toml`) | `phases/11-backup.sh:70-76` refuses empty pin or mismatch whenever any `age1yubikey1…` recipient is configured | **Strong** on host |
| `age-plugin-yubikey` (`0.5.1`) — **workstation** | Crates.io index `cksum` (`YK_CRATE_SHA256`) in `tools/install-backup.sh:41-42` | Verified before `cargo install --locked` (`install-backup.sh:99-106`), **not** verified at `vh-backup restore` runtime (invoked indirectly by `age` via `PATH`) | **Gap** at restore runtime (**SR-23**) |
| `age` — **host & workstation** | Debian package (`age`) | Installed via `apt` (`11-backup.sh:170`); `vh-backup:76,506` defaults to unpinned `age_binary = "age"` on `PATH` | **Gap** on workstation restore (`PATH` lookup, no pin; **SR-23**) |
| `clusterwatch` (`0.1.9`) | Built locally from `components/clusterwatch` | `tools/install-clusterwatch.sh:45` (`cargo build --release`, no `--locked`) | Lacks `--locked` (**SR-23**) |
| `caddy` (`www`) | Debian `trixie` + `trixie-security` package; major.minor `2.6.` checked | `phases/07-roles.sh:558-568` rejects non-`2.6.*` binaries | Acceptable by design (tracks `trixie-security`) |
| `bind9`, `znc`, `samba`, `openssh-server`, `rsync`, `incus-base` | Debian `trixie` + `trixie-security` | Installed via `apt` (signed Debian repos) | Acceptable by design |

---

## 3. Sudoers and forced commands

### 3.1 `/etc/sudoers.d/viewers`

Rendered for `config.example.toml` (`templates/host/etc/sudoers.d/viewers`, `lib/render.py:616-622`):
```sudoers
admin ALL=(root) NOPASSWD: /usr/local/bin/weblog, /usr/local/bin/scopelog, /usr/local/bin/honeylog, /usr/local/bin/attackcheck, /usr/local/bin/defconlog, /usr/local/bin/dnscheck
viewer ALL=(root) NOPASSWD: /usr/local/bin/weblog, /usr/local/bin/scopelog, /usr/local/bin/honeylog, /usr/local/bin/attackcheck, /usr/local/bin/defconlog, /usr/local/bin/dnscheck
```

- **Good controls:** Installed `0440 root:root`; validated with `visudo -cf` prior to install
  (`phases/09-viewers.sh:61-65`); exact absolute paths under `/usr/local/bin` (`0755 root:root`);
  no wildcards (`*`); no `SETENV` or `NOPASSWD: ALL`.
- **Gaps (**SR-25**):**
  1. Bare command specifications (without `""` or argument constraints) allow **any
     arguments** to be passed to each viewer. For `viewer`, this is currently guarded only
     by `vh-view`, not by sudoers — if `viewer` ever executed outside `vh-view`, it could
     run `sudo /usr/local/bin/dnscheck --syslog` and inject `local6` syslog alerts.
  2. No explicit `Defaults` (`env_reset`, `secure_path`) are set in `sudoers.d/viewers`,
     relying on Debian's default `/etc/sudoers`.

### 3.2 `/usr/local/bin/vh-view` (forced command for `viewer`)

- **Good controls (`templates/host/usr/local/bin/vh-view`, `phases/09-viewers.sh:72-122`):**
  - `viewer` has locked password (`*`), no supplementary groups, `/home/viewer` and
    `/home/viewer/.ssh` are `0755 root:root`, `authorized_keys` is `0644 root:root`, every
    key is rewritten with `restrict,command="/usr/local/bin/vh-view"`.
  - `SSH_ORIGINAL_COMMAND` is validated against `^[a-z0-9\ -]*$` (rejects shell
    metacharacters, quotes, globs, newlines, slashes), split via `read -r -a`, matched
    against the rendered `@@{viewer_names}` allowlist, and arguments are strictly checked
    (`-w` on `weblog` only; `-n` followed by `^[0-9]{1,6}$`; `attackcheck` 0–1 numeric arg;
    `dnscheck` 0 args). Invokes `exec sudo -n "/usr/local/bin/$name" "${args[@]}"`.
- **Gaps:**
  - Refused commands log `auth.warning` tag `vh-view`, which **`defcon` ignores** (already
    recorded as **SR-01**).
  - Line 13 uses `${SSH_CLIENT%% *}` under `set -u` (`line 10`) without a `:-` default: if
    `vh-view` is ever invoked without `SSH_CLIENT` set, bash exits with `unbound variable`
    **before** calling `logger` (**SR-25**).

### 3.3 The six viewer scripts (`weblog`, `scopelog`, `honeylog`, `defconlog`, `attackcheck`, `dnscheck`)

All six scripts re-exec themselves via `[ "$(id -u)" -ne 0 ] && exec sudo "$0" "$@"` (safe
for root-owned `/usr/local/bin/*` when invoked via sudoers' exact paths and Debian's
`secure_path`). Audit findings:

1. **Host-root symlink traversal into container rootfs (`weblog:15`, `honeylog:7-8` — SR-19):**
   - Unlike `defconlog`, `attackcheck`, and `dnscheck` (which read inside containers via
     `incus exec --mode=non-interactive`), `weblog` and `honeylog` run `tail -n "$N" -F` as
     **host `root`** directly on `/var/lib/incus/storage-pools/default/containers/{www,honey}/rootfs/var/log/...`.
   - `tail` resolves symlinks in the **host** mount namespace. A compromised `honey` (or `www`)
     container can replace its log file with a symlink to a host FIFO, `/dev/urandom` (DoS /
     CPU spin as host root), or a host JSON file (information disclosure to `viewer` through
     `jq`).
2. **Terminal ANSI/OSC escape injection (`weblog:16-28`, `honeylog:9-16`, `attackcheck-web.sh:3,8` — SR-20):**
   - Untrusted attacker input (`.request.uri`, `User-Agent`, honeypot `USERNAME`, `PASSWORD`,
     `PATH`, `CMD`) is emitted via `jq -r @tsv`, which escapes `\t`/`\n`/`\r`/`\\` but passes
     `\x1b` (ESC) and C0/C1 control characters verbatim to the operator's terminal over SSH.
3. **Argument parsing defects (**SR-25**):**
   - `weblog:9`: `-n) N="${2:-}"; shift 2 ;;` runs without `set -e` or `$# -ge 2`. Running
     `weblog -n` (as `admin_user` via `sudo`) causes `shift 2` to fail without shifting,
     entering an **infinite loop as root** (reproduced in bash).
   - `scopelog:5`, `honeylog:5`, `defconlog:5`: `[ "$1" = "-n" ] && N="$2"` silently ignores
     `$3+` and non-`-n` arguments when invoked directly by `admin_user` (blocked for `viewer`
     by `vh-view`).
   - `dnscheck:37,41,61`: unquoted `$(echo $ZONES)` and `for srv in $(dig ...)` undergo word
     splitting/globbing (sourced from root-owned `ns` container today, so low risk unless
     `ns` is compromised; should still disable globbing or quote cleanly).

### 3.4 `rrsync -ro` forced commands (`spool` and `vhbackup`) and workstation pullers

- **`spool` in `logmon` (`phases/08-defcon.sh:52-113`):**
  - `authorized_keys` at `/etc/ssh/authorized_keys/spool` (`0644 root:root`), every key forced
    to `restrict,command="/usr/bin/rrsync -ro <out_dir>"`.
  - **Privilege-separation flaw (SR-17):** `phases/08-defcon.sh:84` creates `spool` with
    `--gid defcon` so it can read `out_dir` (`0750 defcon:defcon`). However,
    `[secrets].alerts_file` (`/etc/defcon/alerts.toml`, containing the Discord bot token and
    ntfy secret URL) is `0640 root:defcon` (`08-defcon.sh:148-149`). Thus the SSH-exposed
    `spool` account holds OS-level group read permission on `defcon`'s alert secrets.
- **`vhbackup` on host (`phases/11-backup.sh:79-114`):**
  - System user with locked password (`*`/`!`), `/var/lib/vhbackup` and `.ssh` owned
    `0755 root:root`, `authorized_keys` `0644 root:root` forced to
    `restrict,command="/usr/bin/rrsync -ro <outbox_dir>"`, outbox `0750 root:vhbackup`.
  - Clean separation from host secrets (secrets inside outbox are `age`-encrypted to offline
    recipients only).
- **Config path hygiene note:** Neither `lib/config.py` nor `08-defcon.sh`/`11-backup.sh`
  validates `[defcon].out_dir` or `[backup].outbox_dir` against whitespace or `"` before
  interpolating into `command="/usr/bin/rrsync -ro {root}"` (operator-controlled config, so
  low risk, but worth tightening to `^[A-Za-z0-9/_.-]+$`).
- **Workstation pullers (`vh-digest`, `vh-backup`, `clusterwatch` — SR-24):**
  - `components/digest/vh-digest:43,111-114` and `components/backup/vh-backup:76,198-202`
    default `known_hosts = ""` and only add `-o StrictHostKeyChecking=yes` when `known_hosts`
    is non-empty. If the workstation's `~/.ssh/config` sets `StrictHostKeyChecking accept-new`,
    automated pulls silently accept an unknown/MITM host key.
  - `components/digest/vh-digest:111-114` and `components/clusterwatch/src/main.rs:301`
    build `rsync -e "ssh -i ..."` without `shlex.quote` (unlike `vh-backup:199-201`).

---

## 4. Rendered `nftables` ruleset review

Rendered via `python3 -I -B lib/render.py config.example.toml` into `/etc/nftables.conf`
(75 lines) and `/etc/nftables-isolate.nft` (22 lines). Neither file calls `flush ruleset`
(preserving Incus's `inet incus` table).

### 4.1 `table inet edge`, `chain input` (`policy drop`)

| Line | Rule | Verdict | Notes |
|---|---|---|---|
| 26 | `ct state established,related accept` | OK | Standard stateful return traffic |
| 27 | `ct state invalid drop` | OK (silent) | Keep silent (anti-flood) |
| 28 | `iif "lo" accept` | OK | Loopback |
| 29 | `meta l4proto ipv6-icmp accept` | **FAIL (SR-18)** | Unconditional: accepts **all** ICMPv6 types (incl. echo-request, router-advert, redirect) on **all** interfaces, placed **before** `$CANARY` drop |
| 30 | `ip saddr $CANARY udp dport 67 accept` | OK (IPv4) | DHCP renewals only; IPv4-only selector misses `fe80::` (**SR-18**) |
| 31–32 | `ip saddr $CANARY limit rate 5/s log "CANARY-OUT: "` + `drop` | **PARTIAL (SR-18)** | IPv4-only; IPv6 link-local from `canary` falls through to L33–34 |
| 33–34 | `iifname "incusbr0" udp dport { 53, 67 } accept` / `tcp dport 53 accept` | **PARTIAL (SR-18)** | Dual-stack: admits IPv6 DNS/DHCP from `canary` if `dnsmasq` listens on `fe80::` |
| 35–36 | `iifname "honeynet" udp dport { 53, 67 } accept` / `tcp dport 53 accept` | **FAIL (SR-16)** | `05-incus.sh:136-137` omits `dns.mode=none`, so host `dnsmasq` forwards recursive DNS upstream — **zero-egress bypass via DNS tunneling** |
| 37 | `iifname "wg0" tcp dport 22 accept` | OK | WireGuard SSH to host (note: optional break-glass rule adds `iifname $PUBIF ip saddr <home_ip> ip daddr <host_ip> tcp dport 22 accept`) |
| 38 | `ip daddr $IP_WG udp dport 51820 accept` | **WARN (SR-22)** | Missing `iifname $PUBIF`: lets `honey` and backnet containers reach host `$IP_WG:51820` without logging `HONEY-OUT` / `FWD-DROP` |
| 39 | `ip daddr $IP_WWW icmp type echo-request limit rate 5/s accept` | **WARN (SR-22)** | Missing `iifname $PUBIF`: lets `honey` ping host `$IP_WWW` unlogged |
| 40 | `iifname $PUBIF limit rate 20/s log prefix "TELESCOPE: " level info` | **PARTIAL (SR-09, SR-14)** | Logs `$PUBIF` only; `incusbr0`, `honeynet`, and `wg0` fall through silently to `policy drop` |

### 4.2 `table inet edge`, `chain forward` (`policy drop`)

| Line | Rule | Verdict | Notes |
|---|---|---|---|
| 45 | `ct state established,related accept` | OK | Standard stateful return traffic |
| 46 | `ct state invalid drop` | OK (silent) | Keep silent |
| 47 | `ip saddr $CANARY tcp flags & (syn\|ack) != syn drop` | OK (silent) | Prevents false `CANARY-OUT` pages on stale TCP replies; IPv4-only (**SR-18**) |
| 48–49 | `ip saddr $CANARY limit rate 5/s log "CANARY-OUT: "` + `drop` | **PARTIAL (SR-18)** | IPv4-only; paired with dual-stack L50 below |
| 50 | `iifname "incusbr0" oifname $PUBIF accept` | **WARN (SR-18)** | Dual-stack (matches IPv6 as well as IPv4); if IPv6 routing were enabled on `incusbr0`, `$CANARY` would bypass L47–49 |
| 51 | `iifname "honeynet" ip daddr $LOGMON tcp dport 514 accept` | OK | Syslog only (IPv4) |
| 52 | `iifname "honeynet" tcp flags & (syn\|ack) != syn drop` | OK (silent) | Intentional anti-false-page rule; drops (never accepts) non-SYN TCP |
| 53–54 | `iifname "honeynet" limit rate 5/s log "HONEY-OUT: "` + `drop` | OK | Interface-based: catches both IPv4 and IPv6 |
| 55–56 | `ct status dnat ip daddr $WWW tcp dport { 80, 443 }` / `udp dport 443 accept` | OK | Public web forwards |
| 57 | `ct status dnat ip daddr $HONEY tcp dport { 21, 22, 23, 80, 1433, 3306, 3389, 6379 } accept` | OK | Public honeypot forwards (also lets backnet → `$IP_HONEY` trigger `honey-internal`) |
| 58 | `ct status dnat ip daddr $NS ip saddr @dns_secondaries meta l4proto { tcp, udp } th dport 53 accept` | OK | Restricted to HE secondaries only |
| 59–61 | `wg0` → `$ZNC:6697`, `$CANARY` (all), `$LOGMON:22` | OK | Matches `[wireguard.forward]` |
| 62 | `iifname "wg0" icmp type echo-request accept` | **NOTE (SR-27)** | Unscoped destination: allows WG peers to ping `honey` or external internet through host |
| 63 | `limit rate 10/s log prefix "FWD-DROP: " level info` | OK | Logs all remaining drops (IPv4 and IPv6) before `policy drop` |

### 4.3 `table ip edge_nat`, `chain postrouting` (`policy accept`)

- Line 72: `ip saddr $NS oifname $PUBIF snat to $IP_NS` (`priority srcnat - 1`). Ensures
  BIND NOTIFYs originate from `$IP_NS` rather than host primary IP. IPv4-only (`ns` sets
  `listen-on-v6 none`).

### 4.4 `table bridge isolate`, `chain forward` (`policy accept` + explicit `drop` for `incusbr0`)

| Line | Rule | Verdict | Notes |
|---|---|---|---|
| 12 | `meta ibrname != "incusbr0" accept` | **NOTE (SR-27)** | Leaves any other bridge (e.g., `honeynet` if a second container were added) unfiltered |
| 13 | `ether type arp accept` | OK | Required for IPv4 ARP (note: L2 ARP spoofing unfiltered — acceptable on v0.1 single-tenant; **SR-27**) |
| 14 | `ether type ip6 ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept` | OK | Properly scoped IPv6 ND (good template to copy for `inet edge input` L29) |
| 15 | `ct state established,related accept` | OK | Supported by `nf_conntrack_bridge` (`modules-load.d/vanityhost.conf`) |
| 16 | `ether type ip ip daddr 10.10.10.224 tcp dport 514 accept` | OK | Backnet → `logmon:514` |
| 17 | `ether type ip ip daddr 10.10.10.230 accept` | OK | Any backnet source → `canary` (triggers `canary-hit`) |
| 18 | `meta pkttype { broadcast, multicast } drop` | OK (silent) | Keep silent (link noise: IGMP, MLD, RS, DHCP) |
| 19–20 | `limit rate 5/s log prefix "FWD-DROP: " level info` + `drop` | OK | Logs & drops all other bridged unicast (both IPv4 and IPv6) |

### 4.5 Silent drops summary

| Chain | Silent drop | Recommendation | Ref |
|---|---|---|---|
| `inet edge input` L27 | `ct state invalid drop` | **Keep silent** (malformed/late packets; avoids log floods) | — |
| `inet edge input` policy | `incusbr0` → host (non-53/67, e.g. `:22`) | **SHOULD LOG** (`FWD-DROP:` or `HOST-DROP:`) | **SR-09** |
| `inet edge input` policy | `honeynet` → host (non-67 once DNS fixed, e.g. `:22`) | **SHOULD LOG** (`HONEY-OUT:`) | **SR-14** |
| `inet edge input` policy | `wg0` → host (non-22) | **SHOULD LOG** (`FWD-DROP:`) | **SR-09** |
| `inet edge input` policy | IPv6 from `$CANARY` (non-ICMPv6) | **SHOULD LOG** (`CANARY-OUT:`) | **SR-18** |
| `inet edge forward` L46 | `ct state invalid drop` | **Keep silent** | — |
| `inet edge forward` L47 | `$CANARY` stale TCP (`syn\|ack != syn`) | **Keep silent** (intentional anti-false-page) | — |
| `inet edge forward` L52 | `honeynet` stale TCP (`syn\|ack != syn`) | **Keep silent** (intentional anti-false-page; packets still dropped) | — |
| `bridge isolate forward` L18 | `meta pkttype { broadcast, multicast } drop` | **Keep silent** (IGMP/MLD/RS/DHCP link noise) | — |
| All chains | Excess packets above `limit rate` | **Keep silent** (log-flood protection) | — |

### 4.6 IPv6 parity summary

- Bridges set `ipv6.address=none` (`05-incus.sh:133,137`), `named` sets `listen-on-v6 none`,
  and `inet edge` covers both IPv4 and IPv6 by default (`policy drop`).
- **Gaps (**SR-18**):**
  1. `inet edge input` L29 (`meta l4proto ipv6-icmp accept`) accepts **all** ICMPv6 types on
     **all** interfaces before `$CANARY` and `honeynet` rules (unlike `bridge isolate` L14,
     which restricts ICMPv6 to `nd-neighbor-solicit, nd-neighbor-advert`).
  2. All `$CANARY` rules (`input` L30–32, `forward` L47–49) match IPv4 only (`ip saddr $CANARY`),
     while `incusbr0` accept rules (`input` L33–34, `forward` L50) are dual-stack. Linux
     still assigns `fe80::/64` link-local IPv6 addresses to container `eth0` unless
     `disable_ipv6=1` is set.
  3. `bridge isolate` properly logs and drops non-ND IPv6 unicast as `FWD-DROP:` (good;
     note `defcon`'s `rules.rs` IP parser for `FWD-DROP` should be checked in lab for IPv6
     `SRC=` handling).

---

## 5. SSH configuration review

The repository installs two `sshd` drop-ins:

1. **Host:** `/etc/ssh/sshd_config.d/10-hardening.conf`
   (`templates/host/etc/ssh/sshd_config.d/10-hardening.conf`, installed by `01-base.sh`,
   updated by `09-viewers.sh` and `11-backup.sh`).
2. **`logmon`:** `/etc/ssh/sshd_config.d/50-local.conf` (inline heredoc in
   `phases/08-defcon.sh:91-102`).

| Setting | Host (`10-hardening.conf`) | `logmon` (`50-local.conf`) | Assessment |
|---|---|---|---|
| `PermitRootLogin` | `no` (verified via `sshd -T`) | `no` (**not** verified via `sshd -T`) | Host OK; `logmon` lacks `sshd -T` check (**SR-21**) |
| `PasswordAuthentication` | `no` (verified via `sshd -T`) | `no` (**not** verified via `sshd -T`) | Host OK; `logmon` lacks `sshd -T` check (**SR-21**) |
| `KbdInteractiveAuthentication` | `no` (not in `sshd -T` check) | `no` | Set in both |
| `AuthenticationMethods` | **Unset** | **Unset** | Recommend `publickey` explicitly (**SR-21**) |
| `AllowUsers` | `admin viewer` (+ `vhbackup` when backup enabled) | `spool` | Set in both; host `AllowUsers` has no `@<wg_net>` restriction for `viewer`/`vhbackup` if break-glass SSH is enabled (**SR-21**) |
| `X11Forwarding` | `no` | `no` | Set in both |
| `AllowTcpForwarding` | **Unset** (defaults to `yes`) | `no` | Missing on host (**SR-21**; `viewer`/`vhbackup` covered by `restrict`, not `admin_user`) |
| `AllowAgentForwarding` | **Unset** (defaults to `yes`) | `no` | Missing on host (**SR-21**) |
| `AllowStreamLocalForwarding` | **Unset** (defaults to `yes`) | **Unset** (defaults to `yes`) | Missing in both — allows Unix-socket forwarding (e.g. Incus socket; **SR-21**) |
| `PermitTunnel` | **Unset** (defaults to `no`) | `no` | Missing explicitly on host (**SR-21**) |
| `AuthorizedKeysFile` | **Unset** (defaults `.ssh/authorized_keys .ssh/authorized_keys2`) | `/etc/ssh/authorized_keys/%u` | Safe for `viewer`/`vhbackup` (`root:root 0755` homes); explicit on `logmon` is cleaner |
| `MaxAuthTries` | **Unset** (defaults to `6`) | **Unset** (defaults to `6`) | Missing in both; recommend `3` (**SR-21**) |
| `LogLevel` | **Unset** (defaults to `INFO`) | **Unset** (defaults to `INFO`) | Missing in both; recommend `VERBOSE` (verify `defcon` regexes in lab first; **SR-21**) |
| Key types (`PubkeyAcceptedAlgorithms` / `HostKeyAlgorithms`) | **Unset** (Debian 13 OpenSSH 10 defaults) | **Unset** (Debian 13 OpenSSH 10 defaults) | Unset; plus all 4 phase key-validator regexes (`01-base:36`, `08-defcon:67`, `09-viewers:104`, `11-backup:101`) accept legacy `ssh-rsa` without minimum key size (**SR-26**) |
| Drop-in precedence & verification | `10-hardening.conf` + `sshd -t` + `sshd -T` | `50-local.conf` + `sshd -t` only (**no `sshd -T`**) | OpenSSH is **first-match-wins**: any `<50` drop-in in `logmon` silently overrides `50-local.conf` (**SR-21**) |

---

## 6. New findings (`SR-16`–`SR-28`)

Continues `docs/security-review.md` §6 (`SR-01`–`SR-15`). Summary of new static findings:
**0 Critical · 3 High · 7 Medium · 3 Low** (neon); the operator raised SR-19 to High and
merged SR-14 into SR-16. SR-29 and SR-30 come from the SR-28 runs (§7).

| ID | Severity | Component | Finding | Evidence | Production impact | Status |
|---|---|---|---|---|---|---|
| **SR-16** | **High** | `03-firewall`, `05-incus` (`honeynet`) | **`honeynet` permits recursive DNS egress via host `dnsmasq`, bypassing zero-egress isolation.** `05-incus.sh` creates `honeynet` with `ipv4.nat=false` and `ipv6.address=none` but does not set `dns.mode=none`, leaving Incus's `dnsmasq` forwarding DNS upstream; `inet edge input` accepts `iifname "honeynet"` port `53/udp+tcp` (unlike `canary`, which gets `67/udp` only). | `phases/05-incus.sh:136-137`, `templates/host/etc/nftables.conf:25`, `lib/render.py:244-245` | A compromised `honey` container can exfiltrate data or run DNS C2 directly to the internet through the host's `dnsmasq` without triggering `HONEY-OUT`.  **irc: yes** (snapshot 2026-12-01: honeynet has no `dns.mode`, input accepts honeynet :53).  **irc: yes** for the ICMPv6 accept (same input chain); the `$CANARY` part applies once the canary fix set is in. Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 5 (the firewall half; dns.mode is Incus state, listed there; not applied). | **FIXED** (honeynet `dns.mode=none` (05-incus), no :53 accept for the honeynet; `getent hosts deb.debian.org` in honey no longer resolves and the query is `HONEY-IN` → `honeypot-to-host:2`; coverage row 16-honey-dns, lab 2026-12-04) |
| **SR-17** | **High** | `08-defcon` (`logmon`, `spool`) | **`spool` (SSH pull user in `logmon`) shares primary group `defcon` with `[secrets].alerts_file`.** `spool` is created with `--gid defcon` to read `out_dir` (`0750 defcon:defcon`), which also grants OS-level read permission on `/etc/defcon/alerts.toml` (`0640 root:defcon`, containing Discord bot token and ntfy URL). | `phases/08-defcon.sh:84,130-131,148-149` | Any `rrsync` bypass, symlink escape, or code execution as `spool` immediately exposes `logmon`'s Discord bot token and ntfy alert URL (violates least privilege).  **irc: no** (no `spool` user on irc yet; comes with the digest pull). | **FIXED** (spool in its own group only; out_dir `defcon:spool` 2750 setgid; vh-diskcheck/vh-ct-update chown to the directory's group; lab: spool reads the summaries, `cat` of the alerts file refused (coverage checks 17-*, 50-defcon self-test)) |
| **SR-18** | **High** | `03-firewall` (`nftables.conf`, IPv6) | **Unconditional `meta l4proto ipv6-icmp accept` before `$CANARY` drop, and IPv4-only `$CANARY` rules paired with dual-stack `incusbr0` accepts.** `inet edge input` L29 accepts all ICMPv6 types (echo-request, RA, redirect) on all interfaces before `$CANARY`/`honeynet` rules; `$CANARY` rules (`input` L30–32, `forward` L47–49) match `ip saddr $CANARY` (IPv4 only), whereas `incusbr0` rules (`input` L33–34, `forward` L50) match both IPv4 and IPv6. | `templates/host/etc/nftables.conf:21-24,37-38`, rendered `/etc/nftables.conf:29-34,47-50` | External hosts can send un-rate-limited ICMPv6 probes/RAs; `canary` and `honey` can reach the host over ICMPv6 without logging `CANARY-OUT`/`HONEY-OUT`; `canary` link-local `fe80::` traffic bypasses its IPv4-only blocks. **irc: yes** (snapshot: `meta l4proto ipv6-icmp accept` on every interface). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 5 (not applied). | **FIXED** (input: ICMPv6 limited to ND everywhere plus RA/errors on the uplink; backnet → internet accept IPv4 only; backnet/honeynet/WireGuard catch-alls are family-agnostic; defcon 0.6.0 scores an IPv6 link-local FWD-DROP as a container. Lab: canary and honey reach nothing over IPv6 (all-nodes ping answers only themselves; canary → logmon:514 over link-local dropped and paged, IPv4 control connects): coverage 18-v6-*) |
| **SR-19** | **High** (operator, 2026-12-03) | `09-viewers` (`weblog`, `honeylog`) | **Host-root `tail -F` follows symlinks inside untrusted container rootfs.** Both scripts run as host `root` via `sudoers.d/viewers` and open `/var/lib/incus/storage-pools/.../containers/{www,honey}/rootfs/var/log/...` directly in the host mount namespace instead of using `incus exec`. | `templates/host/usr/local/bin/weblog:5,15`, `templates/host/usr/local/bin/honeylog:4,7-8`, `lib/render.py:525-526` | A compromised `honey` or `www` container can replace its log file with a symlink to a host FIFO, `/dev/urandom` (host-root DoS/CPU spin), or a host JSON file (disclosed through `jq` to `viewer`).  **irc: yes** (irc's `weblog`/`honeylog` tail the rootfs paths as root). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 2 (not applied). | **FIXED** (weblog and honeylog read through `incus exec <ct> -- tail`: a planted symlink resolves inside the container; lab: the host's file never shown, the container's own file at the link target shown (control), no `tail` left behind: coverage 19-symlink-www/-honey) |
| **SR-20** | **Medium** | `09-viewers` (`weblog`, `honeylog`, `attackcheck`) | **Untrusted HTTP/honeypot strings are printed to the operator's terminal without stripping ANSI/OSC escape sequences.** `jq -r @tsv` preserves `\x1b` (ESC) and C0/C1 control characters in URIs, User-Agents, and honeypot credentials/commands. | `templates/host/usr/local/bin/weblog:16-28`, `templates/host/usr/local/bin/honeylog:9-16`, `templates/_parts/attackcheck-web.sh:3,8` | Unauthenticated internet traffic to `www` or `honey` can inject terminal escape sequences (spoofing, OSC 52 clipboard abuse, terminal-emulator exploits) into an operator's interactive SSH session. **irc: yes** (same viewers). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 2 (not applied). | **FIXED** (weblog, honeylog and attackcheck replace C0/C1 control characters (U+0000–U+001F, U+007F–U+009F) with `?` in every attacker-supplied field, in jq, UTF-8 intact; lab: a real FTP login to the honeypot with `ESC[31m` in the user name shows without the ESC: coverage check 20-escape) |
| **SR-21** | **Medium** | `01-base`, `08-defcon`, `09-viewers`, `11-backup` (`sshd`) | **Incomplete SSH hardening and `logmon` drop-in precedence risk.** Host `10-hardening.conf` omits `AllowTcpForwarding`, `AllowAgentForwarding`, `AllowStreamLocalForwarding`, `PermitTunnel`, `AuthenticationMethods publickey`, `MaxAuthTries`, and `LogLevel VERBOSE` (and allows `viewer`/`vhbackup` over break-glass SSH if enabled). `logmon` installs `50-local.conf` (loses first-match-wins to any `<50` drop-in) and skips `sshd -T` verification. | `templates/host/etc/ssh/sshd_config.d/10-hardening.conf:1-5`, `phases/08-defcon.sh:91-110`, `phases/01-base.sh:104-111` | Host retains TCP/agent/Unix-socket forwarding (incl. Incus socket); an earlier `sshd_config.d` drop-in in `logmon` could silently weaken `PermitRootLogin`/`PasswordAuthentication`/`AllowUsers` undetected. **irc: yes** (snapshot sshd drop-in has none of these). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 4 (not applied). | **FIXED, one item accepted**: host `10-hardening.conf` adds `AllowTcpForwarding no` (setting `[host.sshd].allow_tcp_forwarding`), `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `PermitTunnel no`, `LogLevel VERBOSE`, `AuthenticationMethods publickey` (when passwords are off); logmon's drop-in is `05-vanityhost.conf` (sorts first) and 08 verifies the effective settings with `sshd -T`; the viewer and backup pull users are admitted only from the WireGuard network (`AllowUsers viewer@<wg net> vhbackup@<wg net>`, `[host.sshd].service_users_wireguard_only`, default true; coverage 21-viewer-wg/21-viewer-uplink: the same key accepted over WireGuard, refused from the uplink; lab 2026-12-04). **Accepted by the operator 2026-12-04:** `MaxAuthTries` stays at OpenSSH's 6 (01 reloads sshd without a rollback timer: an agent with many keys would lock the admin out). To tighten it later: first give 01-base's sshd reload a rollback timer (like the production fix set's `arm_rollback`, or 02-04's apply/confirm), then set 3. |
| **SR-22** | **Medium** | `03-firewall` (`nftables.conf`) | **Missing `iifname $PUBIF` on WireGuard and `www`-ping accept rules in `inet edge input`.** `ip daddr $IP_WG udp dport 51820 accept` and `ip daddr $IP_WWW icmp type echo-request ... accept` match packets from any interface. | `templates/host/etc/nftables.conf:28-29`, rendered `/etc/nftables.conf:38-39` | Because `$IP_WG` and `$IP_WWW` are local host IPs, `honey` (`honeynet`) or backnet containers sending UDP to `$IP_WG:51820` or ICMP to `$IP_WWW` hit `input` and are silently accepted instead of logging `HONEY-OUT` / `FWD-DROP`. **irc: yes** (snapshot: both rules without `iifname`). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 5 (not applied). | **FIXED** (WireGuard and the www ping accept only `iifname $PUBIF`) |
| **SR-23** | **Medium** | `07-roles`, `tools/build-defcon.sh`, `tools/install-clusterwatch.sh`, `components/backup` | **Dependency and binary pinning gaps.** (1) `build-defcon.sh` and `install-clusterwatch.sh` omit `--locked` on `cargo build`/`test`; (2) `roles/honey/constraints.txt` pins Python versions without `--require-hashes` wheel sha256s; (3) `vh-backup` invokes `age` and `age-plugin-yubikey` via unpinned `PATH` lookup during workstation `restore`. | `tools/build-defcon.sh:44-45`, `tools/install-clusterwatch.sh:45`, `phases/07-roles.sh:221`, `roles/honey/constraints.txt`, `components/backup/vh-backup:76,506`, `tools/install-backup.sh:99-106` | Silent `Cargo.lock` drift during builds, re-uploaded PyPI wheels without hash checks, or a trojanized `age`/`age-plugin-yubikey` on workstation `PATH` during restore would bypass integrity checks. | **FIXED**: `--locked` on every cargo test/build (build-defcon.sh, install-clusterwatch.sh); the OpenCanary venv installs from `roles/honey/requirements.lock` with `pip install --require-hashes --no-deps` (every file PyPI publishes for each pinned version, 618 sha256s, `lib/lockhoney.py`; setuptools first, the sdist-only packages built with it, `--no-build-isolation`); `vh-backup` runs `age` by absolute path (`age_binary`, default `/usr/bin/age`, a relative value is a config error) with PATH limited to `age_plugin_dir` and the system directories for `age-plugin-yubikey`. Production's canary/honey keep their unhashed 0.9.10 venv until a fix set. |
| **SR-24** | **Medium** | `components/digest/vh-digest`, `components/backup/vh-backup`, `components/clusterwatch` | **Workstation SSH pullers omit `StrictHostKeyChecking=yes` when `known_hosts` is empty (default), and `vh-digest`/`clusterwatch` do not shell-quote `rsync -e` paths.** | `components/digest/vh-digest:43,111-114`, `components/backup/vh-backup:76,198-202`, `components/clusterwatch/src/main.rs:203-207,301` | If `~/.ssh/config` sets `StrictHostKeyChecking accept-new`, automated pulls silently accept a MITM/changed host key; unquoted paths break on spaces or allow SSH option injection from config. **irc: n/a** (workstation tools). | **FIXED** (vh-digest, vh-backup, clusterwatch 0.1.10: `StrictHostKeyChecking=yes` always on the command line; key and known_hosts paths shell-quoted for `rsync -e`) |
| **SR-25** | **Low** | `09-viewers` (`sudoers.d/viewers`, `weblog`, `vh-view`, viewers) | **Sudoers and viewer script hardening gaps.** (1) `sudoers.d/viewers` lists bare paths without argument constraints (allowing `dnscheck --syslog` if `vh-view` were bypassed) and omits explicit `Defaults`; (2) `weblog -n` (missing count) hits `shift 2` without `set -e` and enters an **infinite loop as root**; (3) `scopelog`/`honeylog`/`defconlog` ignore trailing args `$3+`; (4) `vh-view:13` crashes on unbound `SSH_CLIENT` under `set -u` before logging. | `templates/host/etc/sudoers.d/viewers:4-5`, `templates/host/usr/local/bin/weblog:7-13`, `templates/host/usr/local/bin/{scopelog,honeylog,defconlog}:5`, `templates/host/usr/local/bin/vh-view:10,13` | `admin_user` running `weblog -n` hangs in a 100%-CPU root loop; weaker defense-in-depth on `viewer` sudoers; local/non-SSH invocation of `vh-view` exits without syslog audit line. **irc: yes** for weblog `-n` (same script). Production fix: `~/cluster_docs/fixes/2026-12-04-security` part 2 (not applied). | **FIXED** (sudoers: `Defaults:<viewer> env_reset, secure_path, !mail_badpass` and `dnscheck ""` (no arguments); weblog `-n` without a count is a usage error, not a root loop; scopelog/honeylog/defconlog accept nothing but `-n N`; vh-view logs `from local` without SSH_CLIENT under `set -u`) |
| **SR-26** | **Low** | `01-base`, `08-defcon`, `09-viewers`, `11-backup` (`sshd`) | **SSH key validators accept legacy `ssh-rsa` (any key size) and `sshd` drop-ins leave `PubkeyAcceptedAlgorithms` / `HostKeyAlgorithms` unset.** | `phases/01-base.sh:36`, `phases/08-defcon.sh:67`, `phases/09-viewers.sh:104`, `phases/11-backup.sh:101`, `templates/host/etc/ssh/sshd_config.d/10-hardening.conf` | Relies solely on Debian 13 OpenSSH 10 defaults (which block SHA-1 `ssh-rsa` signatures, mitigating hash risk, but do not prevent adding weak RSA keys or enforce `ed25519`/`sk-ed25519`). | **FIXED as far as decided**: the viewer, digest-pull and backup-pull key files refuse RSA keys under 3072 bits (08/09/11); 01-base **warns** about an RSA key under 3072 bits in the admin's own file (refusing could lock the admin out). Not changed, by decision: `PubkeyAcceptedAlgorithms` (OpenSSH 10's defaults already refuse SHA-1 signatures). |
| **SR-27** | **Low** | `03-firewall` (`nftables.conf`, `nftables-isolate.nft`) | **Minor firewall scoping gaps:** `inet edge forward` L62 allows `wg0` ICMP echo-request to any destination (incl. `honey` and internet); `bridge isolate` L12 filters `incusbr0` only (`meta ibrname != "incusbr0" accept`) and permits unfiltered L2 ARP on `incusbr0`. | Rendered `/etc/nftables.conf:62`, `/etc/nftables-isolate.nft:12-13`, `lib/render.py:271-272` | Low impact on v0.1 single-tenant host; scoping `wg0` ping to `$BACKNET` and matching `honeynet` in `bridge isolate` improves defense-in-depth ahead of multi-tenant P2. **irc: yes** (snapshot: `iifname "wg0" icmp type echo-request accept`). | **FIXED, rest accepted**: WireGuard echo-requests are forwarded to the backnet only (not the honeypot, not the internet). Accepted (2026-12-04): no `bridge isolate` on the honeynet (one container on it: nothing to isolate; revisit when P2 adds a second) and ARP on incusbr0 (needed for IPv4; the isolate table's IPv4 rules still apply). |
| **SR-28** | **Medium** → closed with the runs below | `dependencies`, `secrets` (review gate) | **`gitleaks`, `cargo-audit`, and `pip-audit` are not installed on this workstation; CVE and full-entropy secret scans remain incomplete.** | Workstation environment (`gitleaks`, `cargo-audit`, `pip-audit` absent); `components/defcon/Cargo.lock` (90), `components/clusterwatch/Cargo.lock` (325), `roles/honey/constraints.txt` (36) | Known CVEs in pinned Rust crates or OpenCanary/Twisted packages and any high-entropy secrets outside `private.toml` patterns remain unchecked until these tools are run before go-live (§5 gate item 6). | **FIXED** (2026-12-04: `tools/security-gate.sh`, 6/6 with `--pip-audit-in-lab`, §7; the status cell corrected 2026-12-09 after neon's verification) |
| **SR-29** | **High** | `07-roles` (`honey`), `roles/honey/constraints.txt` | **Twisted 26.4.0 in the public honeypot has unauthenticated memory/CPU exhaustion CVEs, and `honey` has no resource limits.** CVE-2026-115778 (telnet subnegotiation, unbounded allocation; honey's port 23), CVE-2026-115877 (HTTP header smuggling), GHSA-vpp8-g58w-m8mp (HTTP/2 CPU) and four more; fixed only in 26.10.0rc1 (no stable release yet). `incus config show honey --expanded` has no `limits.*`, so one internet client can take memory from the whole host (www, ns, logmon). | pip-audit (§7); lab `incus config show honey --expanded` | **irc: yes** (snapshot STATE.txt: no `limits.*` on any container). | **FIXED in vanityhost**: honey and canary get `limits.memory=512MiB`, `limits.cpu=1`, `limits.processes=256` (07-roles); **Twisted 26.10.0** (stable since 2026-10-30; fixes the telnet/HTTP DoS CVEs) and zope.interface 8.7 in the constraints and the hash lock, installed with `--no-deps` because OpenCanary 0.9.10 (the newest) pins `twisted==26.4.0`; lab 2026-12-04: see §1.3. Production's honey/canary still run 26.4.0: a fix set of their own (a venv rebuild). |
| **SR-30** | **Low** | `roles/honey/constraints.txt` | **Other pinned packages with advisories that the decoys don't reach:** pyasn1 0.6.4 (4 quadratic-CPU decoder CVEs, fix 0.6.5; only reachable if a decoy decodes attacker ASN.1, e.g. an SNMP module, which neither enables), urllib3 2.7.0 (3, client-side streaming/proxy TLS; the decoys make no HTTP requests), setuptools 83.0.0 (Windows-only wheel install path). | pip-audit (§7) | irc: the same freeze. | OPEN: bump with the next freeze change. |

---

## 7. Tool runs (SR-28, 2026-12-04, HEAD `026e1d2`)

- **`cargo audit`** (advisory DB: 1597 advisories):
  - `components/defcon` (90 crates): **no advisories.**
  - `components/clusterwatch` (325 crates): **0 vulnerabilities**; warnings: `paste`
    unmaintained (RUSTSEC-2024-0436), `ttf-parser` unmaintained (RUSTSEC-2026-0192),
    `pin-project-lite 0.2.18` yanked. All transitive through eframe/egui, workstation-only;
    no fix available upstream for the two unmaintained crates. Accepted (Low); revisit with
    the next eframe bump.
- **`gitleaks detect --log-opts=--all`** (84 commits with changes): 2 `generic-api-key` hits,
  both `yubikey_plugin_sha256` in `lab/lab.override.toml` (commits 48d307a, 05c6c7e): the
  sha256 of the public age-plugin-yubikey binary, not a secret. Fingerprints in
  `.gitleaksignore`; with it: **no leaks found.**
- **`pip-audit -r roles/honey/constraints.txt --no-deps --disable-pip`** (run in the lab VM:
  crash has no pip-audit and no `python3-venv`): **16 known vulnerabilities in 4 packages:**
  Twisted 26.4.0 (8: telnet/XML/IRC/IMAP/HTTP/HTTP2/DNS-client; fix 26.10.0rc1, one IMAP
  regex issue unfixed) → **SR-29**; pyasn1 0.6.4 (4), urllib3 2.7.0 (3), setuptools 83.0.0 (1)
  → **SR-30**. All are denial of service, client-side or Windows-only; none is code execution.
- The gate runs all three: see `tools/security-gate.sh`.

