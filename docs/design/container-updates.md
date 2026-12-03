# Design: routine updates inside containers

Status: **approved 2026-12-03** with the decisions and additions in §11; implementation
waits for lab availability. Queue item "Routine updates inside containers".

Goal: apply Debian security updates automatically inside containers (Debian-security only,
never auto-rebooting the host), log results to `logmon`, show per-container (and host
reboot-required) status in `vh-digest`, and alert (with runbook anchors) when a container
is more than `N` days behind on security updates or the host has a pending reboot.

---

## 1. How each container gets packages today

Every container runs Debian 13 (`[incus].image = "images:debian/13"`, same OS and
architecture as the host). Packages are installed once by `ct_pkg` (`phases/ct.sh`) via
`incus exec <c> -- apt-get install --no-install-recommends`. `phases/ct.sh` does not
install `unattended-upgrades`, so container packages receive no automatic security updates
after install.

| Container | Bridge (`05-incus`) | Egress (`03-firewall`) | How packages are updated today |
|---|---|---|---|
| **Host** | — | Direct uplink | `01-base` installs `unattended-upgrades`, writes `/etc/apt/apt.conf.d/20auto-upgrades` (`[host].unattended_upgrades`), enables `apt-daily-upgrade.timer`. |
| **`www`, `ns`, `logmon`, `znc`** | `[backnet].bridge` (`ipv4.nat = [backnet].nat`, default `true`) | `inet edge` forward allows `iifname <backnet> oifname $PUBIF accept`. **If `[backnet].nat = false`, containers have no direct internet.** | Manual `incus exec <c> -- apt-get update && apt-get upgrade`. `www` runs Debian's `caddy` (unpinned within `2.6.*`; `07-roles` fails if `caddy version` leaves `2.6.`). |
| **`canary`** (mandatory) | `[backnet].bridge` at `[roles.canary].backnet_ip` | Blocked by `$CANARY` rules in `inet edge` (only DHCP :67 and bridged `logmon:514`; anything else logs `CANARY-OUT` → DEFCON 2). `apt-daily*.timer` masked by `07-roles`. | Manual monthly `sudo phases/07-roles.sh -c config.toml refresh-canary`: stops OpenCanary, drops static IP for a dynamic backnet address, runs `apt-get full-upgrade`, restores static IP, re-verifies OpenCanary venv and listeners. |
| **`honey`** (optional) | `[honeynet].bridge` (`ipv4.nat = false`, hard invariant) | Only `logmon:514/tcp` allowed; any other outbound SYN logs `HONEY-OUT` → DEFCON 2. (`07-roles` does **not** currently mask `apt-daily*.timer` inside `honey` — fixed by `12-updates`.) | No OS refresh command today. `07-roles` moves `honey` onto `[backnet].bridge` only when required packages are missing or the OpenCanary venv differs from `[honey].constraints`. |

Two logging constraints in the existing code also shape the design:

1. **`logmon` does not forward to itself** (`lib/render.py`: `common("logmon", forward=False,
   heartbeat=False)`). `10-receive.conf` only accepts TCP port 514 (`imtcp`); local syslog
   inside `logmon` stays in `logmon`'s `/var/log/syslog` and never reaches
   `[logging].remote_dir` where `defcon` tails.
2. **`honey` is quarantined on `logmon`** (`templates/logmon/etc/rsyslog.d/10-receive.conf`):
   anything from `honey` whose `$programname` is not `opencanary` or `heartbeat` is diverted
   to `honey/untrusted.log` (ignored by `defcon`). We must not widen that allowlist.

---

## 2. Update mechanism: host-driven `unattended-upgrades` (`phases/12-updates.sh`)

Two options were considered:

- **Option A (rejected):** autonomous `apt-daily-upgrade.timer` inside each container.
  Uncoordinated timing collides with Incus's `@daily` snapshot (00:00) and
  `vh-backup-export` (02:30), fails without a proxy when `[backnet].nat = false`, cannot
  cover `canary` or `honey`, and cannot report `logmon` or `honey` into `defcon` without
  weakening `honey`'s quarantine or adding loopback forwarding to `logmon`.
- **Option B (approved, decision 1):** Debian `unattended-upgrades` inside containers,
  triggered sequentially by one host-side timer via `incus exec`, installed by a dedicated
  phase **`phases/12-updates.sh`** (decision 6; checked by `10-selftest` on later runs).

`phases/12-updates.sh` installs `unattended-upgrades` and `needrestart` inside each
auto-updated backnet container (`www`, `ns`, `znc`, `logmon`) with minimal, neutral
Debian-security-only drop-ins (`Automatic-Reboot "false"`), **masks** `apt-daily.timer`
and `apt-daily-upgrade.timer` inside **every** container (including `honey`, fixing
today's gap), and installs one host-side systemd timer (`vh-ct-update.timer` →
`/usr/local/sbin/vh-ct-update`).

Each run on the host does, in order:

1. **Host-side security index refresh & pending-update scan (zero container egress):**
   Because the host and every container run Debian 13 on the same architecture, the host's
   own `/var/lib/apt/lists/*debian-security*Packages` index already knows every current
   Debian-security package version. After refreshing the host's apt lists, a small Python
   helper reads `incus exec <c> -- dpkg-query -W -f='${Package}\t${Version}\n'` for **every**
   enabled container (including `canary` and `honey`) and compares installed versions
   against the host's Debian-security `Packages` index. That yields an exact
   `pending_security` count per container without giving `canary` or `honey` any network
   access.
2. **Host reboot-required check (decision 7):**
   Check `/var/run/reboot-required` on the host (recording `reboot_required_since` in
   `/var/lib/vanityhost/updates/host.json`, cleared once the file disappears after a
   reboot). Never auto-reboot the host.
3. **Apply Debian-security upgrades sequentially, with `logmon` LAST (decision 9):**
   Process all other enabled backnet containers first (`www`, `ns`, `znc`), and **`logmon`
   last** in every run, so `logmon`'s own `rsyslog`/`defcon` restarts cannot drop or delay
   the `vh-updates` log lines emitted about the other containers.
   For each container, run:
   - `incus exec <c> -- apt-get update -qq`
   - `incus exec <c> -- unattended-upgrade` (Debian-security origins only, locking, dpkg
     recovery)
   - `incus exec <c> -- apt-get clean` (keeps `.deb` files out of Incus `dir` snapshots)
   - **Connectivity requirement in v1 (decision 2):** containers reach `security.debian.org`
     either via `[backnet].nat = true` or via `[updates].apt_proxy` (`Acquire::http::Proxy`).
     If `[updates].enabled = true`, `[backnet].nat = false` and `[updates].apt_proxy` is
     empty, `lib/config.py check` **FAILs** (offline host-fetched `.deb` push is deferred;
     see §12).
4. **Post-upgrade service health check:** verify the container's core units are still
   `active` (`caddy` + `caddy version` still `2.6.*` in `www`, `named` in `ns`, `rsyslog`
   and `defcon` in `logmon`, `znc` in `znc`, `rsyslog` + `heartbeat.timer` in all). A
   failed check logs `FAILED stage=verify` (DEFCON 2) and does not abort the remaining
   containers.
5. **Re-scan pending updates, update state, log to `logmon`, and publish status for the
   digest:** update `/var/lib/vanityhost/updates/<role>.json` (and `host.json`), emit
   structured `local6` syslog lines from the host via `logger -t vh-updates` (forwarded by
   the host's existing `50-forward.conf` into `logmon`), and — after `logmon` itself is
   updated and verified healthy — atomically push `[defcon].out_dir/updates.json` into
   `logmon` for `vh-digest`.

**Why Option B fits vanityhost:**

- Uses Debian's own `unattended-upgrades` origin filter (`Debian-Security` only) rather than
  reimplementing apt dependency resolution.
- One controlled time window after nightly snapshots and backup exports (§5).
- Neutrality preserved: containers hold only stock Debian apt/needrestart drop-ins with
  comments stripped by `lib/render.py`'s `neutralise()` (zero `vanityhost`/`logmon`/
  `canary`/`honey` strings inside containers).
- Uniform logging and digest reporting for **every** container — including `logmon` and
  `honey` — without modifying `10-receive.conf` or loosening `honey`'s quarantine.

---

## 3. Service restarts (`needrestart`) and `defcon` tail persistence

`unattended-upgrades` restarts a daemon when that daemon's own package is upgraded (via
dpkg maintainer scripts), but **not** when a shared library it links against (`libssl3t64`,
`libc6`, `libz1`, `libbind9-*`, etc.) is upgraded. Leaving old library versions mapped in
long-running services defeats security updates.

Setup inside each auto-updated container (`www`, `ns`, `znc`, `logmon`, decision 5):

- Install `needrestart` (`--no-install-recommends`) alongside `unattended-upgrades`.
- Install a neutral drop-in `/etc/needrestart/conf.d/50-auto.conf`:
  ```perl
  $nrconf{restart} = 'a';        # restart affected services automatically
  $nrconf{kernelhints} = 0;      # containers share the host kernel
  $nrconf{ucodehints} = 0;       # no CPU microcode inside containers
  ```
- Install a neutral apt drop-in `/etc/apt/apt.conf.d/52security-only` setting:
  - `Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"; };`
  - `Unattended-Upgrade::Automatic-Reboot "false";`
  - `Unattended-Upgrade::Remove-Unused-Dependencies "true";`
  - `APT::Clean-Installed "true";`
  - (When `[updates].apt_proxy` is non-empty, `Acquire::http::Proxy "<url>";`.)
- **No host reboot, ever:** `Automatic-Reboot "false"` on the host (`01-base`) and in every
  container. Host kernel updates remain an operator-scheduled reboot, tracked via
  `/var/run/reboot-required` in `updates.json`, `vh-digest`, and `host-reboot-pending` (§7,
  §8).

### Required `defcon` change: persistent tail positions (decision 5)

Today `components/defcon/src/tail.rs` skips all existing content on startup
(`Self::open(&p, !self.started)` seeks to `md.len()`). If `needrestart` restarts
`defcon.service` (e.g., on a `libc6` security update) — or during any normal `defcon`
upgrade or restart — log lines written while `defcon` is down would be silently skipped.

Required change to `components/defcon/src/tail.rs` (and `main.rs`):

- Persist a map of `path -> { ino, pos }` to `<state_dir>/offsets.json` (inside
  `[defcon].state_dir`, already writable by `defcon` under systemd `StateDirectory=`),
  written atomically (`offsets.json.tmp` → `rename`) periodically when any offset advances
  and on clean shutdown (`SIGTERM`/`SIGINT`).
- On startup, when scanning `<log_dir>/<host>/*.log`:
  - If `<state_dir>/offsets.json` does not exist yet (fresh install), preserve current
    behaviour: start existing files at EOF so historical logs are not re-alerted.
  - If `<state_dir>/offsets.json` exists:
    - Saved entry present, `md.ino() == saved.ino`, and `saved.pos <= md.len()` → seek to
      `saved.pos` and process every line written while `defcon` was stopped.
    - Saved entry present, but `md.ino() != saved.ino` (rotated while stopped) or
      `md.len() < saved.pos` (truncated) → start at `0`.
    - File has no saved entry (new log file created while stopped) → start at `0`.
- Drop entries for deleted files during save so `offsets.json` stays bounded.
- Note: `--replay LOGFILE` never reads or writes `offsets.json`.

### Per-service restart behaviour

| Container / service | Impact of automatic restart | Mitigation |
|---|---|---|
| `logmon` / `rsyslog` | Brief (<1 s) pause accepting TCP:514 | `logmon` is updated **last** (decision 9), and senders use disk-assisted queues (`50-forward.conf`: `queue.type="LinkedList"`, `action.resumeRetryCount="-1"`), buffering lines until reconnect. |
| `logmon` / `defcon` | `defcon` is dynamically linked to glibc; a `libc6` security update restarts it (<1 s). | `defcon` persists `(file, inode, offset)` in `<state_dir>/offsets.json` and resumes from the saved position on start, so zero lines written during the restart are missed. |
| `www` / `caddy` | Brief reconnect on `caddy` package upgrade (Go binary; rarely affected by C libs). | Post-upgrade check verifies `caddy.service` active and `caddy version` still `2.6.*`. |
| `ns` / `named` | Brief (<1 s) restart on `bind9`/`libssl`/`libc6` update. | External secondaries keep serving the zone until SOA expire (`1209600` s). |
| `znc` / `znc` | Active IRC sessions bounce briefly and reconnect. | Acceptable in the 03:30 maintenance window. |
| `logmon` / `ssh` | Pull user (`spool`) runs `rrsync` at 06:30 UTC, outside the 03:30 window. | Existing ssh sessions survive `ssh.service` restart anyway. |

---

## 4. Special cases: `honey` and `canary`

Both decoys run OpenCanary (`[honey].version`, currently `0.9.10`) in a Python 3.13 venv at
`[honey].install_dir` pinned to `[honey].constraints` (`roles/honey/constraints.txt`), and
neither has internet egress in live operation. Neither decoy is ever given automated egress
in v1 (decisions 3 and 4).

### OpenCanary venv vs. Debian OS packages

- Debian `unattended-upgrades` updates **Debian OS packages only** (`python3.13`, `openssl`,
  `samba`, `rsyslog`, `libc6`, etc.). Debian trixie security updates to `python3.13` stay in
  the `3.13.*` minor series and do not alter `/opt/opencanary`, so `oc_python` and
  `oc_freeze_ok` (`phases/07-roles.sh`) continue to pass.
- OpenCanary itself and its Python dependencies inside the venv are **not** updated by
  Debian security updates (decision 20: test a new `pip freeze` in the lab, update
  `roles/honey/constraints.txt` and `[honey].version`, then re-run `07-roles`).
- Any OS refresh or rebuild of `canary` or `honey` verifies `oc_python`, `oc_freeze_ok`,
  `no_pip_cache`, and `oc_listening` (as `07-roles.sh refresh-canary` already does).

### `honey`: alert-only; remedy is a clean rebuild (decision 3)

`honey` is exposed to the public internet on `[roles.honey].public_ip` and exists to be
attacked. Automatically moving `honey` onto `[backnet].bridge` would give a potentially
compromised honeypot scheduled internet egress and backnet adjacency.

- `12-updates` masks `apt-daily.timer` and `apt-daily-upgrade.timer` inside `honey` (just
  as `07-roles` already does in `canary`) so Debian's default timers cannot trigger false
  `HONEY-OUT` pages.
- `vh-ct-update` checks `honey`'s installed packages from the host via `incus exec` +
  `dpkg-query` against the host's Debian-security index (zero egress), reports
  `pending_security` in `updates.json` / `vh-digest`, and fires `container-updates-behind`
  at `[updates].decoy_stale_days` (default `35`) / `[updates].decoy_escalate_days`
  (default `60`).
- **Remedy:** clean rebuild (`incus delete --force <honey>` + `sudo phases/07-roles.sh -c
  config.toml apply`), which installs fresh Debian packages and also discards any attacker
  foothold (all logs are already on `logmon` and credentials live on the host in
  `[secrets].honey_creds_file`). Automated clean rebuild of `honey` is deferred to §12.

### `canary`: manual monthly `refresh-canary` + alerting (decision 4)

- `canary` receives **no** automated egress in v1 (`canary_auto_refresh` is not built).
- `vh-ct-update` checks `canary`'s installed packages from the host via `dpkg-query` (zero
  egress), reports `pending_security` in `updates.json` / `vh-digest`, and fires
  `container-updates-behind` at `[updates].decoy_stale_days` (default `35`) /
  `[updates].decoy_escalate_days` (default `60`).
- **Remedy:** operator runs `sudo phases/07-roles.sh -c config.toml refresh-canary` monthly
  (or when alerted); `refresh-canary` refreshes `/var/lib/vanityhost/updates/canary.json`
  and `updates.json` on completion.

---

## 5. Interaction with Incus snapshots and backup export

Nightly schedule:

| Time | Job | What it touches |
|---|---|---|
| `00:00` | Incus `default` profile (`[incus].snapshot_schedule = "@daily"`, expiry `7d`) | Freezes and copies each container's rootfs under `/var/lib/incus/storage-pools/<pool>/` (`dir` driver). |
| `02:30` (+15 min jitter) | `vh-backup-export.timer` (`docs/design/backup.md`) | Takes and deletes a temporary Incus snapshot per container to build the backup outbox. |
| **`03:30` (+15 min jitter)** | **`vh-ct-update.timer` (`12-updates`)** | Runs security upgrades sequentially (`www`, `ns`, `znc`, then `logmon` last), cleans `/var/cache/apt/archives`, checks host reboot-required, writes status. |
| `06:30 UTC` (+5 min jitter) | `vh-digest` (workstation) | Pulls `[defcon].out_dir/` (including `updates.json`) and formats the morning digest. |

Why `03:30` (after snapshots, before digest):

- **Clean rollback point:** if a Debian security update breaks a container service at 03:30,
  the `00:00` Incus snapshot is a clean, pre-update state taken hours earlier (never already
  containing the broken update).
- **No mid-`dpkg` snapshots:** running outside `00:00` and `02:30` prevents Incus from
  snapshotting a container mid-unpack or holding a stale dpkg lock inside a snapshot.
- **No snapshot disk bloat:** `apt-get clean` (and `APT::Clean-Installed "true"`) after
  every upgrade keeps downloaded `.deb` archives out of the next seven `dir`-storage
  snapshots.
- **Fresh morning digest:** running three hours before `06:30 UTC` surfaces that night's
  applied updates, failures, or pending host reboot the same morning.

---

## 6. Logging to `logmon`

`vh-ct-update` runs on the host and emits single-line structured records to syslog
(`local6`, tag `vh-updates`), following the exact pattern of `dnscheck --syslog`:

```text
APPLIED        role=www upgraded=2 pending=0 restarted=1 oldest_days=0
OK             role=ns pending=0 oldest_days=0
BEHIND         role=honey pending=3 oldest_days=38 threshold_days=35 escalate_days=60
FAILED         role=znc stage=upgrade reason=apt-exit-100
SKIPPED        role=canary reason=manual-refresh pending=1 oldest_days=12
REBOOT-PENDING role=host days=15 threshold_days=14
```

Because `local6` is already in `[logging.forward].facilities`, the host's existing
`/etc/rsyslog.d/50-forward.conf` forwards every line over TCP:514 into
`/var/log/remote/<hostname>/vh-updates.log` on `logmon` (where `defcon` tails `*/*.log`).
Because `logmon` is updated **last** (decision 9), all lines for `www`, `ns`, `znc`,
`canary`, `honey`, and `host` are delivered before `logmon` touches its own packages; any
lines written during a `logmon` `defcon` restart are preserved by `defcon`'s tail-offset
persistence (§3) and rsyslog's disk-assisted forwarding queue.

Per-role state is persisted on the host in `/var/lib/vanityhost/updates/<role>.json`
(`0640 root:root`), plus `host.json` for `/var/run/reboot-required`:

```json
{
  "role": "www",
  "checked_at": "2026-12-03T03:34:12Z",
  "last_applied": "2026-12-03T03:34:05Z",
  "last_applied_count": 2,
  "pending_security": 0,
  "pending_since": null,
  "restarted_services": ["caddy.service"],
  "status": "applied",
  "detail": ""
}
```

`pending_since` is set when `pending_security` transitions from `0` to `> 0`, kept across
runs while `pending_security > 0`, and cleared to `null` only when `pending_security == 0`.
`oldest_days` is computed from `checked_at - pending_since`, so age tracking cannot be
spoofed by clock or file changes inside a container. Similarly, `host.json` records
`reboot_required` (bool) and `reboot_required_since` (UTC timestamp, cleared when
`/var/run/reboot-required` is gone).

---

## 7. The digest line (`vh-digest`)

At the end of every run (after `logmon` itself is verified healthy, and also at the end of
`07-roles.sh refresh-canary`), the host assembles `/var/lib/vanityhost/updates/*.json`
into one summary file and pushes it atomically (`updates.json.new` → `mv`) to
`[defcon].out_dir/updates.json` (`defcon:defcon 0640`) inside `logmon`.

`vh-digest` already `rsync`s all of `[defcon].out_dir/` (`./`) via `rrsync -ro`, so no new
SSH user, forced command, or firewall rule is needed.

In `vh-digest`'s computed `numbers_block`, add an `updates:` block with the `host` line
(decision 7) plus one line per enabled container:

```text
updates (checked 2026-12-03 03:35 UTC):
  host     0 pending · reboot required (4d)
  www      0 pending · last applied 2026-12-03 (2 pkgs)
  ns       0 pending · last applied 2026-11-30 (1 pkg)
  znc      0 pending · last applied 2026-11-28 (1 pkg)
  logmon   0 pending · last applied 2026-12-03 (1 pkg)
  canary   0 pending · last applied 2026-12-01 (manual refresh)
  honey    3 pending (12d) · alert-only (rebuild to update)
```

- When the host does not need a reboot, the `host` line reads `host     0 pending · reboot
  not required`.
- If `updates.json` is absent or its `checked_at` timestamp is older than `36` hours,
  `vh-digest` prints `updates: STALE (last check <age> ago — is vh-ct-update.timer running?)`
  so a dead timer cannot go unnoticed.
- **LLM safety (`[llm].provider`):** `llm_payload()` passes only integer counts
  (`containers_behind`, `total_pending_security`, `failed_count`, `host_reboot_days`) —
  never package names, error strings, or container names — preserving `vh-digest`'s
  prompt-injection invariant.

---

## 8. Alerts and runbook entries

Add a `"vh-updates"` match arm in `components/defcon/src/rules.rs` (same structure as
`"dnscheck"`). `engine.rs`'s `runbook(rule)` automatically appends
`docs/runbook.md#<rule>` to every page and batch entry.

| Rule | Trigger | DEFCON level | Key | Runbook anchor |
|---|---|---|---|---|
| `container-updates-behind` | `BEHIND role=<r> pending=<P> oldest_days=<D> threshold_days=<T> escalate_days=<E>` | **3** when `D >= T`; **2** when `D >= E` (7/14 for backnet containers; 35/60 for `canary`/`honey`, decision 8) | `<role>` | `docs/runbook.md#container-updates-behind` |
| `container-update-failed` | `FAILED role=<r> stage=<S> reason=<R>` | **3** when `stage` is `update` or `upgrade`; **2** when `stage=verify` (service down after upgrade) | `<role>` | `docs/runbook.md#container-update-failed` |
| `host-reboot-pending` | `REBOOT-PENDING role=host days=<D> threshold_days=<T>` (decision 7) | **3** when `D >= host_reboot_days` (default `14`) | `"host"` | `docs/runbook.md#host-reboot-pending` |
| `updates-check-overdue` | No `vh-updates` line received by `defcon` for `> 36` hours (when `[updates].enabled = true`) | **3** at 36 h; **2** at 72 h | `""` | `docs/runbook.md#updates-check-overdue` |

**Runbook entries to add to `docs/runbook.md` when implemented:**

- **`#container-updates-behind`:** check `sudo systemctl status vh-ct-update.timer` and
  `journalctl -u vh-ct-update -n 50` on the host; inspect `/var/lib/vanityhost/updates/<role>.json`;
  for backnet containers check `[backnet].nat` / `[updates].apt_proxy` and run `sudo
  /usr/local/sbin/vh-ct-update`; for `canary` run `sudo phases/07-roles.sh -c config.toml
  refresh-canary`; for `honey` inspect logs and rebuild cleanly (`incus delete --force
  <honey>` then `sudo phases/07-roles.sh -c config.toml apply`).
- **`#container-update-failed`:** read `journalctl -u vh-ct-update -n 50`; if `stage=verify`
  check the failed unit inside the container (`incus exec <c> -- systemctl status <unit>`
  and `journalctl -u <unit> -n 50`); if the update broke the container, roll back to the
  `00:00` Incus snapshot (`incus snapshot list <c>`, `incus snapshot restore <c> <snap>`).
- **`#host-reboot-pending`:** inspect `/var/run/reboot-required.pkgs` on the host,
  schedule a brief maintenance window, reboot the host (`sudo reboot`), and verify
  afterwards with `sudo phases/10-selftest.sh -c config.toml apply --report-only`.
- **`#updates-check-overdue`:** verify `vh-ct-update.timer` is enabled and active on the
  host and that host-to-logmon forwarding (`50-forward.conf`) is working.

---

## 9. Config keys (new `[updates]` section)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `[updates].enabled` | bool | `true` | Installed by `phases/12-updates.sh`: container security-update drop-ins, `vh-ct-update.timer`, and `updates.json` export. |
| `[updates].schedule` | systemd `OnCalendar` | `"03:30"` | Daily run time for `vh-ct-update.timer` (`RandomizedDelaySec=15min`, `Persistent=true`). |
| `[updates].security_only` | bool | `true` | Restrict `unattended-upgrades` origins to `Debian-Security` only (never full point releases or third-party repos). |
| `[updates].needrestart` | bool | `true` | Install and enable automatic service restarts (`$nrconf{restart} = 'a'`, kernel/ucode hints off) inside auto-updated containers. |
| `[updates].stale_days` | int | `7` | Backnet containers (`www`, `ns`, `logmon`, `znc`): days behind before `container-updates-behind` fires at DEFCON 3. |
| `[updates].escalate_days` | int | `14` | Backnet containers: days behind before `container-updates-behind` escalates to DEFCON 2. |
| `[updates].decoy_stale_days` | int | `35` | `canary` and `honey`: days behind before `container-updates-behind` fires at DEFCON 3 (decision 8). |
| `[updates].decoy_escalate_days` | int | `60` | `canary` and `honey`: days behind before `container-updates-behind` escalates to DEFCON 2 (decision 8). |
| `[updates].host_reboot_days` | int | `14` | Days `/var/run/reboot-required` may stay present on the host before `host-reboot-pending` fires at DEFCON 3 (decision 7). |
| `[updates].apt_proxy` | string | `""` | Optional `Acquire::http::Proxy` URL for containers (required when `[updates].enabled = true` and `[backnet].nat = false`, decision 2). |

`lib/config.py check` additions:

- **FAIL** if `[updates].enabled = true`, `[backnet].nat = false`, and `[updates].apt_proxy`
  is empty (decision 2).
- **FAIL** if `stale_days < 1`, `escalate_days < stale_days`, `decoy_stale_days < 1`,
  `decoy_escalate_days < decoy_stale_days`, or `host_reboot_days < 1`.
- **WARN** if `schedule` falls within 30 minutes of `00:00` (Incus `@daily` snapshot) or
  `[backup].schedule` (`02:30`).

---

## 10. Lab test plan (`lab/test-container-updates.sh`)

Follows `docs/developer.md#tests-never-pass-by-not-looking`: uses `lab/testlib.sh`
(`case_begin` / `case_end`, `mark` / `expect N`, `remote_absent`, `nonempty`, `finish`) so
any zero-check case or swallowed error is an immediate `FAIL`.

1. **Install, neutrality and idempotency (`phases/12-updates.sh` from snapshot `10-selftest`):**
   - Apply `phases/12-updates.sh`; assert across all enabled containers (`expect N`,
     `N = count of containers`): `apt-daily.timer` and `apt-daily-upgrade.timer` masked in
     every container (including `honey`), `52security-only` (`Debian-Security` origin,
     `Automatic-Reboot "false"`) and `needrestart` drop-in present in backnet auto-updated
     containers (`www`, `ns`, `znc`, `logmon`), and `70-fingerprint` passes (zero giveaway
     words).
   - Assert `vh-ct-update.timer` enabled and active on the host.
   - Verify `config.py check` FAILs a fixture with `updates.enabled = true`, `backnet.nat =
     false`, and `apt_proxy = ""` (decision 2 negative control).
   - Second apply run: `0 changed`, no container or host units restarted
     (`lab/idempotency-check.sh`).
2. **Pending security update applied automatically without operator action, with `logmon` last (acceptance case):**
   - Build two tiny signed local Debian repos inside the lab test fixture:
     - a **security** repo (`Origin: Debian`, `Label: Debian-Security`, `Codename: trixie`)
       offering `vh-lab-sec` `1.0-1+deb13u1` (with `1.0-1` pre-installed in `www` and
       `logmon`), and
     - a **non-security** repo (`Origin: Debian`, `Label: Debian-Updates`, `Codename: trixie`)
       offering `vh-lab-nonsec` `2.0-1` (with `1.0-1` pre-installed in `www`).
   - **Positive control before update:** host-side checker reports `pending_security == 1`
     for `www` and `logmon`, and `dpkg-query` shows `vh-lab-sec = 1.0-1` and
     `vh-lab-nonsec = 1.0-1`.
   - Record host boot ID (`cat /proc/sys/kernel/random/boot_id`).
   - Arm `vh-ct-update.timer` with a short test override (`OnActiveSec=5s`) so systemd fires
     it with no manual `vh-ct-update` invocation, and wait for the unit to complete.
   - Assertions (`expect` exact count):
     - `vh-lab-sec` in `www` and `logmon` upgraded automatically to `1.0-1+deb13u1`.
     - `vh-lab-nonsec` in `www` stayed at `1.0-1` (**negative control:** non-security updates
       ignored).
     - Host boot ID unchanged (no auto-reboot).
     - `/var/cache/apt/archives/*.deb` absent in `www` and `logmon` (`remote_absent`, after
       verifying the directory exists).
     - `/var/log/remote/<host>/vh-updates.log` on `logmon` records `www`, `ns`, `znc`
       **before** `logmon` (decision 9 ordering check) and contains `APPLIED role=www
       upgraded=1 pending=0` (`nonempty` check first).
     - `[defcon].out_dir/updates.json` on `logmon` shows `www` and `logmon` with
       `pending_security: 0` and fresh `last_applied`.
     - `10-selftest apply --report-only` passes (Caddy still `2.6.*` and healthy).
3. **Service restart on shared-library upgrade (`needrestart`):**
   - Run a small test service inside `www` that maps a test shared library from
     `vh-lab-sec`; record its systemd `InvocationID` and PID before the upgrade.
   - Trigger the security upgrade; assert the service is `active` afterwards with a **new**
     `InvocationID` / PID (proving `needrestart` restarted it automatically).
4. **`defcon` persistent tail positions across restart (decision 5):**
   - Positive control: verify `defcon` is active and `<state_dir>/offsets.json` exists in
     `logmon`.
   - Stop `defcon.service` in `logmon`.
   - While `defcon` is stopped, append a synthetic trigger line (e.g., a test `vh-updates`
     `FAILED` line or `dnscheck` `STALE` line) to `/var/log/remote/<host>/...log` (record
     its exact count before restart).
   - Start `defcon.service` again (`--dry-run` in the lab).
   - Assertions (`expect` exact count):
     - `defcon` processes the line written while it was stopped and raises the expected
       alert in its journal.
     - Lines written *before* the stop are **not** re-processed (negative control: no
       duplicate alerts from earlier lines).
     - After rotating the log file (rename + new inode) while `defcon` is stopped and
       writing a line to the new file, starting `defcon` reads the new file from offset `0`
       and processes that line too.
5. **Behind-on-updates and host reboot-pending alerts (`defcon` in `--dry-run`):**
   - Backnet thresholds (7 / 14): leave a pending security update in `www`, backdate
     `pending_since` to 8 days ago → assert `BEHIND role=www` logged and `defcon` raises
     `container-updates-behind` at **DEFCON 3** (`docs/runbook.md#container-updates-behind`).
     Backdate to 15 days ago → assert **DEFCON 2**.
   - Decoy thresholds (35 / 60): backdate `honey`'s `pending_since` to 10 days ago → assert
     **no** `BEHIND` line (negative control: decoys use 35/60, not 7/14); backdate to 36
     days → assert **DEFCON 3**; backdate to 61 days → assert **DEFCON 2**.
   - Host reboot pending (14 days, decision 7): create `/var/run/reboot-required` on the
     host and backdate `reboot_required_since` in `host.json` to 15 days ago → assert
     `REBOOT-PENDING role=host` logged and `defcon` raises `host-reboot-pending` at
     **DEFCON 3** (`docs/runbook.md#host-reboot-pending`); remove `/var/run/reboot-required`
     and re-run → assert `host.json` clears `reboot_required` to `false`.
6. **Failure handling and alert (`container-update-failed`):**
   - Inject an apt/dpkg failure in `znc` (e.g., broken dpkg state or failing test
     post-check); run `vh-ct-update`.
   - Assert `vh-updates.log` records `FAILED role=znc`, `defcon` raises
     `container-update-failed` with `docs/runbook.md#container-update-failed`, and the
     remaining containers (`www`, `ns`, `logmon`) still completed (`expect 3` `OK`/`APPLIED`
     lines, with `logmon` last).
7. **`canary` and `honey` invariants (zero automated egress + OpenCanary venv):**
   - Positive controls: `runs canary`, `runs honey`; both listen on their configured ports.
   - Plant a pending security package in both `canary` and `honey`, then run `vh-ct-update`.
   - Assertions (`expect` exact count):
     - `updates.json` reports `pending_security >= 1` for both `canary` and `honey` via
       host-side `dpkg-query` comparison.
     - Neither `canary`'s IP/bridge nor `honey`'s bridge changed during the run.
     - Zero `CANARY-OUT` and zero `HONEY-OUT` kernel lines during the run (after verifying
       `vh-updates.log` recorded the run).
     - OpenCanary venvs still match `roles/honey/constraints.txt` and `/root/.cache/pip` is
       absent (`remote_absent`).
8. **Digest integration (`vh-digest` and offline `components/digest/test_digest.py`):**
   - Pull over the lab tunnel with `vh-digest --dry-run`: assert `numbers_block` prints the
     `host` line (including `reboot required` when planted) plus one `updates` line per
     enabled container (`expect N + 1`) matching `updates.json`.
   - Remove or backdate `updates.json` (> 36 h) and assert `vh-digest` prints `updates:
     STALE` rather than silently omitting the section.
   - Extend `components/digest/test_digest.py` (`count_ok`) to verify `updates.json`
     parsing, `host` reboot line, stale detection, and that no planted attacker strings
     reach `llm_payload()`.

---

## 11. Decisions (2026-12-03)

1. **Mechanism:** Option B confirmed — Debian `unattended-upgrades` inside containers,
   driven sequentially by one host timer (`vh-ct-update.timer`) via `incus exec`, with
   containers' own `apt-daily*.timer` masked.
2. **`[backnet].nat = false` in v1:** `lib/config.py check` **FAILs** when
   `[updates].enabled = true`, `[backnet].nat = false`, and `[updates].apt_proxy` is empty.
   Offline `.deb` push is deferred to §12 (hand-rolled dependency resolution is out of scope
   for v1).
3. **`honey`:** alert-only in v1. The remedy when behind is a clean rebuild (which also
   discards any attacker foothold). Automated clean rebuild is deferred to §12.
4. **`canary`:** stays on manual monthly `07-roles.sh refresh-canary` plus alerting.
   `canary_auto_refresh` is removed from v1 (no automated egress for `canary`).
5. **`needrestart` + `defcon` tail persistence:** `needrestart` enabled inside updated
   containers (`$nrconf{restart} = 'a'`). **Addition:** `defcon` persists tail positions
   `(file, inode, offset)` in `<state_dir>/offsets.json` and resumes from them after a
   restart instead of seeking to EOF, so lines written during a restart are never missed
   (tested by lab case 4).
6. **Phase:** dedicated **`phases/12-updates.sh`** (after `11-backup.sh`).
7. **Host reboot-required:** included — a `host` line in `updates.json` and `vh-digest`,
   and DEFCON 3 rule **`host-reboot-pending`** (`docs/runbook.md#host-reboot-pending`)
   after 14 days pending (`[updates].host_reboot_days`).
8. **Thresholds:** `www`/`ns`/`logmon`/`znc` use `stale_days = 7` (DEFCON 3) /
   `escalate_days = 14` (DEFCON 2); `canary` and `honey` use separate keys
   `decoy_stale_days = 35` / `decoy_escalate_days = 60`.
9. **Update order (addition):** `vh-ct-update` updates **`logmon` LAST** in every run, so
   `logmon`'s own `rsyslog`/`defcon` restarts cannot drop the log lines emitted about the
   other containers.

---

## 12. Later (out of scope for v1)

- **Offline host-fetched `.deb` push:** downloading Debian-security packages on the host and
  installing them into egress-less containers without `[backnet].nat = true` or a proxy
  (deferred: dependency resolution by hand is out of scope for v1).
- **Automated clean rebuild of `honey`:** scheduled or threshold-triggered destroy +
  `07-roles` recreate of `honey` from a fresh Debian 13 image to apply OS security updates
  while discarding any foothold.
