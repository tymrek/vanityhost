# Design: routine updates inside containers

Status: **draft for review** (design only, no code yet). Queue item "Routine updates inside
containers".

Goal: apply Debian security updates automatically inside containers (Debian-security only,
never auto-rebooting the host), log results to `logmon`, show per-container pending and
last-applied updates in `vh-digest`, and alert (with runbook anchors) when a container is
more than `N` days behind on security updates.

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
| **`honey`** (optional) | `[honeynet].bridge` (`ipv4.nat = false`, hard invariant) | Only `logmon:514/tcp` allowed; any other outbound SYN logs `HONEY-OUT` → DEFCON 2. (`07-roles` does **not** currently mask `apt-daily*.timer` inside `honey` — a latent gap.) | No OS refresh command today. `07-roles` moves `honey` onto `[backnet].bridge` only when required packages are missing or the OpenCanary venv differs from `[honey].constraints`. |

Two logging constraints in the existing code also shape the design:

1. **`logmon` does not forward to itself** (`lib/render.py`: `common("logmon", forward=False,
   heartbeat=False)`). `10-receive.conf` only accepts TCP port 514 (`imtcp`); local syslog
   inside `logmon` stays in `logmon`'s `/var/log/syslog` and never reaches
   `[logging].remote_dir` where `defcon` tails.
2. **`honey` is quarantined on `logmon`** (`templates/logmon/etc/rsyslog.d/10-receive.conf`):
   anything from `honey` whose `$programname` is not `opencanary` or `heartbeat` is diverted
   to `honey/untrusted.log` (ignored by `defcon`). We must not widen that allowlist.

---

## 2. Update mechanism: in-container vs. host-driven

Two options were considered:

### Option A: Autonomous `unattended-upgrades` timers inside each container

Install `unattended-upgrades` with a Debian-security-only config in `www`, `ns`, `logmon`
and `znc`, and let each container's own `apt-daily.timer` / `apt-daily-upgrade.timer` run
independently.

- **Pros:** stock Debian setup mirroring `01-base` on the host; no host-side runner script.
- **Cons:**
  - Uncoordinated timing: systemd's `RandomizedDelaySec` on `apt-daily-upgrade.timer` can
    fire right before or during Incus's `@daily` snapshot (00:00) or `vh-backup-export`
    (02:30, `docs/design/backup.md`), risking mid-`dpkg` snapshots or snapping post-update
    state before verifying the service still works.
  - Fails completely if `[backnet].nat = false` (no direct internet from containers) unless
    an HTTP apt proxy is added on the host.
  - Cannot update `canary` or `honey` (no egress), and cannot report `logmon` or `honey`
    results into `defcon` without weakening the `honey` quarantine or adding loopback
    forwarding to `logmon`.
  - No central place to compute "days behind" or write a single status file for `vh-digest`.

### Option B (Recommended): Debian `unattended-upgrades` inside containers, triggered by a host-side timer via `incus exec`

Install Debian's `unattended-upgrades` inside each container with a minimal, neutral
Debian-security-only drop-in (`Automatic-Reboot "false"`), **mask** `apt-daily.timer` and
`apt-daily-upgrade.timer` inside every container (including `honey`, fixing today's gap),
and drive updates from **one host-side systemd timer** (`vh-ct-update.timer` →
`/usr/local/sbin/vh-ct-update`).

Each run on the host does, in order:

1. **Host-side security index refresh & pending-update scan (works with zero container egress):**
   Because the host and every container run Debian 13 on the same architecture, the host's
   own `/var/lib/apt/lists/*debian-security*Packages` index already knows every current
   Debian-security package version. For **every** enabled container (including `canary` and
   `honey`, and even when `[backnet].nat = false`), a small Python helper reads
   `incus exec <c> -- dpkg-query -W -f='${Package}\t${Version}\n'` and compares installed
   versions against the host's Debian-security `Packages` index (`dpkg --compare-versions`
   or Python Debian version comparison). That yields an exact `pending_security` count per
   container without giving `canary` or `honey` any network access.
2. **Apply Debian-security upgrades sequentially in each eligible container:**
   For each backnet container (`www`, `ns`, `logmon`, `znc`), run:
   `incus exec <c> -- apt-get update -qq` followed by
   `incus exec <c> -- unattended-upgrade` (which enforces Debian-security-only origins,
   locking, and dpkg recovery) and `incus exec <c> -- apt-get clean` (keeps `.deb` files out
   of Incus `dir` snapshots).
   - **No direct internet (`[backnet].nat = false`):** if `[backnet].nat = false`, containers
     cannot reach `security.debian.org` directly. Either (a) `[updates].apt_proxy` points at
     a host-side caching proxy bound to `[backnet].host_ip` (with one `inet edge` input rule
     from `[backnet].bridge` to that port, excluding `$CANARY`), or (b) the host downloads
     the required security `.deb` files from its own uplink and pushes them into a temporary
     directory in the container for `dpkg`/`apt-get install --no-download` (no proxy daemon
     or firewall port needed). See §11 open question 2.
3. **Post-upgrade service health check:** verify the container's core units are still
   `active` (`caddy` + `caddy version` still `2.6.*` in `www`, `named` in `ns`, `rsyslog`
   and `defcon` in `logmon`, `znc` in `znc`, `rsyslog` + `heartbeat.timer` in all). A
   failed check logs `FAILED stage=verify` (DEFCON 2) and does not abort the remaining
   containers.
4. **Re-scan pending updates, update state, log to `logmon`, and publish status for the
   digest:** update `/var/lib/vanityhost/updates/<role>.json`, emit structured `local6`
   syslog lines from the host via `logger -t vh-updates` (forwarded by the host's existing
   `50-forward.conf` into `logmon`), and atomically push `[defcon].out_dir/updates.json`
   into `logmon` for `vh-digest`.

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

## 3. Service restarts (`needrestart`)

`unattended-upgrades` restarts a daemon when that daemon's own package is upgraded (via
dpkg maintainer scripts), but **not** when a shared library it links against (`libssl3t64`,
`libc6`, `libz1`, `libbind9-*`, etc.) is upgraded. Leaving old library versions mapped in
long-running services defeats security updates.

Proposed setup inside each updated container:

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
- **No host reboot, ever:** `Automatic-Reboot "false"` on the host (`01-base`) and in every
  container. Host kernel updates remain an operator-scheduled reboot (optionally surfaced
  in `vh-digest` by checking `/var/run/reboot-required` on the host; see §11).

**Per-service restart behaviour:**

| Container / service | Impact of automatic restart | Mitigation |
|---|---|---|
| `logmon` / `rsyslog` | Brief (<1 s) pause accepting TCP:514 | Senders use disk-assisted queues (`50-forward.conf`: `queue.type="LinkedList"`, `action.resumeRetryCount="-1"`), so lines buffer and deliver on reconnect. |
| `logmon` / `defcon` | `defcon` is a Rust binary dynamically linked to glibc; a `libc6` security update restarts it (<1 s). | Restarting `defcon` clears in-memory suppression/window timers and resumes tailing at EOF; acceptable for rare `libc6` security updates, and logged by `vh-updates`. |
| `www` / `caddy` | Brief reconnect on `caddy` package upgrade (Go binary; rarely affected by C libs). | Post-upgrade check verifies `caddy.service` active and `caddy version` still `2.6.*`. |
| `ns` / `named` | Brief (<1 s) restart on `bind9`/`libssl`/`libc6` update. | External secondaries keep serving the zone until SOA expire (`1209600` s). |
| `znc` / `znc` | Active IRC sessions bounce briefly and reconnect. | Acceptable in the 03:30 maintenance window. |
| `logmon` / `ssh` | Pull user (`spool`) runs `rrsync` at 06:30 UTC, outside the 03:30 window. | Existing ssh sessions survive `ssh.service` restart anyway. |

---

## 4. Special cases: `honey` and `canary`

Both decoys run OpenCanary (`[honey].version`, currently `0.9.10`) in a Python 3.13 venv at
`[honey].install_dir` pinned to `[honey].constraints` (`roles/honey/constraints.txt`), and
neither has internet egress in live operation.

### OpenCanary venv vs. Debian OS packages

- Debian `unattended-upgrades` updates **Debian OS packages only** (`python3.13`, `openssl`,
  `samba`, `rsyslog`, `libc6`, etc.). Debian trixie security updates to `python3.13` stay in
  the `3.13.*` minor series and do not alter `/opt/opencanary`, so `oc_python` and
  `oc_freeze_ok` (`phases/07-roles.sh`) continue to pass.
- OpenCanary itself and its Python dependencies inside the venv are **not** updated by
  `unattended-upgrades` (decision 20: test a new `pip freeze` in the lab, update
  `roles/honey/constraints.txt` and `[honey].version`, then re-run `07-roles`).
- Any automated or manual OS upgrade of `canary` or `honey` must end by re-checking
  `oc_python`, `oc_freeze_ok`, `no_pip_cache`, and `oc_listening` (as `07-roles.sh
  refresh-canary` already does).

### `honey`: never auto-move onto the backnet

`honey` is exposed to the public internet on `[roles.honey].public_ip` and exists to be
attacked. Automatically moving `honey` onto `[backnet].bridge` every night to run `apt-get`
would hand a compromised honeypot a scheduled window with internet egress and backnet
reachability — violating the isolation model.

Design for `honey`:

1. **Fix the timer gap:** `07-roles` masks `apt-daily.timer` and `apt-daily-upgrade.timer`
   inside `honey` (just as it already does in `canary`) so Debian's default timers cannot
   trigger false `HONEY-OUT` pages.
2. **Zero-egress visibility:** `vh-ct-update` still checks `honey`'s installed packages
   against the host's Debian-security index via `incus exec` + `dpkg-query`, reports
   `pending_security` in `updates.json` / `vh-digest`, and fires `container-updates-behind`
   if `honey` exceeds the configured threshold.
3. **Update paths (choose in §11):**
   - **Default (`alert-only`):** alert the operator when `honey` falls behind; the operator
     rebuilds `honey` cleanly (`incus delete --force <honey>` + `07-roles apply` from a
     fresh image — zero risk of moving a compromised container onto the backnet, since
     `honey` holds no irreplaceable state).
   - **Alternative (`offline-push`):** host downloads the missing Debian-security `.deb`
     files on the host and installs them inside `honey` via `incus file push` + `dpkg -i`
     without ever changing `honey`'s bridge or firewall state.

### `canary`: gated refresh or monthly operator run

`canary` has no public address or forward, and any hit on it is already DEFCON 1 (rebuild
server). Two viable modes (selected by `[updates].canary_auto_refresh`, see §11):

- **Manual (current, `false`):** `vh-ct-update` reports `canary`'s pending count (via
  host-side `dpkg-query` comparison) in `updates.json` and alerts if behind; the operator
  runs `sudo phases/07-roles.sh -c config.toml refresh-canary` monthly (or when paged).
- **Automated (`true`, or offline `.deb` push):** when `canary` has `pending_security > 0`,
  `vh-ct-update` triggers the same `canary_net provision` → security-only
  `unattended-upgrade` → `canary_net live` → venv/listener verify sequence — **with a hard
  safety interlock:** refuse to open egress if `logmon`'s `[defcon].state_dir/level` is `1`
  or `2` (never give an alerting host's canary temporary egress during an active incident).

---

## 5. Interaction with Incus snapshots and backup export

Existing nightly schedule:

| Time | Job | What it touches |
|---|---|---|
| `00:00` | Incus `default` profile (`[incus].snapshot_schedule = "@daily"`, expiry `7d`) | Freezes and copies each container's rootfs under `/var/lib/incus/storage-pools/<pool>/` (`dir` driver). |
| `02:30` (+15 min jitter) | `vh-backup-export.timer` (`docs/design/backup.md`) | Takes and deletes a temporary Incus snapshot per container to build the backup outbox. |
| **`03:30` (+15 min jitter)** | **`vh-ct-update.timer` (proposed)** | Runs security upgrades sequentially across containers, cleans `/var/cache/apt/archives`, writes status. |
| `06:30 UTC` (+5 min jitter) | `vh-digest` (workstation) | Pulls `[defcon].out_dir/` (including `updates.json`) and formats the morning digest. |

Why `03:30` (after snapshots, before digest):

- **Clean rollback point:** if a Debian security update breaks a container service at 03:30,
  the `00:00` Incus snapshot is a clean, pre-update state taken only hours earlier (rather
  than already containing the broken update, as would happen if updates ran at 23:55).
- **No mid-`dpkg` snapshots:** running well outside `00:00` and `02:30` prevents Incus from
  snapshotting a container mid-unpack or holding a stale dpkg lock inside a snapshot.
- **No snapshot disk bloat:** running `apt-get clean` (and `APT::Clean-Installed "true"`)
  after every upgrade ensures downloaded `.deb` archives are not copied into the next seven
  `dir`-storage snapshots.
- **Fresh morning digest:** running three hours before `06:30 UTC` means the morning digest
  shows that night's applied updates (or any failure) the same morning.

---

## 6. Logging to `logmon`

`vh-ct-update` runs on the host and emits single-line structured records to syslog
(`local6`, tag `vh-updates`), following the exact pattern of `dnscheck --syslog`:

```text
APPLIED role=www upgraded=2 pending=0 restarted=1 oldest_days=0
OK      role=ns pending=0 oldest_days=0
BEHIND  role=honey pending=3 oldest_days=9 threshold_days=7
FAILED  role=znc stage=upgrade reason=apt-exit-100
SKIPPED role=honey reason=alert-only pending=3 oldest_days=9
```

Because `local6` is already in `[logging.forward].facilities`, the host's existing
`/etc/rsyslog.d/50-forward.conf` forwards every line over TCP:514 into
`/var/log/remote/<hostname>/vh-updates.log` on `logmon` (where `defcon` tails `*/*.log`).

Per-container state is persisted on the host in `/var/lib/vanityhost/updates/<role>.json`
(`0640 root:root`):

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
spoofed by clock or file changes inside a container.

---

## 7. The digest line (`vh-digest`)

At the end of every run (and at the end of `07-roles.sh refresh-canary`), the host
assembles `/var/lib/vanityhost/updates/*.json` into one summary file and pushes it
atomically (`updates.json.new` → `mv`) to `[defcon].out_dir/updates.json` (`defcon:defcon
0640`) inside `logmon`.

`vh-digest` already `rsync`s all of `[defcon].out_dir/` (`./`) via `rrsync -ro`, so no new
SSH user, forced command, or firewall rule is needed.

In `vh-digest`'s computed `numbers_block`, add an `updates:` block with one line per
container (ordered by role):

```text
updates (checked 2026-12-03 03:35 UTC):
  www      0 pending · last applied 2026-12-03 (2 pkgs)
  ns       0 pending · last applied 2026-11-30 (1 pkg)
  logmon   0 pending · last applied 2026-12-03 (1 pkg)
  znc      0 pending · last applied 2026-11-28 (1 pkg)
  canary   0 pending · last applied 2026-12-01 (monthly refresh)
  honey    3 pending (9d behind!) · alert-only
```

- If `updates.json` is absent or its `checked_at` timestamp is older than `36` hours,
  `vh-digest` prints `updates: STALE (last check <age> ago — is vh-ct-update.timer running?)`
  so a dead timer cannot go unnoticed.
- **LLM safety (`[llm].provider`):** `llm_payload()` passes only integer counts
  (`containers_behind`, `total_pending_security`, `failed_count`) — never package names,
  error strings, or container names — preserving `vh-digest`'s prompt-injection invariant.

---

## 8. Alerts and runbook entries

Add a `"vh-updates"` match arm in `components/defcon/src/rules.rs` (same structure as
`"dnscheck"`). `engine.rs`'s `runbook(rule)` automatically appends
`docs/runbook.md#<rule>` to every page and batch entry.

| Rule | Trigger | DEFCON level | Key | Runbook anchor |
|---|---|---|---|---|
| `container-updates-behind` | `BEHIND role=<r> pending=<P> oldest_days=<D> threshold_days=<T>` | **3** when `D >= stale_days`; **2** when `D >= escalate_days` | `<role>` | `docs/runbook.md#container-updates-behind` |
| `container-update-failed` | `FAILED role=<r> stage=<S> reason=<R>` | **3** when `stage` is `update` or `upgrade`; **2** when `stage=verify` (service down after upgrade) | `<role>` | `docs/runbook.md#container-update-failed` |
| `updates-check-overdue` | No `vh-updates` line received by `defcon` for `> 36` hours (when `[updates].enabled = true`) | **3** at 36 h; **2** at 72 h | `""` | `docs/runbook.md#updates-check-overdue` |

**Runbook entries to add to `docs/runbook.md` when implemented:**

- **`#container-updates-behind`:** check `sudo systemctl status vh-ct-update.timer` and
  `journalctl -u vh-ct-update -n 50` on the host; inspect `/var/lib/vanityhost/updates/<role>.json`;
  for backnet containers check `[backnet].nat` / apt connectivity and run `sudo
  /usr/local/sbin/vh-ct-update`; for `canary` run `sudo phases/07-roles.sh -c config.toml
  refresh-canary`; for `honey` inspect and rebuild cleanly via `07-roles`.
- **`#container-update-failed`:** read `journalctl -u vh-ct-update -n 50`; if `stage=verify`
  check the failed unit inside the container (`incus exec <c> -- systemctl status <unit>`
  and `journalctl -u <unit> -n 50`); if the update broke the container, roll back to the
  `00:00` Incus snapshot (`incus snapshot list <c>`, `incus snapshot restore <c> <snap>`).
- **`#updates-check-overdue`:** verify `vh-ct-update.timer` is enabled and active on the
  host and that host-to-logmon forwarding (`50-forward.conf`) is working.

---

## 9. Proposed config keys (new `[updates]` section)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `[updates].enabled` | bool | `true` | Configure container security updates, host timer `vh-ct-update.timer`, and `updates.json` export. |
| `[updates].schedule` | systemd `OnCalendar` | `"03:30"` | Daily run time for `vh-ct-update.timer` (with `RandomizedDelaySec=15min`, `Persistent=true`). |
| `[updates].security_only` | bool | `true` | Restrict `unattended-upgrades` origins to `Debian-Security` only (never full point releases or third-party repos). |
| `[updates].needrestart` | bool | `true` | Install and enable automatic service restarts (`$nrconf{restart} = 'a'`, kernel/ucode hints off) inside updated containers. |
| `[updates].stale_days` | int | `7` | Days with pending security updates before `container-updates-behind` fires at DEFCON 3. |
| `[updates].escalate_days` | int | `14` | Days behind before `container-updates-behind` escalates to DEFCON 2 (`config.py check` fails if `< stale_days`). |
| `[updates].canary_auto_refresh` | bool | `false` | If `true`, `vh-ct-update` runs a security-only refresh for `canary` when pending updates exist (refused if DEFCON level ≤ 2). |
| `[updates].honey_mode` | string | `"alert-only"` | `"alert-only"` (host-side check + alert; operator rebuilds) or `"offline-push"` (if adopted; see §11). Never moves `honey` onto the backnet automatically. |
| `[updates].apt_proxy` | string | `""` | Optional `Acquire::http::Proxy` URL for containers when `[backnet].nat = false`. |

`lib/config.py check` additions:

- Fail if `escalate_days < stale_days` or either is `< 1`.
- Fail if `honey_mode` is not an allowed value.
- Warn (or fail — see §11) if `updates.enabled = true`, `[backnet].nat = false`, and
  `apt_proxy` is empty.
- Warn if `schedule` falls within 30 minutes of `00:00` (Incus `@daily` snapshot) or
  `[backup].schedule` (`02:30`).

---

## 10. Lab test plan (`lab/test-container-updates.sh`)

Follows `docs/developer.md#tests-never-pass-by-not-looking`: uses `lab/testlib.sh`
(`case_begin` / `case_end`, `mark` / `expect N`, `remote_absent`, `nonempty`, `finish`) so
any zero-check case or swallowed error is an immediate `FAIL`.

1. **Install, neutrality and idempotency (from snapshot `10-selftest`):**
   - Apply the phase; assert across all enabled containers (`expect N`, `N = count of
     containers`): `52security-only` present with `Debian-Security` origin and
     `Automatic-Reboot "false"`, `apt-daily.timer` and `apt-daily-upgrade.timer` masked in
     every container (including `honey`), `needrestart` drop-in present in backnet
     containers, and `70-fingerprint` passes (zero giveaway words).
   - Assert `vh-ct-update.timer` enabled and active on the host.
   - Second apply run: `0 changed`, no container or host units restarted
     (`lab/idempotency-check.sh`).
2. **Pending security update applied automatically without operator action (acceptance case):**
   - Build two tiny signed local Debian repos inside the lab test fixture:
     - a **security** repo (`Origin: Debian`, `Label: Debian-Security`, `Codename: trixie`)
       offering `vh-lab-sec` `1.0-1+deb13u1` (with `1.0-1` pre-installed in `www`), and
     - a **non-security** repo (`Origin: Debian`, `Label: Debian-Updates`, `Codename: trixie`)
       offering `vh-lab-nonsec` `2.0-1` (with `1.0-1` pre-installed in `www`).
   - **Positive control before update:** host-side checker reports `pending_security == 1`
     for `www`, and `dpkg-query` shows `vh-lab-sec = 1.0-1` and `vh-lab-nonsec = 1.0-1`.
   - Record host boot ID (`cat /proc/sys/kernel/random/boot_id`).
   - Arm `vh-ct-update.timer` with a short test override (`OnActiveSec=5s`) so systemd fires
     it with no manual `vh-ct-update` invocation, and wait for the unit to complete.
   - Assertions (`expect` exact count):
     - `vh-lab-sec` in `www` upgraded to `1.0-1+deb13u1` (automatic security upgrade worked).
     - `vh-lab-nonsec` in `www` stayed at `1.0-1` (**negative control:** non-security updates
       are ignored).
     - Host boot ID unchanged (no auto-reboot).
     - `/var/cache/apt/archives/*.deb` absent in `www` (`remote_absent`, after verifying the
       directory exists).
     - `/var/log/remote/<host>/vh-updates.log` on `logmon` contains `APPLIED role=www
       upgraded=1 pending=0` (`nonempty` check first).
     - `[defcon].out_dir/updates.json` on `logmon` shows `www` with `pending_security: 0`
       and a fresh `last_applied`.
     - `10-selftest apply --report-only` passes (Caddy still `2.6.*` and healthy).
3. **Service restart on shared-library upgrade (`needrestart`):**
   - Run a small test service inside `www` that maps a test shared library from
     `vh-lab-sec`; record its systemd `InvocationID` and PID before the upgrade.
   - Trigger the security upgrade; assert the service is `active` afterwards with a **new**
     `InvocationID` / PID (proving `needrestart` restarted it automatically).
4. **Behind-on-updates alert (`container-updates-behind`, defcon in `--dry-run`):**
   - Leave a pending security update in `www` (blocking its repo briefly) and set
     `pending_since` in `/var/lib/vanityhost/updates/www.json` to `stale_days + 1` days ago;
     run the check.
   - Positive control: `vh-updates.log` on `logmon` received `BEHIND role=www`.
   - Assert `defcon` logs a **DEFCON 3** `container-updates-behind` event with key `www`
     and anchor `docs/runbook.md#container-updates-behind`.
   - Backdate `pending_since` to `escalate_days + 1` days ago, re-run, and assert **DEFCON 2**
     with the same anchor.
5. **Failure handling and alert (`container-update-failed`):**
   - Inject an apt/dpkg failure in `znc` (e.g., broken dpkg state or failing test
     post-check); run `vh-ct-update`.
   - Assert `vh-updates.log` records `FAILED role=znc`, `defcon` raises
     `container-update-failed` with `docs/runbook.md#container-update-failed`, and the
     remaining containers (`www`, `ns`, `logmon`) still completed (`expect 3` `OK`/`APPLIED`
     lines).
6. **`canary` and `honey` invariants (egress + OpenCanary venv + DEFCON interlock):**
   - Positive controls: `runs canary`, `runs honey`; both listen on their configured ports.
   - Run `vh-ct-update`:
     - Assert `updates.json` reports accurate `pending_security` for both `canary` and
       `honey` (tested by planting a pending package in each and asserting `pending >= 1`).
     - Assert zero `CANARY-OUT` and zero `HONEY-OUT` kernel lines during the run (after
       verifying `vh-updates.log` recorded the run).
     - Assert OpenCanary venvs still match `roles/honey/constraints.txt` and
       `/root/.cache/pip` is absent (`remote_absent`).
   - If `canary_auto_refresh = true`: plant `/var/lib/defcon/level` = `2` and verify
     automatic canary refresh is **refused** (interlock negative control); restore level `5`
     and verify it completes and returns `canary` to `[roles.canary].backnet_ip`.
7. **Digest integration (`vh-digest` and offline `components/digest/test_digest.py`):**
   - Pull over the lab tunnel with `vh-digest --dry-run`: assert `numbers_block` prints one
     `updates` line per enabled container (`expect N`) matching `updates.json`.
   - Remove or backdate `updates.json` (> 36 h) and assert `vh-digest` prints `updates:
     STALE` rather than silently omitting the section.
   - Extend `components/digest/test_digest.py` (`count_ok`) to verify `updates.json` parsing,
     stale detection, and that no planted attacker strings reach `llm_payload()`.

---

## 11. Open questions for review

1. **Orchestration model:** Confirm **Option B** (Debian `unattended-upgrades` inside each
   container, driven sequentially by one host timer `vh-ct-update.timer` via `incus exec`,
   with containers' own `apt-daily*.timer` masked) over autonomous per-container timers.
2. **Supporting `[backnet].nat = false`:** When a host disables backnet NAT, should v1:
   - (a) require `[updates].apt_proxy` (operator-supplied or a host-side proxy),
   - (b) have `vh-ct-update` download Debian-security `.deb` files on the host and push them
     into containers (works with zero container egress for *every* container, including
     `canary` and `honey`!), or
   - (c) fail/warn in `config.py check` when `updates.enabled = true` and `backnet.nat = false`
     without `apt_proxy`?
3. **`honey` update policy:** Keep `honey` in `alert-only` mode (never auto-moved onto the
   backnet; operator rebuilds cleanly when paged), adopt host-downloaded offline `.deb`
   push (`dpkg -i` inside `honey` without touching its network), or add an automated clean
   rebuild of `honey`?
4. **`canary` update policy:** Keep `canary` on manual monthly `07-roles.sh refresh-canary`
   with automated behind-on-updates alerting (`canary_auto_refresh = false`), or automate
   security refreshes (gated on DEFCON level ≥ 3), or use offline `.deb` push?
5. **`needrestart` inside containers:** Confirm installing `needrestart` with automatic
   restarts (`$nrconf{restart} = 'a'`), accepting that a `libc6` security update will
   briefly restart `defcon` (clearing in-memory suppression timers), vs. alert-only mode
   when daemons need restart.
6. **Phase placement:** Add container update configuration to `phases/ct.sh` + `07-roles.sh`
   (and `06-logmon.sh`), or create a dedicated phase (e.g., `phases/12-updates.sh`, beside
   `phases/11-backup.sh` in `docs/design/backup.md`)?
7. **Host `/var/run/reboot-required` visibility:** Should `vh-ct-update` also check the host
   for pending kernel/security reboots and include a `host` line in `updates.json` /
   `vh-digest` (never auto-rebooting), and optionally fire a DEFCON 3 notice after `N` days?
8. **Thresholds:** Confirm defaults `stale_days = 7` (DEFCON 3) and `escalate_days = 14`
   (DEFCON 2), and whether `canary`/`honey` should share them or use a separate threshold
   (e.g., `30` days if `canary` stays on a monthly manual refresh).
