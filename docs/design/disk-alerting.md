# Design: host and container disk alerting

Status: **draft for review** (design only, no code yet). Queue item "Host and per-container
disk alerting".

Goal: alert on host and per-container disk and inode usage (DEFCON 3 at warning, default
80%; DEFCON 2 at critical, default 90%, or when projected fill date is under 7 days),
avoiding false alarms during the initial Incus `dir`-storage snapshot ramp, with runbook
anchors, clear-on-recovery behaviour, and a digest trend line.

---

## 1. Why `defcon-heartbeat` alone is not enough

Today, `templates/logmon/usr/local/bin/defcon-heartbeat` runs every 2 minutes inside
`logmon` and writes `disk_pct` (`df --output=pcent /`) and `remote_logs_mb` (`du -sm
/var/log/remote`) to `[defcon].out_dir/heartbeat`. `defcon` never reads that file, so disk
space only appears in `vh-digest` (and in `clusterwatch` / external `logmon-deadman`).

Extending `defcon-heartbeat` inside `logmon` is the wrong place to build disk alerting:

- `logmon` is an unprivileged container. It cannot inspect `/var/lib/incus/storage-pools/<pool>/`
  to separate live container root filesystems from `containers-snapshots/`, cannot measure
  per-container usage for `www`, `ns`, `canary`, `znc` or `honey`, and cannot see separate
  host mountpoints (e.g. a dedicated `/var` or `/var/lib/incus` partition).
- Keeping disk measurement on the **host** matches `dnscheck` and `vh-ct-update`
  (`docs/design/container-updates.md`): one host-side timer (`/usr/local/sbin/vh-diskcheck`
  via `vh-diskcheck.timer`, every `15min`), zero files added inside containers (preserving
  neutrality), and uniform coverage of every container even if a container is stopped.
- `defcon-heartbeat`'s `disk_pct` and `remote_logs_mb` stay untouched for backwards
  compatibility with `clusterwatch` and `logmon-deadman`.

---

## 2. What `vh-diskcheck` measures

On every run (default every `15min`), `/usr/local/sbin/vh-diskcheck` runs as root on the
host and collects:

1. **Host filesystems (bytes and inodes):**
   Inspect `/` and the filesystem backing `/var/lib/incus/storage-pools/<pool>` (plus any
   paths in `[disk].extra_mounts`), deduplicated by mountpoint (`df -PB1` and `df -Pi`):
   - `bytes_total`, `bytes_used`, `bytes_avail`, `bytes_pct`
   - `inodes_total`, `inodes_used`, `inodes_avail`, `inodes_pct`
2. **Per-container live usage and snapshot pool usage (`dir` storage pool):**
   Because `[incus].storage_pool` uses the `dir` driver (`05-incus`), the host can measure
   each container directly on disk without `incus exec`:
   - **Live rootfs bytes and file/inode count** per enabled role from
     `/var/lib/incus/storage-pools/<pool>/containers/<ct_name>/` (mapped back to role name
     for logging and digest).
   - **Snapshot pool bytes and snapshot count `k(role)`** per container from
     `/var/lib/incus/storage-pools/<pool>/containers-snapshots/<ct_name>/`, distinguishing
     scheduled snapshots from unexpiring manual snapshots if needed.
   - Note: `du -sbx` / directory traversal on `dir` storage is fast for small vanityhost
     containers (~250–600 MB each) and runs under `nice -n 19 ionice -c 3` so it never
     contends with `www` or `ns`. If a container later gains a dedicated filesystem or
     custom volume (M2), `df` on that mountpoint covers its independent quota too.
3. **History log on the host:**
   Append one JSON line per run to `/var/lib/vanityhost/disk-history.jsonl` (`0640
   root:root`), pruned to `max(30d, 2 * trend_window_days)` so the history file itself
   stays under a few megabytes. Each record stores timestamp, per-mount `bytes_used`,
   `bytes_total`, `inodes_used`, `inodes_total`, `snap_bytes` (total snapshot pool),
   `live_bytes = bytes_used - snap_bytes`, and per-role live + snapshot bytes.

---

## 3. Avoiding the snapshot-ramp false alarm

On the production host, daily Incus `dir`-storage snapshots (`[incus].snapshot_schedule =
"@daily"`, `[incus].snapshot_expiry = "7d"`) added ~1.4% of the disk per day for the first
7 days until the oldest snapshot expired, then levelled off. A naive linear projection on
total disk usage `U(t)` over a 24–72 hour window sees `+1.4%/day` during that ramp and
false-alarms (especially on smaller disks).

### Two-part solution: decompose live vs. snapshot space, and reserve steady-state snapshots

Let `K` be the steady-state retained snapshot count derived from `[incus].snapshot_schedule`
and `[incus].snapshot_expiry` (e.g. `@daily` + `7d` → `K = 7`; `@hourly` + `24h` →
`K = 24`). At time `t`, for the filesystem holding the Incus storage pool:

1. **Separate live usage `L(t)` from snapshot pool usage `S(t)`:**
   - `S(t)` = total bytes currently in `containers-snapshots/` on that filesystem.
   - `L(t) = U(t) - S(t)` = all non-snapshot bytes (host OS, live containers, `logmon`'s
     `/var/log/remote`, backup outbox, scratch files).
2. **Compute the steady-state snapshot ceiling `S_steady(t)`:**
   - For each container `c`, estimate one snapshot's size as `snap_avg(c) = S_c(t) / k_c(t)`
     when `k_c(t) > 0`, or `live_c(t)` when `k_c(t) == 0` (`dir` snapshots copy the full
     container).
   - `S_steady(t) = sum_c(snap_avg(c) * K)`.
   - Reserve `S_reserved(t) = max(S(t), S_steady(t))` so unexpiring manual snapshots (where
     `S(t) > S_steady(t)`) are never undercounted, while a fresh host on day 1 already
     reserves its day-7 snapshot footprint.
   - Effective remaining headroom: `free_eff(t) = bytes_total - (L(t) + S_reserved(t))`.
   - (If `L(t) + S_reserved(t)` already exceeds `warn_pct` or `crit_pct` on day 1, emit a
     dedicated steady-state warning `disk-steady-state` — or report it clearly in the digest —
     so an undersized disk is caught immediately without a bogus "days to full" alarm.)
3. **Project `days_to_full` from non-snapshot growth `r_live`, never from the ramp of `S(t)`:**
   - Compute `r_live` (bytes/day) on `L(t)` using two windows:
     - **Sustained trend window:** `[disk].trend_window_days` (default `14` days, clamped to
       at least `2 * snapshot_expiry`; requires at least `24h` of history before alerting on
       slow drift). Catches gradual growth (logs escaping rotation, growing site uploads).
     - **Fast-fill window:** last `1h` (minimum `2` samples, requiring at least
       `[disk].fast_fill_min_mb`, default `256` MB, of net growth in `L(t)` so normal apt
       caches or logrotate cycles cannot trigger it). Catches sudden runaway fills (a log
       flood or scratch file filling the disk within hours/days).
   - Where a container `c`'s own live rootfs is growing at `r_c > 0`, its future steady-state
     disk cost scales by `(1 + K)` because each daily snapshot copies it; the sustained
     projection uses `r_eff = r_host_non_ct + sum_c(r_c * (1 + K))`.
   - `days_to_full = free_eff(t) / max(r_sustained, r_fast)` when growth `> 0`, else `inf`.

**Why this eliminates the false alarm without blinding detection:**

- During days 1–7 of the production snapshot ramp: `S(t)` jumps +1.4%/day at 00:00, while
  `L(t)` stays flat (`r_live ≈ 0`) and `S_steady(t)` stays flat (`7 × 1.4%`). Result:
  `days_to_full = inf`, **zero false alarm**.
- During a real runaway write (log flood, forgotten tarball, or lab scratch file): `L(t)`
  jumps sharply, `r_fast` spikes above `fast_fill_min_mb`, `days_to_full` drops under 7
  days → **DEFCON 2 `disk-projected`** fires promptly even before `bytes_pct` reaches 80%.
- Inode projection uses the same `inodes_live = inodes_used - inodes_snap` decomposition so
  the snapshot inode ramp never false-alarms either.

---

## 4. Log lines, `defcon` rules and alert clearing

`vh-diskcheck` emits single-line structured records to syslog (`local6`, tag `vh-disk`),
forwarded to `logmon` by the host's existing `50-forward.conf` into
`/var/log/remote/<hostname>/vh-disk.log`:

```text
OK    target=/ bytes_pct=34 inodes_pct=8 free_mb=24100 snap_mb=3200 snap_steady_mb=3500 days_to_full=inf
WARN  target=/ metric=bytes pct=82 threshold=80 free_mb=6800
CRIT  target=/ metric=bytes pct=91 threshold=90 free_mb=3100
WARN  target=/ metric=inodes pct=81 threshold=80
CRIT  target=/ metric=inodes pct=92 threshold=90
CRIT  target=/ metric=projected days_to_full=4 threshold_days=7 rate_mb_day=950 free_eff_mb=3800
WARN  target=logmon metric=container_bytes mb=4300 limit_mb=4096
CLEAR target=/ metric=bytes pct=35
CLEAR target=/ metric=inodes pct=9
CLEAR target=/ metric=projected days_to_full=inf
```

### `defcon` rules (`components/defcon/src/rules.rs`)

Add a `"vh-disk"` match arm (same pattern as `"dnscheck"` and `"vh-updates"`). `engine.rs`
appends `docs/runbook.md#<rule>` automatically.

| Rule | Trigger (`vh-disk` line) | DEFCON level | Key | Runbook anchor |
|---|---|---|---|---|
| `disk-space` | `WARN`/`CRIT` with `metric=bytes` | **3** at `warn_pct` (80%); **2** at `crit_pct` (90%) | `<target>` (e.g. `/`) | `docs/runbook.md#disk-space` |
| `disk-inodes` | `WARN`/`CRIT` with `metric=inodes` | **3** at `inode_warn_pct` (80%); **2** at `inode_crit_pct` (90%) | `<target>` | `docs/runbook.md#disk-inodes` |
| `disk-projected` | `CRIT` with `metric=projected` (`days_to_full < projected_crit_days`) | **2** | `<target>` | `docs/runbook.md#disk-projected` |
| `disk-container` | `WARN`/`CRIT` with `metric=container_bytes` (when per-role cap is set) | **3** warn / **2** crit | `<role>` | `docs/runbook.md#disk-container` |
| `disk-check-overdue` | No `vh-disk` line received by `defcon` for `> 1` h (when `[disk].enabled = true`) | **3** at 1 h; **2** at 3 h | `""` | `docs/runbook.md#disk-check-overdue` |

### How an alert clears (hysteresis + `defcon` recovery path)

Today `components/defcon/src/engine.rs` only closes open DEFCON 2 incidents on a Discord ✅
reaction. For condition-based resource alerts (`disk-space`, `disk-inodes`,
`disk-projected`, `disk-container`), cleaning up the disk must clear the alert
automatically without requiring manual dismissal (and without flapping near the threshold):

1. **Hysteresis in `vh-diskcheck`:** persist active alert state in
   `/var/lib/vanityhost/disk-state.json`. Once a `(target, metric)` alerts:
   - `bytes` / `inodes` clears only when usage drops to `<= warn_pct - clear_hysteresis_pct`
     (default `75%`).
   - `projected` clears only when `days_to_full >= projected_clear_days` (default `14` days,
     or `inf`).
   - On transition from alerting → healthy, `vh-diskcheck` emits `CLEAR target=<t>
     metric=<m> ...` once.
2. **Condition-clear handling in `components/defcon/src/engine.rs`:**
   - Add an optional `clear` event (strictly limited to condition-based rules like `disk-*`;
     **never** enabled for security/intrusion rules such as `canary-hit`,
     `ssh-login-untrusted` or `user-added`, which always require explicit operator ✅).
   - On receiving `CLEAR` for `(rule, key)`:
     - Remove any open incident in `self.incidents` and any pending entry in `self.batch`
       for `(rule, key)`.
     - Remove `(rule, key)` from `self.suppressed` and `self.counted` so a fresh fill
       immediately afterwards pages again without waiting out `suppress_hours`.
     - Recompute `/var/lib/defcon/level` via `write_level(now)`.
     - Journal `defcon: cleared <rule> <key>: <text>` and post a non-pinging `🟢 recovered:`
       line to Discord (no ntfy wake-up).

---

## 5. Digest trend line (`vh-digest`)

At the end of every run, `vh-diskcheck` atomically pushes `[defcon].out_dir/disk.json`
(`defcon:defcon 0640`, via `disk.json.new` → `mv`) into `logmon`. `vh-digest` already
pulls all of `[defcon].out_dir/` via `rrsync -ro`.

In `vh-digest`'s `numbers_block`, add a `disk:` section showing filesystem use, 14-day
non-snapshot trend, inodes, snapshot pool actual vs. steady state, projected fill time,
and per-container breakdown:

```text
disk (2026-12-03 06:15 UTC):
  /       34% used (+0.1%/d live over 14d · inodes 8% · snaps 3.2/3.5 GB steady · fill: >1y)
  roles   logmon 1.8 GB · canary 510 MB · honey 490 MB · www 420 MB · ns 280 MB · znc 260 MB
```

- If `disk.json` is absent or older than `2` hours, `vh-digest` prints
  `disk: STALE (last check <age> ago — is vh-diskcheck.timer running?)`.
- **LLM safety (`[llm].provider`):** `llm_payload()` receives only numeric summary fields
  (`max_bytes_pct`, `max_inodes_pct`, `min_days_to_full`, `trend_pct_per_day`,
  `alert_count`) — never mount paths, file names or container names.

---

## 6. Runbook entries (`docs/runbook.md`)

Entries to add when implemented (matching the anchors emitted by `defcon`):

- **`#disk-space`:** inspect `df -h`, `cat /var/lib/vanityhost/disk-state.json`,
  `incus exec <logmon> -- du -sh /var/log/remote/*`, and `du -sh
  /var/lib/incus/storage-pools/<pool>/containers*/*`. Check for a log flood bypassing
  logrotate (`[logging.receive_rotate]` / `[logging.local]`), stale manual Incus snapshots
  (`incus snapshot list <c>`), or a stuck backup outbox (`/var/backups/vanityhost`). Once
  usage drops below `warn_pct - clear_hysteresis_pct`, the next `vh-diskcheck` clears the
  alert.
- **`#disk-inodes`:** run `df -i` and locate the directory holding excessive small files
  (e.g. mail/spool/temp/cache inside a container rootfs under
  `/var/lib/incus/storage-pools/<pool>/containers/<c>/rootfs`). Clean up and verify `df -i`
  drops below clear threshold.
- **`#disk-projected`:** check `vh-diskcheck` trend details in
  `/var/lib/vanityhost/disk-state.json` and `journalctl -t vh-disk -n 20` to see which
  container or host path is growing (`r_live` / `r_fast`), stop the runaway writer (log
  flood, runaway upload, unpruned cache), and confirm `days_to_full` recovers.
- **`#disk-container`:** inspect the named container's filesystem (`du -xhd 2` inside its
  rootfs), verify its journald/logrotate caps (`10-selftest` `40-logging`), and remove
  unexpected growth before it multiplies across daily snapshots.
- **`#disk-check-overdue`:** check `sudo systemctl status vh-diskcheck.timer` and
  `journalctl -u vh-diskcheck -n 30` on the host, and confirm `50-forward.conf` is
  delivering `local6` to `logmon`.

---

## 7. Proposed config keys (new `[disk]` section)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `[disk].enabled` | bool | `true` | Install `vh-diskcheck`, `vh-diskcheck.timer`, and `disk.json` export. |
| `[disk].interval` | systemd time | `"15min"` | `OnUnitActiveSec` of `vh-diskcheck.timer`. |
| `[disk].warn_pct` | int | `80` | Filesystem byte usage % → `disk-space` (DEFCON 3). |
| `[disk].crit_pct` | int | `90` | Filesystem byte usage % → `disk-space` (DEFCON 2). |
| `[disk].clear_hysteresis_pct` | int | `5` | Must drop this many percentage points below `warn_pct` / `inode_warn_pct` to emit `CLEAR`. |
| `[disk].inode_warn_pct` | int | `80` | Filesystem inode usage % → `disk-inodes` (DEFCON 3). |
| `[disk].inode_crit_pct` | int | `90` | Filesystem inode usage % → `disk-inodes` (DEFCON 2). |
| `[disk].projected_crit_days` | int | `7` | Projected fill time below this many days → `disk-projected` (DEFCON 2). |
| `[disk].projected_clear_days` | int | `14` | Projected fill time at or above this clears `disk-projected`. |
| `[disk].trend_window_days` | int | `14` | Sustained live-usage trend window (clamped to `>= 2 * snapshot_expiry`). |
| `[disk].fast_fill_min_mb` | int | `256` | Minimum net live growth over 1 h before the fast-fill projection may fire (avoids apt/logrotate noise). |
| `[disk].extra_mounts` | list of paths | `[]` | Additional host mountpoints to check besides `/` and the Incus storage pool mount. |
| `[disk].container_warn_mb` | table | `{}` | Optional per-role live size warning caps in MB (e.g. `logmon = 8192`); empty = report only, no per-container cap alert. |

`lib/config.py check` additions:

- **FAIL** unless `0 < warn_pct < crit_pct <= 100` and `0 < inode_warn_pct < inode_crit_pct <= 100`.
- **FAIL** unless `0 < clear_hysteresis_pct < warn_pct` and `clear_hysteresis_pct < inode_warn_pct`.
- **FAIL** unless `1 <= projected_crit_days < projected_clear_days`.
- **FAIL** if any key in `container_warn_mb` is not a valid role name or is `<= 0`.

---

## 8. Lab test plan (`lab/test-disk-alerting.sh`)

Follows `docs/developer.md#tests-never-pass-by-not-looking`: uses `lab/testlib.sh`
(`case_begin` / `case_end`, `mark` / `expect N`, `nonempty`, `finish`) so zero checks or a
swallowed error is always a `FAIL`.

1. **Install, neutrality and idempotency (from snapshot `10-selftest`):**
   - Apply the phase; assert `vh-diskcheck.timer` is enabled and active on the host,
     `vh-diskcheck` runs cleanly and writes `disk-history.jsonl`, `disk-state.json`, and
     `logmon`'s `[defcon].out_dir/disk.json`.
   - Assert `70-fingerprint` passes (zero new files inside containers).
   - Verify `config.py check` FAILs invalid thresholds (`warn_pct >= crit_pct`,
     `projected_clear_days <= projected_crit_days`).
   - Second apply run: `0 changed`, no units restarted (`lab/idempotency-check.sh`).
2. **Byte thresholds and clear (acceptance case; `defcon` in `--dry-run`):**
   - Use a small loopback ext4 filesystem (e.g. 200 MB mounted at `/mnt/vh-disk-test`,
     added to `[disk].extra_mounts`) — or scratch file on `/` if preferred — so filling to
     85% and 92% is fast, deterministic, and cannot starve Incus/rsyslog on the VM's root
     disk (also test `/` directly with a bounded `fallocate` if the lab VM has predictable
     free space; see §9).
   - **Positive control (baseline):** `vh-diskcheck` logs `OK target=...`, `defcon` level
     is `5`.
   - Allocate scratch file to ~83% (`> 80%`, `< 90%`), run `vh-diskcheck`: assert `WARN
     target=... metric=bytes` in `vh-disk.log`, and `defcon` raises **DEFCON 3**
     `disk-space` with `docs/runbook.md#disk-space`.
   - Extend scratch file to ~92% (`> 90%`), run `vh-diskcheck`: assert `CRIT target=...
     metric=bytes`, and `defcon` escalates to **DEFCON 2** `disk-space` with
     `/var/lib/defcon/level == 2`.
   - Shrink scratch file to ~78% (below 80% but above `75%` clear threshold): assert
     **no** `CLEAR` yet (hysteresis negative control!).
   - Delete scratch file (drops well below 75%), run `vh-diskcheck`: assert `CLEAR
     target=... metric=bytes`, `defcon` logs `cleared disk-space`, `/var/lib/defcon/level`
     returns to `5` (and re-filling to 92% pages again immediately, proving suppression was
     cleared).
3. **Inode thresholds and clear:**
   - Mount a small loopback ext4 image with a fixed low inode count (e.g. `mkfs.ext4 -N
     4096`) in `extra_mounts`.
   - Create empty files past 82% inodes → assert DEFCON 3 `disk-inodes`
     (`docs/runbook.md#disk-inodes`).
   - Create more files past 92% inodes → assert DEFCON 2 `disk-inodes`.
   - Delete files → assert `CLEAR` and level returns to `5`.
4. **Snapshot-ramp negative control and fast-fill projection positive control:**
   - Seed `disk-history.jsonl` with 6 days of simulated daily `+1.4%/day` growth in
     `snap_bytes` while `live_bytes` stays flat (`snapshot_expiry = 7d`), run
     `vh-diskcheck`:
     - Positive control: verify `vh-disk.log` received `OK` with `days_to_full=inf`.
     - Negative control: verify **zero** `disk-projected` alerts in `defcon`.
   - Append/write real live growth exceeding `fast_fill_min_mb` so `days_to_full < 7` while
     `bytes_pct` stays `< 70%`, run `vh-diskcheck`: assert **DEFCON 2** `disk-projected`
     with `docs/runbook.md#disk-projected`.
   - Clean up scratch file and re-run → assert `CLEAR` and level returns to `5`.
5. **Per-container measurement and digest trend line (`vh-digest` + `test_digest.py`):**
   - Assert `disk.json` on `logmon` includes every enabled role (`expect N`) with positive
     live byte counts and snapshot pool counts.
   - Pull over the lab tunnel with `vh-digest --dry-run`: assert `numbers_block` contains
     the `disk:` trend line (including `snaps`, `inodes`, `fill:`) and `roles` line.
   - Backdate `disk.json` (> 2 h) → assert `vh-digest` prints `disk: STALE`.
   - Extend `components/digest/test_digest.py` (`count_ok`) for `disk.json` parsing, stale
     detection, and `llm_payload()` numeric-only guarantee.

---

## 9. Open questions for review

1. **Phase placement:** Install `vh-diskcheck` and its timer from a dedicated phase (e.g.
   `phases/13-disk.sh`), or fold it into `phases/09-viewers.sh` / `phases/08-defcon.sh`
   (alongside `dnscheck.timer` or `defcon-heartbeat`)?
2. **Steady-state over-threshold on day 1:** If a small disk starts at 50% live usage and
   7 daily snapshots reserve another 35% (`U_steady = 85% > warn_pct`), should that fire a
   DEFCON 3 warning (`disk-steady-state`) immediately on day 1, or only show in the digest
   until actual disk usage crosses 80%?
3. **Clearing DEFCON 3 vs. DEFCON 2 in `defcon`:** Confirm that `CLEAR` should close open
   DEFCON 2 `disk-*` incidents automatically (posting a non-pinging `🟢 recovered:` line in
   Discord and returning `/var/lib/defcon/level` to 5), while keeping all security rules
   strictly operator-✅-only.
4. **Per-container caps (`container_warn_mb`):** Keep optional (default `{}` = measure and
   report per-container sizes in `disk.json`/digest, alert on filesystem-level thresholds),
   or ship default per-role caps out of the box?
5. **Lab test target for Case 2:** Test byte thresholds on `/` directly (using `fallocate`
   cleaned up in an `EXIT` trap, matching the literal queue item) or on a loopback mount in
   `extra_mounts` (safer for the VM's root filesystem, with a separate check that `/` is
   measured accurately)?
6. **`du` cadence vs. `df` cadence:** Running `df` every 15 minutes is instant; walking
   every container rootfs + 7 snapshots with `du` every 15 minutes is fast on SSDs but may
   cause noticeable I/O on old spinning disks. Should `df` run every `15min` and
   per-container `du` run hourly (reusing cached per-container breakdown between hours)?
