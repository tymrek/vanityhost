# Design: off-box backup and restore

Status: **approved 2026-12-03** with the decisions in §9 and additions A-C (§10); being built. Queue item "Off-box backup and
restore". Hard constraint from the review brief: **nothing may require an encryption key
on the server in the clear.**

## 1. The constraint decides the shape

restic and borg both encrypt with a symmetric repository key (restic: a master key unlocked
by the repository password; borg: `repokey`/`keyfile` plus passphrase). Whatever machine
*writes* a repository must hold that secret while it writes. So if the server wrote the
backup, the key would be on the server, in the clear or unlockable by anyone who is root
there. That excludes every "the host pushes a restic/borg backup" design. Sealing the
password with a TPM (`systemd-creds`) isn't the answer either: the old hardware this
project targets often has no TPM, and an attacker who is root can still use a sealed key
on a running system.

So the work is split by who holds which key:

| Machine | Does | Holds |
|---|---|---|
| **Host** (the server) | nightly **export**: gathers the backup set into an outbox; encrypts the secret part to **public** keys (`age -R`) | `age` **recipients** (public keys only), the pull user's `authorized_keys` |
| **Puller** (the operator's workstation, or a small always-on box at home) | **pulls** the outbox over WireGuard (read-only, as the digest does), writes it into a **restic** repository, optionally copies it to a second repository (S3-compatible), applies retention, checks, alerts | the restic repository password; SSH pull key |
| **Offline** (paper / hardware key) | only touched for a restore | the `age` **identity** (private key) that decrypts the secrets bundle; a paper copy of the restic password |

A root attacker on the host gets what's already on the host, and nothing that unlocks a
backup. They can't read old backups, can't delete them (the host has no write path to
any repository), and can't decrypt the secrets bundle.

## 2. Tool choice: restic (on the puller), age (on the host)

**restic over borg**, for the repository on the puller:
- Ships as a single static Go binary. We pin it like defcon (version plus sha256 in the
  config, refused otherwise) instead of relying on the distribution's version: Debian's
  restic lags upstream.
- Native backends: local directory, SFTP, **S3-compatible**, B2, and `rest-server`
  (with `--append-only`). `restic copy` sends snapshots to a second repository, so "the
  workstation plus a bucket" needs no extra tool. borg has no native S3 (it needs rclone
  or a mounted filesystem), and for a remote repository it needs borg installed on the
  remote end.
- `restic check --read-data-subset=N%` verifies the stored data on a schedule, not just
  the index. `restic forget --keep-* --prune` is the retention policy in one command.
- The crypto design is public and was reviewed externally (Filippo Valsorda, 2017). The
  repository format has been stable since 0.9, with compression added in format v2
  (0.14+). By contrast, borg 2 changes the repository format, so pinning borg means
  planning around that change.
- borg's strengths (very good dedup and compression, mature append-only) don't outweigh
  these: our data is small, and append-only protection comes from `rest-server` or
  bucket object lock (§4).

**age** (Debian package `age`) for the secrets bundle on the host: encryption to public
X25519 recipients, no key material needed to encrypt, a tiny surface. We need two
recipients: the operator's key and an offline recovery key. GPG would also work, but it
brings a keyring, an agent, and many more options to get wrong. age can also use a
hardware key (`age-plugin-yubikey`) for the offline identity.

Why the site data isn't age-encrypted as well: age output is random, so restic couldn't
deduplicate it, and every night would store a full copy of the site. The non-secret part
is protected in transit (SSH inside WireGuard) and at rest by restic's encryption on the
puller.

## 3. What is backed up

The export runs as root on the host from a systemd timer (`vh-backup-export.timer`,
`[backup].schedule`, default 02:30 with a randomised delay). Each container's data is read
from a temporary **Incus snapshot**, which gives a consistent point in time (dir storage:
`/var/lib/incus/storage-pools/<pool>/containers-snapshots/<c>/<snap>/rootfs`). The snapshot
is deleted afterwards.

Outbox layout (`[backup].outbox_dir`, default `/var/backups/vanityhost`, `root:vhbackup
0750`). Each run replaces the previous export atomically (written to `.new`, then
renamed), so the host keeps one export, never a history:

| Part | Content | Form |
|---|---|---|
| `manifest.json` | export time, host, vanityhost version (`git describe`), defcon version and sha256, every file with size and sha256, which parts were skipped and why | plain |
| `config/` | the host config (`-c` of the last install, from `/var/lib/vanityhost`), `/etc/wireguard/<if>.conf` (it holds no private key: PostUp loads the key), `[viewers].authorized_keys_file`, `[defcon].pull_authorized_keys_file`, `[backup]` recipients | plain |
| `site/` | `[site].web_root` from www | plain (restic dedups it) |
| `dns/` | `/var/lib/bind/db.<domain>` from ns, the *installed* zone (its serial: see §6) | plain |
| `defcon/` | `[defcon].out_dir` (hourly summaries, heartbeat) and `state_dir/level` | plain |
| `secrets.age` | a tar of: `[wireguard].private_key_file`; `[secrets].alerts_file` (from logmon); `[secrets].znc_config_file`; ZNC's live `[roles.znc].datadir/configs/znc.conf` and `znc.pem`; `[secrets].honey_creds_file`; Caddy's data directory from www (`/var/lib/caddy/.local/share/caddy`: ACME account key and certificates, which avoids CA rate limits on a rebuild) | `age -R recipients`: ciphertext only, also in the outbox |

Not backed up, because install.sh rebuilds them from the config: container root
filesystems, packages, OpenCanary venvs, nftables, rendered templates, the defcon binary
(the manifest records its version and sha256; its source tarball is kept in
`~/cluster_docs`). Received logs (`[logging].remote_dir`) are not backed up
(decision 4): they are large, and forensic copies after an incident
are a separate procedure (runbook, DEFCON 1).

The plaintext secrets never touch the host's disk outside their usual place. The export
pipes `tar | age` straight into `secrets.age.new`.

## 4. Transport and the puller

The pull path works like the digest's: on the host, a system user `vhbackup` with a key
forced to `rrsync -ro <outbox>` (and python3 installed, see the 08 fix of 2026-12-03),
admitted by sshd `AllowUsers`, reachable only over WireGuard (`[wireguard.forward]`,
`ssh_to_host`). Unlike the digest, it pulls from the **host**, not from logmon, because
the config and secrets live on the host.

The puller is a new workstation tool, `vh-backup` (beside `vh-digest`), run as a systemd
user timer with `Persistent=true` and one config per cluster
(`~/.config/vh-backup/<name>.toml`):

```toml
remote          = "vhbackup@10.20.0.1:./"   # the host over WireGuard
ssh_key         = "~/.ssh/vhbackup_ed25519"
known_hosts     = "~/.config/vh-backup/<name>.known_hosts"
restic_binary   = "~/.local/lib/vh-backup/restic-0.17.3"
restic_sha256   = "…"
repository      = "~/vh-backup/<name>/repo"   # or sftp:, s3:, rest:
password_command = "secret-tool lookup vh-backup <name>"   # never a password in the file
copy_to         = ""                            # second repository, e.g. "s3:https://…/bucket/<name>"
copy_password_command = ""
keep_daily = 14
keep_weekly = 8
keep_monthly = 12
check_subset = "5%"                              # weekly restic check --read-data-subset
webhook_file = ""                                # Discord webhook for failures (as vh-digest)
ntfy_file    = ""
```

Each run does the following:
1. Pull the outbox into a staging directory. The host's export can't change during the
   pull, because it's replaced atomically.
2. Verify `manifest.json` against what was pulled (every sha256). A mismatch means a
   torn or tampered pull: FAIL.
3. Run `restic backup` on the staging directory, tagged with the host and the export
   time.
4. If `copy_to` is set, run `restic copy` to the second repository.
5. Run `forget --prune` with the policy, and the subset check weekly.
6. Write `~/.local/state/vh-backup/<name>.json`: the last good export time, snapshot ID,
   size, check result.

The staging directory is deleted after a successful run. `secrets.age` stays ciphertext
the whole time: the puller has no age identity.

**Append-only targets:** if the puller is compromised, the attacker holds the repository
password and could delete snapshots. Two mitigations, both optional settings:
- **`rest-server --append-only`** on the backup box; pruning is then done there, by a
  separate key.
- **Object lock** on the bucket, `restic copy` target only, with retention ≥ the
  monthly keep.

The design recommends the bucket with object lock as the second copy for P1 customers.

## 5. Alerting and the digest

Each alert names its runbook anchor, as the rest of the system does:
- **Export failed on the host** → defcon rule **`backup-export-failed`**, DEFCON 2. The
  export logs `vh-backup-export: FAILED <part>: <reason>` and `vh-backup-export: ok
  <bytes> <sha256 of manifest>`, both forwarded to logmon.
- **No pull** → defcon rule **`backup-overdue`**. The host can't see a restic result, but
  logmon already receives sshd's auth lines (`[logging.forward]` forwards `sshd`). defcon
  records the last `Accepted publickey for <pull_user>` that was followed by a normal
  `Disconnected from user <pull_user>` (a session that ran to the end). DEFCON 3 when that
  is older than `[backup].overdue_hours` (default 36), DEFCON 2 at twice that. This is the
  backstop for a puller that is switched off or dead; whether the pull *succeeded* is the
  puller's alert below.
- **Puller-side failure** (pull, verify, restic, copy, check) → `vh-backup` posts directly
  to the webhook or ntfy configured on the puller, because the puller is the only one
  that knows the result. Runbook entry **`backup-failed`**.
- **Digest:** `vh-digest` gains a line from the puller's state file: `backup: last good
  2026-12-03 02:41 UTC (snapshot 1a2b3c4d, 412 MB, check ok 2026-11-30)`, or `backup: NONE
  for 2 days` in bold.

## 6. Restore

`vanityhost restore` is a workstation command (it needs the restic password and,
for secrets, the offline identity). It doesn't write to a live host by itself; it
prepares everything for a fresh install and then fills the containers:

1. **On the workstation:** `vh-backup restore --name N [--snapshot ID|latest] --to DIR`
   restores a snapshot into DIR and checks the manifest. With `--secrets IDENTITY`
   (the offline age identity, or `age-plugin-yubikey`), it also decrypts `secrets.age`
   into `DIR/secrets/` (0700) and warns that this directory holds every secret.
2. **New server, fresh Debian 13** (same or new hardware): clone vanityhost at the version
   in the manifest. Copy the config, the secrets, the authorized-keys files and the
   pinned defcon binary to the paths the config names. The WireGuard private key goes
   back to `[wireguard].private_key_file`, so the workstation's tunnel config keeps
   working. On new hardware with a new /29, edit the config first: see migration.md
   part B.
3. Run `sudo ./install.sh -c config.toml` (the normal install, with confirms at 02/03/04).
4. `sudo phases/restore.sh -c config.toml apply --from DIR` (new; idempotent; refuses if a
   container's target directory is non-empty unless `--force`). It puts back:
   - `site/` → web_root;
   - Caddy's data → www;
   - ZNC's live config and pem → znc;
   - `defcon/` → logmon's out_dir;
   - `dns/` → ns.

   For the zone it sets the serial to max(old serial + 1, today's YYYYMMDD01), which
   solves the serial-continuity TODO in migration.md, then runs `rndc reload`. Each
   service is reloaded through the same validate/restore-on-failure helpers the phases
   already use.
5. Run `sudo phases/10-selftest.sh -c config.toml apply`, then point DNS at the host.
6. Shred `DIR/secrets/`.

**After DEFCON 1**, the doctrine says rebuild clean, not restore the compromise. So restore
**without `--secrets`**: generate new keys and credentials (new WireGuard key, so every
peer gets a new config; new Discord, ntfy and ZNC credentials; new honey credentials; let
Caddy get new certificates). Restore site content only from a snapshot taken **before**
the earliest suspicious event, and diff it against the snapshot after (restic `diff`)
before it goes live. The runbook's DEFCON 1 entry gets this as a numbered list.

## 7. Config keys (host side, new `[backup]`)

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` until P1; then `true` | export timer and pull user |
| `schedule` | `"02:30"` | `OnCalendar` of `vh-backup-export.timer` (with `RandomizedDelaySec=15min`) |
| `outbox_dir` | `"/var/backups/vanityhost"` | the one current export |
| `recipients_file` | `""` (required when enabled) | age **public** recipients, one per line; `config.py check` fails if it holds anything that looks like an identity (`AGE-SECRET-KEY-`) |
| `pull_user` | `"vhbackup"` | forced `rrsync -ro outbox_dir` |
| `pull_authorized_keys_file` | `""` (required when enabled) | bare public keys, as the digest's |
| `overdue_hours` | `36` | `backup-overdue` at DEFCON 3; twice this, DEFCON 2 |

## 8. Lab test plan (`lab/test-backup.sh`, every case FAILs on zero checks)

1. **Export:** from snapshot 10-selftest, with recipients from lab-only age keys
   generated on crash (identity stays on crash in `lab/vbox/build`, git-ignored):
   - `vh-backup-export` runs and the manifest lists every part;
   - `secrets.age` is age ciphertext (it begins with `age-encryption.org/v1`), and it
     decrypts on crash with the lab identity to the expected file list;
   - with the wrong identity, decryption fails (positive and negative control).
2. **No key on the host:** search the whole VM filesystem, containers included, for
   `AGE-SECRET-KEY-` and for the lab restic password. **Positive control first:** plant a
   marker file with a known string and require the same search to find it, so a failing
   search can't read as "not found". Then the marker is removed. The search must find no
   key and no password.
3. **Pull user can do nothing else:** the same refusals as test-digest (command, upload,
   root with the same key, TCP forward, from the backnet), each after the positive
   control that the key lists the outbox.
4. **Pull and repository:** `vh-backup` on crash pulls into a local repository, and the
   snapshot has the manifest's sha256s. A tampered pull (one byte changed in the staging
   directory before the backup step, via a test hook) FAILs verification, and no
   snapshot is made.
5. **Retention:** fake exports on 40 simulated days (restic `--time`) → `forget` keeps
   exactly the policy's set (expected count asserted).
6. **Alerts** (defcon in `--dry-run`):
   - export made to fail (outbox read-only) → `backup-export-failed` (DEFCON 2);
   - `overdue_hours = 0.05` with no pull → `backup-overdue` at DEFCON 3, then at
     DEFCON 2;
   - repository made unwritable on crash → the puller posts to a local webhook stub (as
     test_digest does);
   - the digest shows the last good backup, and later `NONE`.
7. **Restore end to end** (the acceptance case):
   - put new content in web_root, a recorded zone serial, a ZNC config change, and a
     defcon summary; export and pull;
   - restore the VM to snapshot **`clean`** (a fresh Debian);
   - `vh-backup restore --secrets` → copy the files → `install.sh` → `restore.sh`;
   - checks: **10-selftest passes**; the web_root sha256 tree equals the original; zone
     serial > the recorded one; ZNC config equal; defcon summaries present; the
     WireGuard host public key is unchanged (crash's tunnel comes up without changes);
     Caddy didn't request a new certificate (lab: `tls = internal`, so the local CA's
     root is unchanged);
   - a second `restore.sh` run changes nothing.
8. **DEFCON 1 restore:** `restore` without `--secrets` plus new keys → installs, and
   10-selftest passes. The old WireGuard key no longer works (crash's old tunnel gets no
   handshake; a positive control with the new key gets one).
9. **Weekly check:** corrupt one pack file in the lab repository → `restic check
   --read-data-subset=100%` fails → the puller alerts.

## 9. Decisions (2026-12-03)

1. **Puller:** the default is an **always-on box at the operator's home** over WireGuard
   (the operator's: an Orange Pi, arm64, headless). The workstation stays supported. For P1
   customers the operator's puller pulls their backups (one `vh-backup` config per cluster).
2. **Offline identity: two recipients.**
   - A **YubiKey 5 (PIV) via age-plugin-yubikey** is the operator's everyday restore
     identity.
   - A **paper age identity**, printed and kept offline, is the recovery recipient.

   Losing either one must not lose the secrets: every `secrets.age` is encrypted to both.
   install.md documents generating, printing and testing both.
3. **Second copy: required for P1 customers** (`require_copy = true` in their puller
   config; optional for the operator's own cluster). It goes to an S3-compatible bucket
   with versioning and **object lock**, with retention ≥ the monthly keep. **Backblaze B2**
   is the documented default; the endpoint is configurable. `forget --prune` runs on the
   primary repository only. On the locked copy, restic's deletes (lock files, pruning)
   only add delete markers; the locked versions stay recoverable until their retention
   ends.
4. **`include_logs` stays false**, so the key is dropped from the design: received logs
   are not backed up.
5. **Names:** `vh-backup` (puller), `vh-backup-export` (host), `phases/restore.sh`; the
   host side is installed by a new **`phases/11-backup.sh`** (after 10-selftest; it runs
   its own checks, and 10-selftest's `80-backup` checks it on later runs). These fold
   into the vanityhost CLI later.

## 10. Additions

**A. Export anomaly check.** `vh-backup` compares each manifest with the previous one it
stored:
- **What it checks:** if more than `anomaly_files_pct` (50) % of the site's files were
  removed or replaced, or the site's total size fell by more than `anomaly_size_pct`
  (50) %, it alerts on the puller side (runbook **`backup-anomaly`**).
- **The snapshot is stored anyway, never skipped:** it is evidence.
- **Pull size cap:** a hostile host can't fill the puller's disk. The listing is summed
  before any transfer, and the pull is refused above `max_pull_mb`. Its default is 10 ×
  the previous export's size, bounded by `max_pull_mb_hard` (default 20480). The transfer
  is limited to the listed files, each at most the largest listed size. The staging
  directory is measured again afterwards.

**B. Headless password.** `secret-tool` needs a desktop keyring, which a headless puller
doesn't have. The mechanism stays `password_command`. Two documented headless forms:
- a credential file readable only by its owner: `password_file`, which vh-backup refuses
  unless it is mode 0600 or 0400 and owned by the user;
- systemd-creds: `password_command = "systemd-creds --user decrypt
  ~/.config/vh-backup/<name>.cred -"`.

Neither puts the password in the config file.

**C. arm64.** The pinned restic binary is pinned **per architecture** (`x86_64`,
`aarch64`), with a sha256 each, and `tools/install-backup.sh` downloads the one for the
puller's architecture and refuses any other sha256. age-plugin-yubikey must run where a
restore will run, on arm64 too (as built: §11.3).

## 11. As built (2026-12-03): where the code differs from §3–§8

1. **The export reads the containers live, not from temporary Incus snapshots** (§3).
   On dir storage an Incus snapshot is a full copy of the container's root filesystem;
   every night, for every container, that costs far more disk and I/O than the few
   megabytes exported. The export reads each part through `incus exec <c> -- tar`
   instead. What that gives up: one point in time across a container. What it keeps: each
   file is read whole, the manifest records what was read, and the outbox is swapped in
   atomically (`mv -T --exchange`), so the puller never sees a half-written export. The parts
   that change under load (web_root during a deploy, defcon's current hour) are at worst a
   few seconds apart. If that ever matters, a snapshot of www alone before the site copy
   is the fix.
2. **Four sealed files instead of one `secrets.age`:** `secrets-host.age`,
   `secrets-www.age`, `secrets-znc.age`, `secrets-logmon.age`, one per place the secrets
   live, so a restore can decrypt and put back each one on its own.
3. **The YubiKey plugin on the host:** encrypting to an `age1yubikey1…` recipient needs
   `age-plugin-yubikey` (and `libpcsclite1`) on the host. No YubiKey and no secret: the
   plugin only turns the recipient into a P-256 public key (verified in the lab without a
   device). Pinned: `[backup].yubikey_plugin_file` / `yubikey_plugin_sha256`.
   **Version (decided 2026-12-03): 0.5.1**, the newest release at least 14 days old
   (0.6.0 was published on 2026-12-03; re-evaluate it after 2026-12-17). 0.5.1 ships no
   Linux binaries (only macOS and Windows; 0.5.0 had x86_64 Linux only, and no arm64),
   so it is built from its crates.io source: `cargo install --locked
   age-plugin-yubikey --version =0.5.1`, the crate's checksum
   (`ba2acef0b201cfe0b3f3c5dcef63495449b3ee9f2c8ad6a32f6530231fbc9209`, the crates.io
   index) pinned in `tools/install-backup.sh`, which refuses a different one. That works on
   x86_64 and aarch64 alike. Each build is then pinned by its own binary sha256
   (`yubikey_plugin_sha256`; the lab's x86_64 build:
   `1cb17253718162b5f6a5cb6d24bbf31ae0de2c873cc4bbf179946bb0033eda0f`). Debian 13 doesn't
   package the plugin.
4. **restore.sh has two actions:** `files` (before install.sh: the config copy and the
   host's secrets back to their paths) and `apply` (after install.sh, into the
   containers). The zone serial is max(backup + 1, today's YYYYMMDD01, installed + 1); an
   installed zone equal to the backup's with a serial not below it is left alone (so a
   second run changes nothing). Caddy's data is compared by its CA (`pki/`) and ACME
   accounts (`acme/`) only: Caddy renews `certificates/` by itself.
5. **The pull** lists the export first (`rsync --list-only`), refuses it above the cap,
   then fetches exactly the listed files (`--files-from`, `--max-size`). Empty directories
   aren't pulled (an empty web_root comes back as `site-meta.tsv` with no lines; restore.sh
   handles that).
6. **Retention:** restic ≥ 0.17 also keeps the oldest snapshot while a `--keep-*` rule
   isn't used up (lab case 5 models it).
7. **Lab case 8** (the DEFCON 1 rebuild with a new WireGuard key) needs crash's `wg-lab`
   re-keyed with sudo during the run; it is a manual procedure for now
   ([sysop.md#restore](../sysop.md#restore), "After DEFCON 1").
8. **age is Debian's package** (`age` 1.2.1, apt-verified) on the host and in the lab
   tools: `lab/lab-age.sh` fetches the .deb with the lab VM's `apt-get download`, checks
   its sha256 against apt's Packages entry and unpacks `age` and `age-keygen` into
   `lab/vbox/build/tools/age-deb/` for `lab-secrets.sh`, `test-backup.sh` and
   `test_backup.py` (decided 2026-12-03; the unpinned upstream binary is gone).

## 12. Manifest roles (2026-12-10)

`render` writes `/etc/vanityhost/backup-roles.json` (`lib/mroles.py backup_roles`): per enabled
role with `[backup].enabled`, its containers and services, its `[backup].paths` (`config:` keys
resolved), its database (`[database].dump_command`/`restore_command`, `[backup.db_dump]`) and
the host files of its `[[secrets]]`. `vh-backup-export` calls `vh-backup-roles export`:
plain paths and dumps under `roles/<role>/` (owner, group, mode in `meta.tsv`; a symlink's
target in its 7th column, the link itself never created on the host: 2026-12-16), sealed ones in
`secrets-<role>.age` (built in memory, never on disk in plaintext; refused over 1 GiB). Every
container stream goes through `vh-untar` (capped at `[backup].max_stream_mib`, member names
validated, no-follow writes: [security.md](../security.md#backup-trust-boundary)). The
`[[secrets]]` host files are sealed with the host's own (`HOST_SECRETS`). A database that
doesn't exist yet is recorded as `db/<file>.absent`. `restore.sh apply` calls
`vh-backup-roles restore`: what differs is put back, the services stopped around it; a
second run changes nothing. Lab test: `roles/ircbot/tests/backup.sh`.
