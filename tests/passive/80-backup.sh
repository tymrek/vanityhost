#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 80-backup: the host side of the off-box backup (11-backup), when [backup].enabled: the
# export timer, a fresh export whose files match its manifest, secrets only as age
# ciphertext, no secret key on the host's backup paths, the pull user's forced command.
# Skipped when the backup is off, or 11-backup hasn't run yet (install.sh runs 10 first).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
if [[ ${VH_BACKUP_ENABLED:-0} != 1 ]]; then skip "[backup].enabled = false"; done_; fi
if ! grep -q '^11-backup ok' /var/lib/vanityhost/state 2>/dev/null; then skip "11-backup hasn't run yet"; done_; fi
OUT=${VH_BACKUP_OUTBOX_DIR:-/var/backups/vanityhost}
PU=${VH_BACKUP_PULL_USER:-vhbackup}
mark
[[ $(systemctl is-enabled vh-backup-export.timer 2>/dev/null) == enabled && $(systemctl is-active vh-backup-export.timer 2>/dev/null) == active ]] &&
  ok "vh-backup-export.timer enabled and active" || bad "vh-backup-export.timer not enabled/active"
[[ $(stat -c '%U %G %a' "$OUT" 2>/dev/null) == "root $PU 750" ]] && ok "$OUT root:$PU 0750" || bad "$OUT: $(stat -c '%U %G %a' "$OUT" 2>&1)"
# the manifest: present, fresh (the schedule is daily: 30 h), every file's sha256 matching
r=$(python3 -I - "$OUT/current" <<'PY' 2>&1
import hashlib, json, os, sys, time
root = sys.argv[1]
m = json.load(open(os.path.join(root, "manifest.json")))
bad = [k for k, v in m["files"].items() if "sha256" in v and
       hashlib.sha256(open(os.path.join(root, k), "rb").read()).hexdigest() != v["sha256"]]
print(int((time.time() - m["exported"]) / 3600), len(m["files"]), len(bad))
PY
) || r=""
read -r age n nbad <<<"$r"
if [[ -z ${n:-} ]]; then bad "no readable manifest in $OUT/current"
else
  [[ $age -le 30 ]] && ok "the export is ${age} h old" || bad "the export is ${age} h old (docs/runbook.md#backup-export-failed)"
  [[ $n -gt 0 && $nbad -eq 0 ]] && ok "all $n files match the manifest" || bad "$nbad of $n files differ from the manifest"
fi
# the container trust boundary (docs/security.md#backup-trust-boundary): vh-untar installed and
# capped, and the export holds only regular files and directories (no symlink, FIFO or device
# a container chose); the count of regular files proves the search looked (manifest: $n)
[[ $(stat -c '%U %a' /usr/local/sbin/vh-untar 2>/dev/null) == "root 755" &&
   $(sed -n 's/^MAX_STREAM_BYTES=//p' /etc/vanityhost/backup.env 2>/dev/null) =~ ^[1-9][0-9]*$ ]] &&
  ok "vh-untar installed (root, 0755); backup.env caps container streams at $(sed -n 's/^MAX_STREAM_BYTES=//p' /etc/vanityhost/backup.env) bytes" ||
  bad "vh-untar or backup.env's MAX_STREAM_BYTES missing (phases/11-backup.sh apply)"
odd=$(find "$OUT/current" -mindepth 1 ! -type f ! -type d -printf '%P(%y) ' 2>/dev/null | head -c 300)
nf=$(find "$OUT/current" -type f ! -name manifest.json 2>/dev/null | wc -l)
[[ -z $odd && $nf -gt 0 && $nf -eq ${n:-0} ]] && ok "the export: $nf regular files (the manifest's $n), no symlink, FIFO or device" ||
  bad "the export: ${odd:-$nf regular files, the manifest lists ${n:-?}} (docs/security.md#backup-trust-boundary)"
# secrets: only ciphertext; and no file in the outbox or the recipients holds a secret key
k=0 c=0
for f in "$OUT"/current/secrets-*.age; do
  [[ -e $f ]] || continue
  k=$((k + 1))
  [[ $(head -c 21 "$f") == "age-encryption.org/v1" ]] && c=$((c + 1))
done
[[ $k -gt 0 && $c -eq $k ]] && ok "$k secrets file(s), all age ciphertext" || bad "secrets files: $c of $k are age ciphertext"
hits=$(grep -rlaE 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}' "$OUT" "${VH_BACKUP_RECIPIENTS_FILE:-/dev/null}" /etc/vanityhost 2>/dev/null; echo VH-END)
[[ $hits == VH-END ]] && ok "no age secret key in the outbox, the recipients file or /etc/vanityhost" || bad "secret key found: $(grep -v VH-END <<<"$hits" | tr '\n' ' ')"
ak=/var/lib/$PU/.ssh/authorized_keys
nk=$(grep -c . "$ak" 2>/dev/null || echo 0)
nf=$(grep -c "^restrict,command=\"/usr/local/sbin/vh-backup-serve $OUT\" " "$ak" 2>/dev/null || echo 0)
[[ $nk -gt 0 && $nf -eq $nk ]] && ok "$PU: $nk key(s), every one forced to vh-backup-serve $OUT (rrsync -ro)" || bad "$PU's authorized_keys: $nf of $nk forced"
expect 9 "backup checks"
done_
