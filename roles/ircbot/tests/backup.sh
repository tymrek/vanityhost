#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# roles/ircbot/tests/backup.sh: a manifest role in the backup (docs/design/backup.md §12):
# ircbot's [backup].paths and its SQLite database in the export, and back with restore.sh.
#
#   1  11-backup apply on the ircbot VM; a row is written into bot.db; vh-backup-export: the
#      export has roles/ircbot/ (ircbot.toml, meta.tsv) and secrets-ircbot.age (age
#      ciphertext), the row's text is nowhere in plaintext, the role's [[secrets]] host file
#      is in secrets-host.age
#   2  on crash, the paper identity decrypts secrets-ircbot.age: db/bot.sql has the row
#   3  the row deleted and ircbot.toml changed (content and mode); restore.sh apply puts both
#      back (owner and mode of bot.db and ircbot.toml as before, bot.db passes integrity_check), ircbot and ircbot-fetch
#      active; a second restore.sh apply changes nothing; without secrets/ the database is
#      skipped and said so
#
# usage: roles/ircbot/tests/backup.sh [--fresh]
#   The VM as roles/ircbot/tests/lab.sh leaves it (ircbot installed, /root/ircbot.toml);
#   --fresh runs lab.sh first.
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$HERE/../../.." && pwd)
LAB=("$ROOT/lab/vbox-lab.sh")
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$ROOT/lab/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
B=$ROOT/lab/vbox/build
AGE=$B/tools/age-deb/usr/bin/age
IDP=$B/backup-paper.agekey
for f in "$AGE" "$IDP"; do [[ -e $f ]] || { echo "missing $f (lab/lab-age.sh, lab/lab-secrets.sh)" >&2; exit 2; }; done
SCR=$(mktemp -d)
trap 'rm -rf -- "$SCR"' EXIT
TAG=vhlab-bk-$RANDOM$RANDOM

if [[ ${1:-} == --fresh ]]; then
  hr "0. roles/ircbot/tests/lab.sh"
  "$HERE/lab.sh" | tail -n 3
fi
run test -f /root/ircbot.toml || { bad "no /root/ircbot.toml in the VM: run roles/ircbot/tests/lab.sh first (or --fresh)"; finish "ircbot-backup"; }
"${LAB[@]}" push > /dev/null
"$ROOT/lab/lab-secrets.sh" > /dev/null

hr "1. VM: 11-backup, a row in bot.db, the export"
cat > "$SCR/vm1.sh" <<'VM'
#!/usr/bin/env bash
set -uo pipefail
say() { echo "R $*"; }
CFG=/root/ircbot.toml TAG=$1 DB=/var/lib/ircbot/bot.db CONF=/etc/ircbot/ircbot.toml
phases/11-backup.sh -c "$CFG" apply > /root/bk-11.log 2>&1 && say ok "11-backup apply" ||
  say bad "11-backup apply: $(grep FAIL /root/bk-11.log | tail -n 2 | tr '\n' ' ')"
[[ -f /etc/vanityhost/backup-roles.json && -x /usr/local/sbin/vh-backup-roles ]] &&
  grep -q '"role": "ircbot"' /etc/vanityhost/backup-roles.json &&
  say ok "backup-roles.json (ircbot) and vh-backup-roles installed" || say bad "backup-roles.json or vh-backup-roles missing"
U=$(incus exec ircbot -- stat -c %U "$DB" 2>/dev/null)
if [[ -n $U ]]; then
  incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" "CREATE TABLE IF NOT EXISTS vhlab_bk(v TEXT); INSERT INTO vhlab_bk VALUES('$TAG');" &&
    say ok "a row written into bot.db (as $U)" || say bad "writing into bot.db failed"
else say bad "no $DB in ircbot (the bot didn't create it)"; fi
incus exec ircbot -- stat -c '%U %G %a' "$DB" > /root/bk-db.stat
incus exec ircbot -- sh -c "sha256sum < $CONF; stat -c '%U %G %a' $CONF" > /root/bk-conf.orig
/usr/local/sbin/vh-backup-export > /root/bk-export.log 2>&1 && say ok "vh-backup-export: $(tail -n 1 /root/bk-export.log | cut -c1-120)" ||
  say bad "vh-backup-export: $(tail -n 2 /root/bk-export.log | tr '\n' ' ')"
grep -q 'roles: ircbot (1 plain, 0 sealed, db sealed)' /root/bk-export.log && say ok "the export says: roles: ircbot (1 plain, 0 sealed, db sealed)" ||
  say bad "no 'roles: ircbot (1 plain, 0 sealed, db sealed)' in the export's output"
CUR=$(. /etc/vanityhost/backup.env; echo "$OUTBOX")/current
python3 -I -c 'import json,sys; f=json.load(open(sys.argv[1]))["files"]; sys.exit(0 if all(k in f for k in ("roles/ircbot/ircbot/etc/ircbot/ircbot.toml", "roles/ircbot/meta.tsv", "secrets-ircbot.age")) else 1)' "$CUR/manifest.json" &&
  say ok "manifest.json lists roles/ircbot/ircbot/etc/ircbot/ircbot.toml, roles/ircbot/meta.tsv, secrets-ircbot.age" ||
  say bad "manifest.json lacks the ircbot entries"
[[ $(head -c 21 "$CUR/secrets-ircbot.age") == age-encryption.org/v1 ]] && say ok "secrets-ircbot.age is age ciphertext" || say bad "secrets-ircbot.age is not age ciphertext"
# the positive control first: the row's text is in the live database file. bot.db is in WAL mode,
# so a fresh row sits in bot.db-wal until a checkpoint: TRUNCATE moves it into bot.db (round 15
# grepped bot.db before that and failed the control, not the export)
ck=$(incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" 'PRAGMA wal_checkpoint(TRUNCATE);' 2>&1)
incus exec ircbot -- grep -qaF "$TAG" "$DB" && ! grep -rqaF "$TAG" "$CUR" &&
  say ok "the row's text is in bot.db (after a WAL checkpoint: $ck) and nowhere in the export in plaintext" ||
  say bad "the row's text in plaintext in the export, or not in bot.db after a checkpoint ($ck)"
tar -C "$CUR" -czf /root/bk-export.tgz . && say ok "export copied for crash" || say bad "tar of the export failed"
VM
"$ROOT/lab/lab-put.sh" "$SCR/vm1.sh" /root/bk-test1.sh > /dev/null
mark
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; *) echo "    $l" ;; esac
done < <(run bash /root/bk-test1.sh "$TAG" 2>&1)
expect 9 "VM checks (export)"

hr "2. crash: decrypt with the paper identity"
mkdir -m 0700 "$SCR/r"
run base64 -w0 /root/bk-export.tgz | base64 -d | tar -C "$SCR/r" -xzf - && ok "the export fetched from the VM" || bad "fetching the export failed"
install -d -m 0700 "$SCR/r/secrets" "$SCR/r/secrets/ircbot" "$SCR/r/secrets/host"
for p in ircbot host; do
  "$AGE" -d -i "$IDP" "$SCR/r/secrets-$p.age" | tar -C "$SCR/r/secrets/$p" --no-same-owner -xf - ||
    bad "decrypting secrets-$p.age failed"
done
grep -qF "$TAG" "$SCR/r/secrets/ircbot/db/bot.sql" 2>/dev/null && ok "secrets-ircbot.age: db/bot.sql has the row" || bad "db/bot.sql missing or without the row"
# ircbot seals no paths, only its database: no meta.tsv (that lists sealed paths' owners and modes)
l=$(cd "$SCR/r/secrets/ircbot" && find . -type f | sort | tr '\n' ' ')
[[ $l == "./db/bot.sql " ]] && ok "secrets-ircbot.age holds db/bot.sql and nothing else" || bad "secrets-ircbot.age holds: ${l:-nothing}"
[[ -f $SCR/r/secrets/host/root/ircbot-auth.toml ]] && ok "secrets-host.age has the role's [[secrets]] host file (not printed)" ||
  bad "secrets-host.age lacks /root/ircbot-auth.toml"
rm -rf "$SCR/r/secrets/host"
tar -C "$SCR/r" -czf "$SCR/restore.tgz" .
"$ROOT/lab/lab-put.sh" "$SCR/restore.tgz" /root/bk-restore.tgz > /dev/null

hr "3. VM: damage, restore.sh apply, again, without secrets"
cat > "$SCR/vm2.sh" <<'VM'
#!/usr/bin/env bash
set -uo pipefail
say() { echo "R $*"; }
CFG=/root/ircbot.toml TAG=$1 DB=/var/lib/ircbot/bot.db CONF=/etc/ircbot/ircbot.toml R=/root/bk-restore
rm -rf "$R"; mkdir -m 0700 "$R" && tar -C "$R" -xzf /root/bk-restore.tgz
U=$(cut -d' ' -f1 /root/bk-db.stat)
rows() { incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" "SELECT count(*) FROM vhlab_bk WHERE v='$TAG';" 2>/dev/null; }
incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" "DELETE FROM vhlab_bk;"
incus exec ircbot -- sh -c "echo '# vhlab damage' >> $CONF; chmod 0644 $CONF"
[[ $(rows) == 0 ]] && say ok "damaged: the row deleted, ircbot.toml changed and 0644" || say bad "the damage didn't take: rows $(rows)"
phases/restore.sh -c "$CFG" apply --from "$R" > /root/bk-r1.log 2>&1; rc=$?
[[ $rc -eq 0 ]] && say ok "restore.sh apply" || say bad "restore.sh apply rc $rc: $(grep -E 'FAIL|vh-backup-roles' /root/bk-r1.log | tail -n 3 | tr '\n' ' ')"
grep -E 'ircbot' /root/bk-r1.log | sed 's/^/    /'
[[ $(rows) == 1 ]] && say ok "the row is back in bot.db" || say bad "the row isn't back (rows $(rows))"
[[ $(incus exec ircbot -- stat -c '%U %G %a' "$DB") == "$(cat /root/bk-db.stat)" ]] && say ok "bot.db: owner and mode as before ($(cat /root/bk-db.stat))" ||
  say bad "bot.db: $(incus exec ircbot -- stat -c '%U %G %a' "$DB"), was $(cat /root/bk-db.stat)"
[[ $(incus exec ircbot -- sh -c "sha256sum < $CONF; stat -c '%U %G %a' $CONF") == "$(cat /root/bk-conf.orig)" ]] &&
  say ok "ircbot.toml: content, owner and mode as before" || say bad "ircbot.toml differs from before the damage"
ic=$(incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" 'PRAGMA integrity_check;' 2>&1)
[[ $ic == ok ]] && say ok "bot.db after the restore: PRAGMA integrity_check ok" || say bad "bot.db after the restore: integrity_check '$ic'"
incus exec ircbot -- systemctl is-active --quiet ircbot.service && incus exec ircbot-fetch -- systemctl is-active --quiet ircbot-fetch.service &&
  say ok "ircbot and ircbot-fetch active after the restore" || say bad "a service isn't active after the restore"
phases/restore.sh -c "$CFG" apply --from "$R" > /root/bk-r2.log 2>&1; rc=$?
[[ $rc -eq 0 ]] && grep -q 'done: 0 changed' /root/bk-r2.log && say ok "a second restore.sh apply changes nothing" ||
  say bad "the second restore.sh apply: rc $rc, $(grep -E ' changed ' /root/bk-r2.log | head -n 3 | tr '\n' ' ')"
rm -rf "$R/secrets"
incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" "DELETE FROM vhlab_bk;"
phases/restore.sh -c "$CFG" apply --from "$R" > /root/bk-r3.log 2>&1; rc=$?
[[ $rc -eq 0 ]] && grep -q 'ircbot: no sealed part' /root/bk-r3.log && [[ $(rows) == 0 ]] &&
  say ok "without secrets/: the database skipped and said so" || say bad "without secrets/: rc $rc, rows $(rows)"
rm -rf "$R" /root/bk-restore.tgz /root/bk-export.tgz
incus exec ircbot -- runuser -u "$U" -- sqlite3 "$DB" "DROP TABLE vhlab_bk;"
VM
"$ROOT/lab/lab-put.sh" "$SCR/vm2.sh" /root/bk-test2.sh > /dev/null
mark
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; *) echo "    $l" ;; esac
done < <(run bash /root/bk-test2.sh "$TAG" 2>&1)
expect 9 "VM checks (restore)"
finish "ircbot-backup"
