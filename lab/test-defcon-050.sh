#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-defcon-050.sh: defcon 0.5.0 in the lab, from snapshot 10-selftest; defcon runs with
# --dry-run (alerts are read from its journal in logmon). Test lines are REAL forwarded log
# lines (real commands on the host -> rsyslog -> logmon), never written into logmon's files by hand.
#
# usage: lab/test-defcon-050.sh [CASE...]     (default: all)
#   1  persistent tail positions (docs/design/container-updates.md §3): offsets.json is
#      written; a line logged while defcon is stopped is alerted after the start, and lines
#      handled before the stop aren't alerted again; a log rotated while defcon is stopped:
#      the rest of the old file and the new file are both read
#   2  expected accounts (docs/design/expected-accounts.md), real account changes:
#      - viewer deleted on the host -> DEFCON 2 user-deleted; 09-viewers re-creates it ->
#        user-added-expected DEFCON 4 and no user-added page; deleted and re-created again
#        -> DEFCON 3 (repeat within suppress_hours)
#      - useradd viewer in www (the wrong host) -> DEFCON 2 user-added, "expected only on"
#      - znc re-created in znc with /bin/bash -> DEFCON 2 user-added naming the shell
#      - usermod -s /bin/bash viewer on the host -> DEFCON 2 user-modified
#      - an unexpected account in www (red team T2) -> DEFCON 2 user-added; its userdel ->
#        DEFCON 3 user-deleted
#      DEFCON 2 is read from defcon's dry-run pages; DEFCON 3 and 4 aren't paged, so the
#      exact lines that reached logmon are replayed through the same binary and defcon.toml
#   3  disk alerting (docs/design/disk-alerting.md §8), real measurements by vh-diskcheck:
#      a. 13-disk: timer, state files, disk.json in logmon, / measured as df does, every role
#         sized, the du cache reused, idempotent; config.py FAILs bad thresholds; the passive
#         self-test (85-disk, 70-fingerprint) passes
#      b. loopback ext4 in extra_mounts: 83% -> DEFCON 3 disk-space, 92% -> DEFCON 2, 78% -> no
#         CLEAR (hysteresis), emptied -> CLEAR, cleared, level 3 (the WARN's hour), 92% again
#         -> paged again
#      c. inodes (mkfs -N 4096): 83% -> DEFCON 3, 93% -> DEFCON 2, deleted -> cleared
#      d. forgery guard: MEAS+CLEAR from www, and a CLEAR from the host with another run's id:
#         ignored, logged, level stays 2; a legitimate CLEAR while a security incident
#         (user-added) is open: disk-space cleared, the level stays 2
#      e. snapshot ramp (6 days seeded in the history, live flat): no disk-projected; a
#         steady state over warn_pct while use is under it: DEFCON 3 disk-steady-state, the
#         preflight and self-test warnings, cleared with the normal config; a fast fill on a
#         2 GB loopback: DEFCON 2 disk-projected, cleared when removed
#      f. the digest's disk section from logmon's disk.json; STALE when backdated
#      vh-diskcheck.timer is stopped during the case (every check is run explicitly)
#
# The binary under test: components/defcon/target/release/defcon, installed into logmon
# after 08-defcon (its sha256 is printed; once pinned it is the pinned one).
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016,SC2317  # "A && ok || bad"; single quotes expand in the VM; cases are called as "case$CASE"
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
BIN=components/defcon/target/release/defcon
read -r HOSTNAME_ RDIR < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["host"]["hostname"], c["logging"]["remote_dir"])')

# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
lm() { run incus exec logmon -- "$@"; }
vmnow() { run date +%s; }

SETUP=0
setup() {
  [[ $SETUP -eq 0 ]] || return 0
  SETUP=1
  hr "setup: snapshot 10-selftest, 08-defcon, the binary under test"
  [[ -x $BIN ]] || { bad "no $BIN: cargo build --release in components/defcon"; return 1; }
  # a binary older than its sources isn't the code under test (cargo test doesn't rebuild it)
  if [[ -n $(find components/defcon/src components/defcon/Cargo.toml -newer "$BIN" -print -quit) ]]; then
    bad "$BIN is older than components/defcon/src: cargo build --release first"; return 1
  fi
  "${LAB[@]}" restore 10-selftest 2>&1 | grep -v '%' | tail -n 1 | indent
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-secrets.sh" >/dev/null
  local out want have pin
  want=$(sha256sum "$BIN" | cut -d' ' -f1)
  pin=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb"))["defcon"]["binary_sha256"])')
  # pinned (after tools/build-defcon.sh): lab-defcon.sh puts it at the pinned path and 08
  # installs it as production would. Not pinned yet: 08 with the binary the snapshot has
  # (it renders the new defcon.toml), then the binary under test replaces it in logmon.
  [[ $want == "$pin" ]] && "$HERE/lab-defcon.sh" >/dev/null
  if ! out=$(run phases/08-defcon.sh -c "$CFG" apply 2>&1); then
    bad "08-defcon failed: $(grep FAIL <<<"$out" | head -n 2)"; return 1
  fi
  tail -n 1 <<<"$out" | indent
  if [[ $want == "$pin" ]]; then echo "    the binary under test is the pinned one (installed by 08)"
  else
    "$HERE/lab-put.sh" "$BIN" /root/defcon-under-test 0755 >/dev/null
    run sh -c 'incus file push -q --mode 0755 /root/defcon-under-test logmon/usr/local/bin/defcon.new &&
      incus exec logmon -- mv -f /usr/local/bin/defcon.new /usr/local/bin/defcon && incus exec logmon -- systemctl restart defcon'
  fi
  have=$(lm sh -c 'sha256sum < /usr/local/bin/defcon' | cut -d' ' -f1)
  echo "    binary under test: sha256 $want"
  [[ $have == "$want" ]] && ok "logmon runs the binary under test" || bad "logmon's defcon is $have, not the binary under test"
  [[ $(lm systemctl is-active defcon) == active ]] && ok "defcon active" || bad "defcon not active"
}

# journal of defcon since T (VM clock), all invocations
journal() { lm sh -c "journalctl -u defcon --since @$1 -o cat --no-pager"; }
# wait up to 60 s for PATTERN in defcon's journal since T
seen() { # T PATTERN
  local i
  for ((i = 0; i < 30; i++)); do
    journal "$1" 2>/dev/null | grep -qE -- "$2" && return 0
    sleep 2
  done
  return 1
}
# a REAL useradd on the host (2026-12-09: was a `logger -t useradd` line): an unexpected
# account with a login shell, forwarded on authpriv to logmon, deleted again at once (its
# userdel line is a separate program, user-deleted 3, and doesn't change these checks)
uline() { run sh -c 'useradd --no-create-home --shell /bin/bash "$1" && userdel "$1"' _ "$1"; }
# wait until TEXT is in logmon's file for the host's useradd log (or FILE)
landed() { # TEXT [FILE]
  local f=${2:-$RDIR/$HOSTNAME_/useradd.log} i
  for ((i = 0; i < 20; i++)); do
    lm grep -q -- "$1" "$f" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

# the number of lines in logmon's HOST/PROG.log now (0 if absent)
nlines() { lm sh -c "cat $RDIR/$1/$2.log 2>/dev/null | wc -l"; }
# the lines in logmon's HOST/PROG.log after line SKIP (default 0) matching RE (no single
# quotes in it), replayed through the live binary and config
replay() { # HOST PROG RE [SKIP]
  lm sh -c "tail -n +$((${4:-0} + 1)) $RDIR/$1/$2.log | grep -E -- '$3' > /tmp/t050.log; runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/t050.log; rm -f /tmp/t050.log"
}

case2() {
  hr "2. expected accounts"
  mark
  local t0 out r=vh-rt-$$ n0
  n0=$(nlines "$HOSTNAME_" useradd)   # the install's own creation of viewer is older: not replayed
  t0=$(vmnow)
  run userdel viewer
  seen "$t0" "user-deleted.*$HOSTNAME_:viewer|$HOSTNAME_:viewer.*user-deleted" && ok "viewer deleted on the host -> DEFCON 2 user-deleted" || bad "no user-deleted page for viewer"
  run phases/09-viewers.sh -c "$CFG" apply >/dev/null 2>&1 && ok "09-viewers re-creates viewer" || bad "09-viewers failed"
  landed "name=viewer," && ok "the real useradd line reached logmon" || bad "viewer's useradd line never reached logmon"
  out=$(replay "$HOSTNAME_" useradd "new user: name=viewer," "$n0")
  grep -E '^ +4 +user-added-expected +1$' <<<"$out" && ! grep -q 'user-added ' <<<"$out" &&
    ok "replayed: the expected creation is user-added-expected DEFCON 4, no user-added" || bad "replay of viewer's creation: $(tr '\n' ' ' <<<"$out" | tail -c 300)"
  sleep 3
  journal "$t0" | grep -F 'rule `user-added` ' | grep -qF "key \`$HOSTNAME_:viewer\`" && bad "a user-added page for viewer" || ok "no user-added page for the expected viewer"
  run userdel viewer
  run phases/09-viewers.sh -c "$CFG" apply >/dev/null 2>&1 || true
  sleep 3
  out=$(replay "$HOSTNAME_" useradd "new user: name=viewer," "$n0")
  grep -q '^DEFCON 3 user-added-expected' <<<"$out" && ok "replayed: re-created within suppress_hours -> DEFCON 3" || bad "no DEFCON 3 on the repeat: $(tr '\n' ' ' <<<"$out" | tail -c 300)"

  t0=$(vmnow)
  run incus exec www -- useradd --home-dir /home/viewer --no-create-home --shell /bin/sh viewer
  seen "$t0" "expected only on $HOSTNAME_" && ok "viewer in www (the wrong host) -> DEFCON 2 user-added, 'expected only on $HOSTNAME_'" || bad "no wrong-host page"
  run incus exec znc -- systemctl stop znc   # userdel refuses a user with running processes
  run incus exec znc -- userdel znc
  run incus exec znc -- useradd --system --home-dir /var/lib/znc --no-create-home --shell /bin/bash znc
  seen "$t0" "attribute mismatch: shell=/bin/bash, expected /usr/sbin/nologin" && ok "znc re-created with /bin/bash -> DEFCON 2 user-added naming the shell" || bad "no shell-mismatch page"
  run usermod -s /bin/bash viewer
  seen "$t0" "viewer on $HOSTNAME_: shell changed to /bin/bash" && ok "usermod -s /bin/bash viewer -> DEFCON 2 user-modified" || bad "no user-modified page"
  run incus exec www -- useradd --no-create-home --shell /usr/sbin/nologin "$r"
  seen "$t0" "user-added.*www:$r|www:$r.*user-added" && ok "an unexpected account in www -> DEFCON 2 user-added (red team T2)" || bad "no user-added for $r"
  run incus exec www -- userdel "$r"
  landed "delete user .$r." "$RDIR/www/userdel.log" && ok "the real userdel line reached logmon" || bad "$r's userdel line never reached logmon"
  out=$(replay www userdel "delete user .$r.")
  grep -qE "^DEFCON 3 user-deleted +www:$r" <<<"$out" && ok "replayed: its userdel -> DEFCON 3 user-deleted" || bad "userdel of $r: $(tr '\n' ' ' <<<"$out" | tail -c 300)"
  expect 12 "case 2"
}

# ---- case 3 helpers
DIMG=/root/t050-bytes.img DMNT=/mnt/vh-disk-test IIMG=/root/t050-inodes.img IMNT=/mnt/vh-disk-inodes
FIMG=/root/t050-fast.img FMNT=/mnt/vh-disk-fast DCFG=lab/t050-disk.toml
dlog() { nlines "$HOSTNAME_" vh-disk; }
# wait up to 20 s for RE (ERE) in the host's vh-disk.log after line SKIP
logged() { # SKIP RE
  local i
  for ((i = 0; i < 20; i++)); do
    lm sh -c "tail -n +$(($1 + 1)) $RDIR/$HOSTNAME_/vh-disk.log 2>/dev/null" | grep -qE -- "$2" && return 0
    sleep 1
  done
  return 1
}
# $DCFG = lab.toml with [incus].snapshot_expiry EXPIRY (default 1d: K = 1, which only changes
# vh-diskcheck's snapshot reserve, not Incus) and the [disk] table TOML-LINES; then 13-disk
# apply with it; the timer stays stopped. The lab's real retention (7d, K = 7) puts its pool's
# steady state over 80% (a genuine finding: the lab VM's disk is small for 7 dir snapshots):
# that is case 3e's fixture, and kept out of 3b-d by the 1d default.
dapply() { # TOML-LINES [EXPIRY]
  run sh -c 'sed "s/^snapshot_expiry *=.*/snapshot_expiry = \"$3\"/" lab/lab.toml > "$1" && printf "\n[disk]\n%s\n" "$2" >> "$1"' sh "$DCFG" "$1" "${2:-1d}"
  run phases/13-disk.sh -c "$DCFG" apply > /dev/null 2>&1 || { bad "13-disk apply with: $1"; return 1; }
  run systemctl stop vh-diskcheck.timer
}
dcheck() { run /usr/local/sbin/vh-diskcheck > /dev/null 2>&1 || bad "vh-diskcheck failed"; }
# MOUNT to PCT % used (statvfs: (blocks - bfree) / blocks, as vh-diskcheck)
fillto() { # MOUNT PCT
  run sh -c 'rm -f "$1/fill"; sync; n=$(python3 -I -c "import os,sys; v=os.statvfs(sys.argv[1]); print(max(0, int(int(sys.argv[2]) / 100 * v.f_blocks * v.f_frsize - (v.f_blocks - v.f_bfree) * v.f_frsize)))" "$1" "$2");
    [ "$n" -eq 0 ] || fallocate -l "$n" "$1/fill"; sync' sh "$1" "$2"
}
# MOUNT to PCT % of inodes used (empty files in MOUNT/many)
inodes_to() { # MOUNT PCT
  run python3 -I -c '
import os, sys
m, p = sys.argv[1], int(sys.argv[2])
d = os.path.join(m, "many"); os.makedirs(d, exist_ok=True)
v = os.statvfs(m)
need = int(p / 100 * v.f_files + 1) - (v.f_files - v.f_ffree)
for i in range(need):
    open(os.path.join(d, f"f{os.getpid()}-{i}"), "w").close()
' "$1" "$2"
}
level() { lm cat /var/lib/defcon/level 2>/dev/null | tr -d '[:space:]'; }
level_is() { # N: wait up to 20 s
  local i
  for ((i = 0; i < 20; i++)); do [[ $(level) == "$1" ]] && return 0; sleep 1; done
  return 1
}
mkloop() { # IMG MNT SIZE [MKFS-ARGS]
  run sh -c 'umount "$2" 2>/dev/null; rm -f "$1"; truncate -s "$3" "$1" && mkfs.ext4 -q -F $4 "$1" && mkdir -p "$2" && mount -o loop "$1" "$2"' sh "$1" "$2" "$3" "${4:-}"
}

case3() {
  hr "3. disk alerting"
  mark
  local t0 n out js cache1 cache2 p sp r=vh-disksec-$$ OUTD
  OUTD=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb")).get("defcon",{}).get("out_dir","/var/spool/logmon/defcon"))')
  # a fresh engine: cases 1 and 2 leave incidents open (in memory). First one rescan (5 s): a
  # log case 2 created just now (www/userdel.log) is otherwise first found by the new process,
  # read from its start and its DEFCON 3 line scored there (correct: it was never scored)
  sleep 6
  lm systemctl restart defcon
  level_is 5 && ok "defcon restarted: level 5" || bad "level after the restart: $(level)"

  # -- a. install
  run touch /root/t050-mark
  local before; before=$(run phases/13-disk.sh -c "$CFG" apply 2>&1) && ok "13-disk apply" || bad "13-disk apply: $(tail -n 3 <<<"$before")"
  [[ $(run systemctl is-enabled vh-diskcheck.timer) == enabled && $(run systemctl is-active vh-diskcheck.timer) == active ]] &&
    ok "vh-diskcheck.timer enabled and active" || bad "vh-diskcheck.timer not enabled/active"
  out=$(run phases/13-disk.sh -c "$CFG" apply 2>&1 || true)
  grep -q 'done: 0 changed' <<<"$out" && ok "13-disk again: 0 changed" || bad "13-disk again: $(tail -n 2 <<<"$out")"
  out=$(run phases/10-selftest.sh -c "$CFG" apply --report-only 2>&1 || true)
  # 85-disk only: 50-defcon fails on the unpinned binary under test, 60-services on case 2's znc
  [[ $(grep -cE 'PASS +85-disk' <<<"$out") -eq 6 ]] && ! grep -qE 'FAIL +85-disk' <<<"$out" &&
    ok "self-test: 85-disk passes (6 checks)" || bad "self-test: $(grep -E '85-disk' <<<"$out" | head -n 6 | tr '\n' ' ')"
  # nothing installed in the containers (70-fingerprint SKIPs on a hand-written config like the
  # lab's); data only: logmon's received logs and the digest's disk.json in out_dir
  out=$(run sh -c 'find /var/lib/incus/storage-pools/*/containers/*/rootfs -xdev -newer /root/t050-mark \( -name "*disk*" -o -path "*vanityhost*" \) -not -path "*/var/log/remote/*" -not -path "*$1" 2>/dev/null | head -n 5' sh "$OUTD/disk.json")
  [[ -z $out ]] && ok "13-disk put nothing into the containers (no disk/vanityhost file newer than its start in any rootfs)" || bad "files in containers: $out"
  run systemctl stop vh-diskcheck.timer   # every check below is run explicitly
  run test -s /var/lib/vanityhost/disk-history.jsonl -a -s /var/lib/vanityhost/disk-state.json -a -s /var/lib/vanityhost/disk-du-cache.json &&
    ok "history, state and du cache written" || bad "a state file is missing"
  lm test -s "$OUTD/disk.json" && ok "disk.json in logmon's out_dir" || bad "no $OUTD/disk.json in logmon"
  js=$(run cat /var/lib/vanityhost/disk.json)
  out=$(run python3 -I -c '
import json, os, sys
d = json.loads(sys.argv[1]); v = os.statvfs("/")
b = round(100 * (v.f_blocks - v.f_bfree) / v.f_blocks); i = round(100 * (v.f_files - v.f_ffree) / v.f_files)
m = d["mounts"]["/"]
print(abs(m["bytes_pct"] - b) <= 1 and abs(m["inodes_pct"] - i) <= 1, m["bytes_pct"], b, m["inodes_pct"], i,
      len(d["roles"]), all(r["live_mb"] > 0 for r in d["roles"].values()))' "$js")
  read -r same bp bdf ip idf nroles allpos <<<"$out"
  [[ $same == True ]] && ok "/ measured as statvfs says (bytes $bp% = $bdf%, inodes $ip% = $idf%)" || bad "/ measured $bp%/$ip%, statvfs $bdf%/$idf%"
  [[ $nroles == 6 && $allpos == True ]] && ok "every enabled role sized (6, all > 0 MB)" || bad "roles sized: $nroles, all positive: $allpos"
  cache1=$(run python3 -I -c 'import json; print(json.load(open("/var/lib/vanityhost/disk-du-cache.json"))["ts"])')
  dcheck
  cache2=$(run python3 -I -c 'import json; print(json.load(open("/var/lib/vanityhost/disk-du-cache.json"))["ts"])')
  [[ -n $cache1 && $cache1 == "$cache2" ]] && ok "a second check within du_interval reuses the du cache" || bad "du cache ts $cache1 -> $cache2"
  local tf; tf=$(mktemp)
  for bad_disk in 'warn_pct = 90
crit_pct = 90' 'projected_crit_days = 14
projected_clear_days = 14'; do
    { cat lab/lab.toml; printf '\n[disk]\n%s\n' "$bad_disk"; } > "$tf"
    python3 -I -B lib/config.py check "$tf" 2>&1 | grep -q '^FAIL	config.disk' && ok "config.py check FAILs [disk] $(tr '\n' ' ' <<<"$bad_disk")" || bad "config.py accepted $(tr '\n' ' ' <<<"$bad_disk")"
  done
  rm -f "$tf"

  # -- b. bytes on a 200 MB loopback
  mkloop "$DIMG" "$DMNT" 200M && mkloop "$IIMG" "$IMNT" 16M "-N 4096" && mkloop "$FIMG" "$FMNT" 2G &&
    ok "three loopback ext4 filesystems mounted" || bad "loopback mounts failed"
  dapply "extra_mounts = [\"$DMNT\", \"$IMNT\", \"$FMNT\"]"
  n=$(dlog); dcheck
  logged "$n" "MEAS run=[0-9]+ target=$DMNT bytes_pct=" && ok "positive control: MEAS for $DMNT reached logmon" || bad "no MEAS for $DMNT"
  lm systemctl restart defcon   # the lab's steady-state WARN from 3a: K = 1 cleared it, the hour's hold too
  level_is 5 && ok "baseline: level 5" || bad "baseline level $(level)"
  fillto "$DMNT" 83; n=$(dlog); dcheck
  logged "$n" "WARN run=[0-9]+ target=$DMNT metric=bytes" && ok "83%: WARN metric=bytes" || bad "83%: no WARN"
  level_is 3 && ok "83%: level 3" || bad "83%: level $(level)"
  out=$(replay "$HOSTNAME_" vh-disk "WARN run=[0-9]+ target=$DMNT metric=bytes" "$n")
  grep -qE "^DEFCON 3 disk-space +$DMNT" <<<"$out" && ok "replayed: DEFCON 3 disk-space" || bad "replay of the WARN: $(tr '\n' ' ' <<<"$out" | tail -c 200)"
  t0=$(vmnow); fillto "$DMNT" 92; n=$(dlog); dcheck
  logged "$n" "CRIT run=[0-9]+ target=$DMNT metric=bytes" && ok "92%: CRIT metric=bytes" || bad "92%: no CRIT"
  seen "$t0" "disk-space.*$DMNT.*runbook.md#disk-space|runbook.md#disk-space" && ok "92%: DEFCON 2 disk-space paged with its runbook anchor" || bad "92%: no disk-space page"
  level_is 2 && ok "92%: level 2" || bad "92%: level $(level)"
  fillto "$DMNT" 78; n=$(dlog); dcheck
  logged "$n" "MEAS run=[0-9]+ target=$DMNT" && ok "78%: measured" || bad "78%: no MEAS"
  lm sh -c "tail -n +$((n + 1)) $RDIR/$HOSTNAME_/vh-disk.log" | grep -q "CLEAR.*target=$DMNT" && bad "78% (above warn - hysteresis): CLEAR" || ok "78%: no CLEAR (hysteresis)"
  t0=$(vmnow); fillto "$DMNT" 0; n=$(dlog); dcheck
  logged "$n" "CLEAR run=[0-9]+ target=$DMNT metric=bytes" && ok "emptied: CLEAR metric=bytes" || bad "emptied: no CLEAR"
  seen "$t0" "defcon: cleared disk-space $DMNT" && ok "defcon: cleared disk-space" || bad "defcon didn't clear disk-space"
  level_is 3 && ok "level 2 -> 3 (held for the hour after the WARN), not 5" || bad "after the clear: level $(level)"

  # -- c. inodes
  t0=$(vmnow); inodes_to "$IMNT" 83; n=$(dlog); dcheck
  logged "$n" "WARN run=[0-9]+ target=$IMNT metric=inodes" && ok "inodes 83%: WARN metric=inodes" || bad "inodes 83%: no WARN"
  inodes_to "$IMNT" 93; n=$(dlog); dcheck
  logged "$n" "CRIT run=[0-9]+ target=$IMNT metric=inodes" && ok "inodes 93%: CRIT" || bad "inodes 93%: no CRIT"
  seen "$t0" "disk-inodes.*$IMNT|runbook.md#disk-inodes" && ok "inodes: DEFCON 2 disk-inodes paged" || bad "no disk-inodes page"
  level_is 2 && ok "inodes: level 2" || bad "inodes: level $(level)"
  run rm -rf "$IMNT/many"; n=$(dlog); dcheck
  seen "$t0" "defcon: cleared disk-inodes $IMNT" && ok "inodes deleted: cleared disk-inodes" || bad "disk-inodes not cleared"
  level_is 3 && ok "inodes: level leaves 2 (3: the WARN's hour)" || bad "after the inode clear: level $(level)"

  # -- d. forgery guard (disk-space open at DEFCON 2 again)
  t0=$(vmnow); fillto "$DMNT" 92; n=$(dlog); dcheck
  seen "$t0" "disk-space.*$DMNT|runbook.md#disk-space" && ok "92% again: paged again (suppression cleared by the CLEAR)" || bad "no page on the second fill"
  level_is 2 && ok "level 2 before the forgery checks" || bad "level $(level), not 2, before the forgery checks"
  local wn; wn=$(nlines www vh-disk)
  run incus exec www -- logger -p local6.info -t vh-disk "MEAS run=4242 target=$DMNT bytes_pct=10 inodes_pct=1"
  run incus exec www -- logger -p local6.info -t vh-disk "CLEAR run=4242 target=$DMNT metric=bytes pct=10"
  for ((p = 0; p < 20; p++)); do [[ $(nlines www vh-disk) -ge $((wn + 2)) ]] && break; sleep 1; done
  [[ $(nlines www vh-disk) -ge $((wn + 2)) ]] && ok "positive control: the forged lines reached logmon (www/vh-disk.log)" || bad "the forged lines never reached logmon"
  # defcon >= 0.8.1: vh-disk is the host's program: www's lines reach no disk rule (0.8.2: log-forgery)
  # (DEFCON 3 is batched, not in the journal at once: the two lines replayed through the live binary)
  local rp; rp=$(replay www vh-disk 'run=4242' "$wn")
  grep -qE '^ *2 +log-forgery +2$' <<<"$rp" && ! sed -n '/level  rule/,$p' <<<"$rp" | grep -qE '^ *[0-9] +disk-' &&
    ! grep -q '^CLEAR ' <<<"$rp" &&
    ok "MEAS and CLEAR from www: no disk rule, 2x log-forgery (DEFCON 2)" ||
    bad "www's forged vh-disk lines replayed: $(sed -n '/level  rule/,$p' <<<"$rp" | tr '\n' ' ')"
  run logger -p local6.info -t vh-disk "CLEAR run=12345 target=$DMNT metric=bytes pct=10"
  seen "$t0" "ignored forged CLEAR from $HOSTNAME_: no MEAS for run 12345" && ok "stray CLEAR from the host (no MEAS of its run): ignored and logged" || bad "no 'ignored forged CLEAR' for the stray CLEAR"
  sleep 2
  [[ $(level) == 2 ]] && ! journal "$t0" | grep -q "cleared disk-space" && ok "after both: disk-space still open, level 2" || bad "after the forged CLEARs: level $(level)"
  uline "$r"
  seen "$t0" "user-added.*$r|$r.*user-added" && ok "a security incident opened (user-added $r, DEFCON 2)" || bad "no user-added page for $r"
  fillto "$DMNT" 0; n=$(dlog); dcheck
  seen "$t0" "defcon: cleared disk-space $DMNT" && ok "legitimate CLEAR: disk-space cleared" || bad "the legitimate CLEAR didn't clear disk-space"
  sleep 2
  [[ $(level) == 2 ]] && ok "the level stays 2 (the open security incident), not 3 or 5" || bad "after the disk clear with a security incident open: level $(level)"

  # -- e. snapshot ramp, steady state, fast fill
  run python3 -I -c '
import json, os, time
d = json.load(open("/var/lib/vanityhost/disk.json")); c = json.load(open("/var/lib/vanityhost/disk-du-cache.json"))
pool = d["pool"]; v = os.statvfs(pool)
used, free = (v.f_blocks - v.f_bfree) * v.f_frsize, v.f_bavail * v.f_frsize
snap = sum(r["snap"] for r in c["roles"].values()); roles = {r: x["live"] for r, x in c["roles"].items()}
step = free // 3      # a snapshot ramp that, read as growth, would fill the disk in 3 days
now = int(time.time())
with open("/var/lib/vanityhost/disk-history.jsonl", "w") as f:
    for i in range(6, 0, -1):
        f.write(json.dumps({"ts": now - i * 86400, "pool": pool, "snap": snap - i * step, "roles": roles,
                            "mounts": {pool: {"used": used - i * step, "total": v.f_blocks * v.f_frsize, "iused": 0, "itotal": 1}}}) + "\n")
'
  t0=$(vmnow); n=$(dlog); dcheck
  sp=$(run python3 -I -c 'import json; d = json.load(open("/var/lib/vanityhost/disk.json")); print(d["pool"])')
  out=$(lm sh -c "tail -n +$((n + 1)) $RDIR/$HOSTNAME_/vh-disk.log" | grep -E "MEAS run=[0-9]+ target=$sp " | tail -n 1)
  p=$(sed -nE 's/.*days_to_full=([0-9a-z]+).*/\1/p' <<<"$out")
  [[ $p == inf || ( $p =~ ^[0-9]+$ && $p -ge 365 ) ]] && ok "snapshot ramp: MEAS days_to_full=$p for $sp (not the ramp's ~3 days)" || bad "snapshot ramp: days_to_full '${p}' (${out:0:160})"
  sleep 2
  lm sh -c "tail -n +$((n + 1)) $RDIR/$HOSTNAME_/vh-disk.log" | grep -q "metric=projected" && bad "the snapshot ramp raised disk-projected" || ok "snapshot ramp: no disk-projected"
  # the lab's real retention (7d, K = 7); if its steady state is ever under 80%, warn_pct
  # just above actual use makes the same condition
  n=$(dlog)
  dapply "extra_mounts = [\"$DMNT\", \"$IMNT\", \"$FMNT\"]" 7d; dcheck
  read -r p sp < <(run python3 -I -c 'import json; d = json.load(open("/var/lib/vanityhost/disk.json")); m = d["mounts"][d["pool"]]; print(m["bytes_pct"], m["steady_pct"])')
  local fix=""
  if [[ $sp -ge 80 && $p -lt 80 ]]; then fix="the lab's own: K = 7, steady state $sp%, use $p%, warn_pct 80"
  elif [[ $sp -ge $((p + 2)) ]]; then
    fix="steady state $sp% > use $p%, warn_pct set to $((p + 1))"; n=$(dlog)
    dapply "extra_mounts = [\"$DMNT\", \"$IMNT\", \"$FMNT\"]
warn_pct = $((p + 1))
crit_pct = 99" 7d
    dcheck
  fi
  [[ -n $fix ]] && ok "steady-state fixture: $fix" || bad "fixture impossible: steady state $sp%, use $p%"
  logged "$n" "WARN run=[0-9]+ target=$(run python3 -I -c 'import json; print(json.load(open("/var/lib/vanityhost/disk.json"))["pool"])') metric=steady_state" &&
    ok "steady state over warn_pct: WARN metric=steady_state" || bad "no steady_state WARN"
  out=$(replay "$HOSTNAME_" vh-disk "metric=steady_state" "$n")
  grep -qE "^DEFCON 3 disk-steady-state " <<<"$out" && ok "replayed: DEFCON 3 disk-steady-state" || bad "replay: $(tr '\n' ' ' <<<"$out" | tail -c 200)"
  out=$(run ./preflight.sh -c "$DCFG" --no-color 2>&1 || true)
  grep -qE 'WARN.*disk-steady.*projected steady state' <<<"$out" && ok "preflight warns (disk-steady)" || bad "no preflight disk-steady warning: $(grep disk <<<"$out" | tr '\n' ' ')"
  out=$(run phases/10-selftest.sh -c "$DCFG" apply --report-only 2>&1 || true)
  grep -qE 'WARN +85-disk: projected steady state' <<<"$out" && ok "self-test warns (85-disk)" || bad "no 85-disk steady-state warning"
  run systemctl stop vh-diskcheck.timer
  t0=$(vmnow); dapply "extra_mounts = [\"$DMNT\", \"$IMNT\", \"$FMNT\"]"; dcheck
  seen "$t0" "defcon: cleared disk-steady-state" && ok "K = 1 again: disk-steady-state cleared" || bad "disk-steady-state not cleared"
  t0=$(vmnow); n=$(dlog); dcheck
  run fallocate -l 400M "$FMNT/fast"; run sync; dcheck
  logged "$n" "CRIT run=[0-9]+ target=$FMNT metric=projected" && ok "fast fill (400 MB in seconds, 20% used): CRIT metric=projected" || bad "fast fill: no projected CRIT"
  seen "$t0" "disk-projected.*$FMNT|runbook.md#disk-projected" && ok "fast fill: DEFCON 2 disk-projected paged" || bad "no disk-projected page"
  run rm -f "$FMNT/fast"; run sync; dcheck
  seen "$t0" "defcon: cleared disk-projected $FMNT" && ok "fast fill removed: disk-projected cleared" || bad "disk-projected not cleared"

  # -- f. the digest's disk section
  local dj; dj=$(mktemp)
  lm cat "$OUTD/disk.json" > "$dj"
  out=$(python3 -I - "$dj" <<'PY'
import importlib.machinery, importlib.util, json, sys, time
ld = importlib.machinery.SourceFileLoader("vhd", "components/digest/vh-digest")
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("vhd", ld)); ld.exec_module(m)
d = json.load(open(sys.argv[1]))
print("\n".join(m.disk_lines(d)))
d["checked_at"] = time.time() - 3 * 3600
print("\n".join(m.disk_lines(d)))
PY
)
  grep -q 'fill: ' <<<"$out" && grep -q 'snaps ' <<<"$out" && grep -q 'inodes ' <<<"$out" && grep -q '^  roles ' <<<"$out" &&
    ok "digest: the disk section from logmon's disk.json (fill, snaps, inodes, roles)" || bad "digest disk section: $(head -n 3 <<<"$out" | tr '\n' ' ')"
  grep -q '^\*\*disk: STALE (last check 3.0 h ago' <<<"$out" && ok "digest: disk.json 3 h old -> STALE" || bad "digest: no STALE for an old disk.json"
  rm -f "$dj"

  # cleanup: the lab config again, loop mounts gone, the timer back
  run sh -c 'umount /mnt/vh-disk-test /mnt/vh-disk-inodes /mnt/vh-disk-fast; rm -f /root/t050-*.img /root/t050-mark lab/t050-disk.toml' || true
  run phases/13-disk.sh -c "$CFG" apply > /dev/null 2>&1 || true
  expect 55 "case 3"
}

case1() {
  hr "1. persistent tail positions"
  mark
  local t0 t1 a=vhtaila$$ b=vhtailb$$ c=vhtailc$$ d=vhtaild$$ e=vhtaile$$ off
  off=$(lm sh -c 'sleep 3; cat /var/lib/defcon/offsets.json 2>/dev/null' || true)
  if grep -q "$RDIR/$HOSTNAME_/" <<<"$off"; then ok "offsets.json is written, with the host's logs"; else bad "no offsets.json (or no host log in it): '${off:0:120}'"; fi
  t0=$(vmnow)
  uline "$a"
  seen "$t0" "user-added.*$a|$a.*user-added" && ok "control: a line while running is alerted (user-added $a)" || bad "control: $a not alerted"
  lm systemctl stop defcon
  uline "$b"
  landed "$b" && ok "while defcon is stopped, $b reached logmon's file" || bad "$b never reached logmon"
  sleep 1
  t1=$(vmnow)
  lm systemctl start defcon
  seen "$t1" "user-added.*$b|$b.*user-added" && ok "after the start: the line logged while stopped is alerted ($b)" || bad "the line logged while stopped was skipped ($b)"
  seen "$t1" "defcon: resuming [0-9]+ log" && ok "defcon resumed from offsets.json" || bad "no 'resuming' line"
  sleep 4
  journal "$t1" | grep -q -- "$a" && bad "$a (handled before the stop) was alerted again" || ok "lines handled before the stop aren't alerted again ($a)"

  # rotation while stopped: the rest of the old file, then the new one
  lm systemctl stop defcon
  uline "$c"
  landed "$c" && ok "while stopped: $c in the old file" || bad "$c never reached logmon"
  lm sh -c "cd $RDIR/$HOSTNAME_ && mv useradd.log useradd.log.1 && /usr/lib/rsyslog/rsyslog-rotate"
  uline "$d"
  landed "$d" && ok "after the rotation: $d in the new file" || bad "$d never reached the new file"
  sleep 1
  t1=$(vmnow)
  lm systemctl start defcon
  seen "$t1" "user-added.*$c|$c.*user-added" && ok "rotated while stopped: the rest of the old file is read ($c)" || bad "the old file's rest was skipped ($c)"
  seen "$t1" "user-added.*$d|$d.*user-added" && ok "... and the new file from its start ($d)" || bad "the new file was skipped ($d)"

  # a restart right after a page (inside the 1 s save throttle): SIGTERM saves, no second page
  t0=$(vmnow)
  uline "$e"
  seen "$t0" "user-added.*$e|$e.*user-added" || true
  lm systemctl restart defcon
  t1=$(vmnow)
  seen "$t0" "defcon: stopping: positions saved" && ok "SIGTERM: 'stopping: positions saved'" || bad "no 'positions saved' on the stop"
  sleep 4
  [[ $(journal "$t0" | grep -cE "rule .user-added. .* key .$HOSTNAME_:$e.") -eq 1 ]] && ok "restarted right after the page: $e paged once, not again" || bad "$e paged $(journal "$t0" | grep -cE "rule .user-added. .* key .$HOSTNAME_:$e.") times"
  expect 12 "case 1"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3)
for c in "${CASES[@]}"; do [[ $c =~ ^[123]$ ]] || { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }; done
for CASE in "${CASES[@]}"; do
  setup || break
  case_begin
  "case$CASE"
  case_end
done
hr "summary"
finish "test-defcon-050: all passed (${CASES[*]})"
