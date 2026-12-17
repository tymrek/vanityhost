#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-backup.sh: the off-box backup end to end (docs/design/backup.md §8): 11-backup's
# export on the lab VM, vh-backup on crash pulling it over WireGuard, the alerts, restore.sh.
#
# usage: lab/test-backup.sh [CASE...]     CASE = 1…7, 9 (default: 1 2 3 4 5 6 9; 7 takes
#                                         ~45 min: ask for it by number, or "all")
#   1  export: 11-backup apply from snapshot 10-selftest; the manifest lists every part;
#      every secrets-*.age is age ciphertext with the YubiKey and both X25519 stanzas; on
#      crash secrets-host.age decrypts with the paper identity and with the second
#      identity to the VM's own WireGuard key; with another identity it doesn't
#   2  no key on the host: one search of the whole VM (containers and their snapshots
#      included) for an age secret key, a YubiKey identity and the puller's restic password,
#      with two planted markers that the same search must find (and nothing else)
#   3  the pull user can do nothing else (after the control: its key lists the outbox)
#   4  vh-backup on crash pulls into a repository: the snapshot's manifest is the VM's; a
#      tampered pull (test hook: one byte in the staging directory) fails, alerts, and
#      makes no snapshot
#   5  retention: 40 daily exports (restic --time) leave exactly restic's policy set
#   6  alerts: export failure -> defcon backup-export-failed (DEFCON 2); no pull ->
#      backup-overdue DEFCON 3, then 2; a pull clears it; an unwritable repository ->
#      the puller's backup-failed (webhook stub); defaced site -> backup-anomaly and the
#      snapshot stored anyway, tagged; the digest's backup line, and NONE when stale
#   7  restore end to end: new site content, the zone serial, a ZNC config change; export,
#      pull, `vh-backup restore --secrets`; VM to snapshot clean; restore.sh files ->
#      install.sh -> restore.sh apply; 10-selftest passes; site, zone serial, ZNC, defcon
#      summaries, WireGuard key, Caddy's CA as before; a second restore.sh changes nothing
#   9  the check: a corrupted pack file -> `restic check --read-data-subset=100%` fails ->
#      backup-failed
#   (8, the DEFCON 1 rebuild with a new WireGuard key, needs crash's wg-lab re-keyed with
#   sudo during the run: by hand, docs/sysop.md#restore.)
#
# Needs: crash's wg-lab up for lab/lab.toml (sudo <checkout>/lab/wg-lab.sh up), the defcon
# binary (lab/lab-defcon.sh), lab/vbox/build/tools/{age/,restic-0.19.1}. Work dir on crash:
# lab/vbox/build/backup-test (replaced every run; the lab identities stay in lab/vbox/build).
# Exit: 0 passed · 1 failed · 2 usage · 3 the tunnel isn't up.

# shellcheck disable=SC2015,SC2317  # "A && ok || bad"; the cases are called as "case$CASE"
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
CASES=("$@")
[[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4 5 6 9)
[[ ${CASES[0]} != all ]] || CASES=(1 2 3 4 5 6 7 9)
for c in "${CASES[@]}"; do [[ $c =~ ^[1-79]$ ]] || { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }; done
python3 -I lab/mkconfig.py >/dev/null
read -r VM_WG WGIF OUTBOX PU WEB LOGMON DOMAIN NSIP < <(python3 -I -c '
import ipaddress, tomllib; c = tomllib.load(open("lab/lab.toml", "rb")); b = c["backup"]
print(ipaddress.ip_interface(c["wireguard"]["address"]).ip, c["wireguard"].get("interface", "wg0"),
      b.get("outbox_dir", "/var/backups/vanityhost"), b.get("pull_user", "vhbackup"), c["site"]["web_root"],
      c["roles"]["logmon"]["backnet_ip"], c["site"]["domain"], c["roles"]["ns"]["backnet_ip"])')
B=$HERE/vbox/build
T=$B/backup-test
KEY=$B/backup_ed25519
IDP=$B/backup-paper.agekey
IDY=$B/backup-yubikey.agekey
AGE=$B/tools/age-deb/usr/bin/age
RESTIC=$B/tools/restic-0.19.1
VHB=$ROOT/components/backup/vh-backup
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
# shellcheck source=lab/installlib.sh
. "$HERE/installlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
sha() { sha256sum | cut -d' ' -f1; }
for f in "$KEY" "$IDP" "$IDY" "$AGE" "$RESTIC"; do [[ -e $f ]] || { echo "missing $f (lab/lab-secrets.sh, lab/vbox/build/tools)" >&2; exit 2; }; done
TUNNEL=0
for c in "${CASES[@]}"; do [[ $c == [125] ]] || TUNNEL=1; done   # 1, 2, 5 work without it
if [[ $TUNNEL -eq 1 && $(ip -4 route show "${VM_WG%.*}.0/24" | grep -c 'dev wg-lab') -eq 0 ]]; then
  echo "crash's lab tunnel isn't up for lab.toml. Run, then re-run this test:"
  echo "    sudo $ROOT/lab/wg-lab.sh up"
  exit 3
fi

rm -rf "$T"
install -d -m 0700 "$T"
(umask 077; openssl rand -hex 24 > "$T/pw")
# the webhook stub: every POST body appended to $T/posts, one per line
cat > "$T/stub.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        with open(sys.argv[2], "a") as f:
            f.write(body.replace("\n", " ") + "\n")
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
STUB_PORT=$((20000 + RANDOM % 20000))
: > "$T/posts"
python3 -I "$T/stub.py" "$STUB_PORT" "$T/posts" & STUB=$!
trap 'rc=$?; kill $STUB 2>/dev/null || true; (exit $rc); testlib_exit' EXIT
echo "http://127.0.0.1:$STUB_PORT/hook" > "$T/hook"
posts_since() { tail -n +"$(( $1 + 1 ))" "$T/posts"; }
nposts() { wc -l < "$T/posts"; }

# mkcfg NAME [REPO [EXTRA]]: a vh-backup config pulling from the VM (EXTRA: more key = value lines)
mkcfg() {
  { cat <<EOF
title = "lab"
remote = "$PU@$VM_WG:./"
ssh_key = "$KEY"
known_hosts = "$T/known_hosts"
repository = "$T/repo-${2:-$1}"
password_file = "$T/pw"
restic_binary = "$RESTIC"
age_binary = "$AGE"
staging_dir = "$T/staging-$1"
state_file = "$T/state/$1.json"
webhook_file = "$T/hook"
EOF
    [[ -z ${3:-} ]] || printf '%s\n' "$3"
    printf '[restic_sha256]\n%s = "%s"\n' "$(uname -m)" "$(sha < "$RESTIC")"
  } > "$T/$1.toml"
}
vhb() { local n=$1; shift; python3 -I "$VHB" --config "$T/$n.toml" "$@"; }
snaps() { RESTIC_REPOSITORY=$T/repo-$1 RESTIC_PASSWORD_FILE=$T/pw "$RESTIC" snapshots --json ${2:+--tag "$2"} 2>/dev/null |
  python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)))'; }
vm_manifest_sha() { run sha256sum "$OUTBOX/current/manifest.json" | cut -d' ' -f1; }
# the VM's export, fetched as admin (not the pull path): for the checks that aren't about it
fetch_export() { # DIR
  rm -rf "$1"; mkdir -p "$1"
  run tar -C "$OUTBOX/current" -cf - . | tar -C "$1" -xf -
}
defcon_alert() { # T0 PATTERN [TRIES]: a dry-run alert in defcon's journal since T0
  local i
  for ((i = 0; i < ${3:-30}; i++)); do
    run incus exec logmon -- sh -c "journalctl -u defcon --since @$1 -o cat --no-pager | grep -qE -- '$2'" 2>/dev/null && return 0
    sleep 2
  done
  return 1
}

SETUP=0
setup() {
  [[ $SETUP -eq 0 ]] || return 0
  SETUP=1
  hr "setup: snapshot 10-selftest, defcon (pinned), 11-backup"
  "${LAB[@]}" restore 10-selftest 2>&1 | grep -v '%' | tail -n 1 | indent
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-secrets.sh" | tail -n 1 | indent
  "$HERE/lab-defcon.sh" | sed 's/sha256 .*/sha256 ok)/' | indent
  run phases/08-defcon.sh -c "$CFG" apply 2>&1 | tail -n 1 | indent
  local out rc
  out=$(run phases/11-backup.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -E 'FAIL|recipients|first export|done' | indent
  [[ $rc -eq 0 ]] && grep -q 'first export: ' <<<"$out" && ok "11-backup apply: the first export ran" || bad "11-backup apply failed (rc $rc)"
  mkcfg main
  [[ $TUNNEL -eq 1 ]] || return 0
  for _ in $(seq 30); do timeout 3 bash -c "</dev/tcp/$VM_WG/22" 2>/dev/null && break; sleep 2; done
  ssh-keyscan -T 10 -t ed25519 "$VM_WG" 2>/dev/null > "$T/known_hosts" || true
  [[ -s $T/known_hosts ]] && ok "the host's sshd answers over WireGuard ($VM_WG:22)" || bad "no ssh host key from $VM_WG over WireGuard"
  vhb main init 2>&1 | indent
}

case1() {
  hr "1. export"
  local m parts p n
  mark
  m=$(run cat "$OUTBOX/current/manifest.json")
  parts=$(python3 -I -c 'import json,sys; print(",".join(json.loads(sys.stdin.read())["parts"]))' <<<"$m")
  [[ $parts == "config,defcon,dns,secrets-host,secrets-logmon,secrets-www,secrets-znc,site" ]] &&
    ok "the manifest lists every part: $parts" || bad "parts: '$parts'"
  fetch_export "$T/c1"
  n=0
  for p in host logmon www znc; do
    n=$((n + 1))
    if [[ $(head -c 21 "$T/c1/secrets-$p.age") == "age-encryption.org/v1" ]] &&
       [[ $(grep -ac -- '-> piv-p256 ' "$T/c1/secrets-$p.age") -eq 1 && $(grep -ac -- '-> X25519 ' "$T/c1/secrets-$p.age") -eq 2 ]]; then
      ok "secrets-$p.age: age ciphertext to the YubiKey and both X25519 recipients"
    else bad "secrets-$p.age: not age ciphertext to the three recipients"; fi
  done
  local want have id
  want=$(run cat /etc/wireguard/host.key | sha)
  for id in "$IDP" "$IDY"; do
    have=$("$AGE" -d -i "$id" "$T/c1/secrets-host.age" 2>/dev/null | tar -xOf - etc/wireguard/host.key 2>/dev/null | sha)
    [[ $have == "$want" ]] && ok "secrets-host.age decrypts with $(basename "$id") to the VM's WireGuard key" ||
      bad "secrets-host.age with $(basename "$id"): not the VM's key"
  done
  "$B/tools/age-deb/usr/bin/age-keygen" -o "$T/wrong.agekey" 2>/dev/null
  if "$AGE" -d -i "$T/wrong.agekey" "$T/c1/secrets-host.age" >/dev/null 2>"$T/wrong.err"; then bad "another identity decrypted it"
  else grep -q 'no identity matched' "$T/wrong.err" && ok "another identity: age refuses (no identity matched)" || bad "another identity: failed oddly: $(head -c 120 "$T/wrong.err")"; fi
  expect 8 "case 1"
}

case2() {
  hr "2. no key on the host"
  local fake mk out found
  # bech32 charset: what a real age secret key is made of
  fake="AGE-SECRET-KEY-1$(python3 -I -c 'import random; print("".join(random.choice("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L") for _ in range(58)))')"
  mk=$(openssl rand -hex 16)
  # needles and markers go over as files: a command line is logged (sudo, auth, logmon) and
  # would be found itself
  printf '%s\n%s\n' "$fake" "$mk" > "$T/vh-marker"
  { echo 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}'
    echo 'AGE-PLUGIN-YUBIKEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}'
    cat "$T/pw"; echo "$mk"; } > "$T/vh-needles"
  "$HERE/lab-put.sh" "$T/vh-marker" /var/tmp/vh-marker 0600
  "$HERE/lab-put.sh" "$T/vh-needles" /root/vh-needles 0600
  run incus file push /var/tmp/vh-marker www/root/vh-marker >/dev/null
  out=$(run sh -c 'grep -rlaE --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude=vh-needles -f /root/vh-needles / 2>/dev/null; echo VH-END' 2>&1) || true
  run sh -c 'rm -f /var/tmp/vh-marker /root/vh-needles; incus exec www -- rm -f /root/vh-marker'
  rm -f "$T/vh-marker" "$T/vh-needles"
  mark
  if ! grep -q '^VH-END$' <<<"$out"; then bad "the search didn't finish"; expect 3 "case 2"; return; fi
  found=$(grep -v '^VH-END$' <<<"$out" || true)
  printf '%s\n' "$found" | indent
  grep -qx /var/tmp/vh-marker <<<"$found" && ok "control: the search finds the marker on the host" || bad "control: the host marker wasn't found: the search proves nothing"
  grep -q '/containers/www/rootfs/root/vh-marker$' <<<"$found" && ok "control: ... and inside the www container" || bad "control: the container marker wasn't found"
  # a file a Debian package ships, verified unmodified (dpkg -V), holds no secret of this host:
  # age-keygen carries upstream's example key. Anything else found is a FAIL.
  local f pkg left=""
  while IFS= read -r f <&3; do
    [[ -n $f && $f != *vh-marker ]] || continue
    pkg=$(run dpkg -S "$f" </dev/null 2>/dev/null | cut -d: -f1 | head -n 1) || pkg=""
    if [[ -n $pkg ]] && run sh -c "dpkg -V '$pkg' | grep -qF ' $f' && exit 1 || exit 0" </dev/null; then
      echo "    $f: shipped unmodified by the Debian package $pkg (dpkg -V): upstream's constant, not a secret"
    else left+=" $f"; fi
  done 3<<<"$found"
  [[ -z $left ]] && ok "no age secret key, YubiKey identity or restic password anywhere on the VM" || bad "found on the VM:$left"
  expect 3 "case 2"
}

case3() {
  hr "3. the pull user can do nothing else"
  local ssh_o="-i $KEY -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=$T/known_hosts -o ConnectTimeout=10" o orc
  mark
  # shellcheck disable=SC2086
  if ! rsync -e "ssh $ssh_o" --list-only "$PU@$VM_WG:./" >/dev/null 2>&1; then
    bad "control: the pull key can't list the outbox now, so the refusals below would prove nothing"; expect 1 "case 3"; return
  fi
  ok "control: the pull key lists the outbox over the tunnel"
  # shellcheck disable=SC2086
  o=$(ssh $ssh_o "$PU@$VM_WG" id 2>&1) && orc=0 || orc=$?
  if grep -q 'uid=' <<<"$o"; then bad "a command ran: $o"
  elif [[ $orc -ne 0 ]] && grep -q 'rrsync error: .*does not run rsync' <<<"$o"; then ok "a command is refused by rrsync (exit $orc)"
  else bad "'id': not refused by rrsync (exit $orc): $(head -c 120 <<<"$o")"; fi
  echo x > "$T/up.txt"
  rsync -e "ssh $ssh_o" "$T/up.txt" "$PU@$VM_WG:./" >/dev/null 2>&1 && bad "an upload succeeded" || ok "an upload is refused (rrsync -ro)"
  # shellcheck disable=SC2086
  o=$(ssh $ssh_o "root@$VM_WG" true 2>&1) && bad "root logged in" ||
    { grep -q 'Permission denied' <<<"$o" && ok "root with the same key: refused (Permission denied)" || bad "root: failed oddly: $o"; }
  # shellcheck disable=SC2086
  ssh $ssh_o -W 127.0.0.1:22 "$PU@$VM_WG" </dev/null >/dev/null 2>&1 && bad "a TCP forward (-W) worked" || ok "a TCP forward (-W) is refused"
  if run incus exec www -- timeout 4 bash -c "</dev/tcp/$LOGMON/514" >/dev/null 2>&1; then   # control: www's network works
    run incus exec www -- timeout 4 bash -c "</dev/tcp/$VM_WG/22" >/dev/null 2>&1 &&
      bad "www reached the host's sshd at $VM_WG:22" || ok "the backnet can't reach the host's sshd ($VM_WG:22; logmon:514 open)"
  else bad "control: www can't reach logmon:514 either, so :22 blocked proves nothing"; fi
  expect 6 "case 3"
}

case4() {
  hr "4. vh-backup pulls into a repository; a tampered pull is refused"
  local out rc n0 p0 m1
  mark
  # the nightly case: an export replaces the previous one (mv -T --exchange; without -T
  # every export after the first failed, found 2026-12-03)
  m1=$(vm_manifest_sha)
  if [[ -z $m1 ]]; then bad "control: no current export to replace"
  elif out=$(run systemctl start vh-backup-export.service 2>&1) && [[ $(vm_manifest_sha) != "$m1" ]] &&
       out=$(run systemctl start vh-backup-export.service 2>&1); then
    ok "two more exports in a row: each replaces current (manifest changed)"
  else bad "an export after the first failed: $(run journalctl -u vh-backup-export.service -n 3 -o cat --no-pager | tr '\n' ' ' | tail -c 300)"; fi
  out=$(vhb main run 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -eq 0 && $(snaps main) -ge 1 ]] && ok "a pull over WireGuard and a snapshot ($(snaps main) in the repository)" || bad "the run failed (rc $rc)"
  local dumped
  dumped=$(RESTIC_REPOSITORY=$T/repo-main RESTIC_PASSWORD_FILE=$T/pw "$RESTIC" dump latest "$T/staging-main/manifest.json" 2>/dev/null | sha)
  [[ $dumped == "$(vm_manifest_sha)" ]] && ok "the snapshot's manifest.json is the VM's (sha256 equal)" || bad "the snapshot's manifest differs from the VM's"
  rm -rf "$T/r4"
  vhb main restore --to "$T/r4" >/dev/null 2>&1 && ok "the snapshot restores and matches its manifest (every sha256)" || bad "restore of the snapshot failed its manifest"
  n0=$(snaps main) p0=$(nposts)
  out=$(VH_BACKUP_TEST_HOOK=tamper vhb main run 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -E 'TEST HOOK|backup-failed' | cut -c1-160 | indent
  grep -q 'TEST HOOK' <<<"$out" || bad "the tamper hook didn't run: the refusal below would prove nothing"
  [[ $rc -eq 1 && $(snaps main) -eq $n0 ]] && ok "a tampered pull: exit 1, no new snapshot" || bad "tampered pull: rc $rc, snapshots $n0 -> $(snaps main)"
  posts_since "$p0" | grep -q 'backup-failed.*differs from the manifest' && ok "... and backup-failed posted (the manifest mismatch)" || bad "no backup-failed post for the tampered pull"
  expect 6 "case 4"
}

case5() {
  hr "5. retention: 40 daily exports"
  [[ -d $T/c1 ]] || fetch_export "$T/c1"
  rm -rf "$T/out5"; mkdir -p "$T/out5"
  cp -a "$T/c1" "$T/out5/current"
  mkcfg ret ret "stale_hours = 1000000000"
  sed -i "s|^remote = .*|remote = \"$T/out5\"|" "$T/ret.toml"
  vhb ret init >/dev/null 2>&1
  local d now times=() fails=0
  now=$(date +%s)
  for d in $(seq 40 -1 1); do
    python3 -I -c 'import json,sys; p=sys.argv[1]; m=json.load(open(p)); m["exported"]=int(sys.argv[2]); json.dump(m, open(p,"w"))' \
      "$T/out5/current/manifest.json" "$((now - d * 86400))"
    times+=("$((now - d * 86400))")
    vhb ret run >/dev/null 2>&1 || fails=$((fails + 1))
  done
  mark
  [[ $fails -eq 0 ]] && ok "40 runs, each with an export one day later" || bad "$fails of 40 runs failed"
  local want have
  # restic's policy (keep-daily 14, weekly 8, monthly 12), newest first, one counter per rule
  want=$(python3 -I - "${times[@]}" <<'PY'
import datetime as dt, sys
ts = sorted((int(t) for t in sys.argv[1:]), reverse=True)
rules = [(lambda d: d.strftime("%Y%m%d"), 14), (lambda d: "%d%02d" % d.isocalendar()[:2], 8), (lambda d: d.strftime("%Y%m"), 12)]
last, left, keep = [None] * 3, [r[1] for r in rules], []
for t in ts:
    d = dt.datetime.fromtimestamp(t, dt.timezone.utc)
    k = False
    for i, (b, _) in enumerate(rules):
        if left[i] > 0 and b(d) != last[i]:
            last[i], left[i], k = b(d), left[i] - 1, True
    if k:
        keep.append(d.strftime("%Y-%m-%d"))
# restic >= 0.17: a rule not used up keeps the oldest snapshot as well
if any(n > 0 for n in left):
    keep.append(dt.datetime.fromtimestamp(ts[-1], dt.timezone.utc).strftime("%Y-%m-%d"))
print(" ".join(sorted(set(keep))))
PY
)
  have=$(RESTIC_REPOSITORY=$T/repo-ret RESTIC_PASSWORD_FILE=$T/pw "$RESTIC" snapshots --json 2>/dev/null |
    python3 -I -c 'import json,sys; print(" ".join(sorted(s["time"][:10] for s in json.load(sys.stdin))))')
  echo "    kept: $have"
  [[ -n $want && $have == "$want" ]] && ok "forget kept exactly restic's policy set ($(wc -w <<<"$want") snapshots)" || bad "kept '$have', expected '$want'"
  expect 2 "case 5"
}

case6() {
  hr "6. alerts"
  local t0 m0 out rc p0
  mark
  # 6a: the export fails (the outbox immutable) -> backup-export-failed, DEFCON 2; the old export stays
  m0=$(vm_manifest_sha)
  t0=$(date +%s)
  run chattr +i "$OUTBOX"
  run systemctl start vh-backup-export.service >/dev/null 2>&1 && bad "the export succeeded on an immutable outbox" || ok "the export fails on an immutable outbox"
  run chattr -i "$OUTBOX"
  defcon_alert "$t0" 'backup-export-failed' && ok "defcon: backup-export-failed" || bad "no backup-export-failed from defcon"
  run incus exec logmon -- sh -c "journalctl -u defcon --since @$t0 -o cat --no-pager | grep -m1 backup-export-failed" | cut -c1-200 | indent
  run incus exec logmon -- sh -c "journalctl -u defcon --since @$t0 -o cat --no-pager | grep -q 'DEFCON 2 backup-export-failed'" &&
    ok "... at DEFCON 2" || bad "backup-export-failed isn't DEFCON 2"
  [[ $(vm_manifest_sha) == "$m0" ]] && ok "the previous export is still in place" || bad "the previous export changed"

  # 6b: no pull -> backup-overdue at 3, then at 2 (overdue 0.05 h = 3 min); a pull clears it
  run incus exec logmon -- sed -i 's/^backup_overdue_hours *=.*/backup_overdue_hours = 0.05/' /etc/defcon/defcon.toml
  run incus exec logmon -- systemctl restart defcon.service
  t0=$(date +%s)
  echo "    defcon restarted with backup_overdue_hours = 0.05: waiting up to 8 min"
  # DEFCON 3 isn't paged: it goes into the batch (a summary after batch_minutes, 15) and
  # defcon logs "now DEFCON 3" when the first event enters it. Nothing else is pending after
  # the restart, and it must come once the 3 minutes are up, not before
  local d3=""
  for _ in $(seq 120); do
    d3=$(run incus exec logmon -- sh -c "journalctl -u defcon --since @$t0 -o short-unix --no-pager | grep -m1 'defcon: now DEFCON 3' | cut -d. -f1" 2>/dev/null) || true
    [[ -n $d3 ]] && break
    sleep 2
  done
  if [[ -z $d3 ]]; then bad "no 'now DEFCON 3' (backup-overdue) within 4 min of the restart"
  elif (( d3 - t0 >= 170 )); then ok "backup-overdue at DEFCON 3: 'now DEFCON 3' $((d3 - t0)) s after the restart (overdue after 180 s)"
  else bad "'now DEFCON 3' only $((d3 - t0)) s after the restart: not the overdue timer"; fi
  defcon_alert "$t0" 'DEFCON 2 backup-overdue' 120 &&
    ok "... and at DEFCON 2 after 6 min" || bad "no backup-overdue DEFCON 2"
  t0=$(date +%s)
  vhb main run >/dev/null 2>&1 || true
  defcon_alert "$t0" 'backup pulls again' && ok "a completed pull clears it (defcon: backup pulls again)" || bad "the pull wasn't seen by defcon"
  run phases/08-defcon.sh -c "$CFG" apply >/dev/null 2>&1 && ok "08-defcon apply puts the configured overdue_hours back" || bad "08-defcon apply failed"

  # 6c: the repository unwritable -> the puller's backup-failed to the webhook
  p0=$(nposts)
  chmod -R a-w "$T/repo-main"
  out=$(vhb main run 2>&1) && rc=0 || rc=$?
  chmod -R u+w "$T/repo-main"
  [[ $rc -eq 1 ]] && posts_since "$p0" | grep -q '"content": "vh-backup lab: backup-failed: restic' &&
    ok "an unwritable repository: exit 1, backup-failed posted to the webhook" || bad "unwritable repository: rc $rc, posts: $(posts_since "$p0" | head -c 200)"

  # 6d: a defaced site -> backup-anomaly; the snapshot is stored anyway, tagged
  run incus exec www -- sh -c "for i in 0 1 2 3 4 5 6 7 8 9; do echo \"<p>page \$i of the lab site</p>\" > $WEB/p\$i.html; done"
  if ! out=$(run systemctl start vh-backup-export.service 2>&1); then
    bad "the export with 10 site pages failed: $(tail -c 300 <<<"$out")"
    run journalctl -u vh-backup-export.service -n 15 --no-pager -o cat | indent
  elif ! out=$(vhb main run 2>&1); then
    bad "the pull with 10 site pages failed:"; tail -n 15 <<<"$out" | indent
  fi
  run incus exec www -- sh -c "for i in 2 3 4 5 6 7 8 9; do echo 'hacked' > $WEB/p\$i.html; done"
  p0=$(nposts)
  local na
  na=$(snaps main anomaly)
  run systemctl start vh-backup-export.service >/dev/null 2>&1 || bad "the export of the defaced site failed"
  out=$(vhb main run 2>&1) && rc=0 || rc=$?
  posts_since "$p0" | grep -q 'backup-anomaly.*8 of 10 site files' && ok "8 of 10 pages replaced: backup-anomaly posted" ||
    bad "no backup-anomaly (rc $rc): $(posts_since "$p0" | head -c 200)"
  [[ $rc -eq 0 && $(snaps main anomaly) -eq $((na + 1)) ]] && ok "... and the snapshot stored anyway, tagged anomaly" || bad "anomaly snapshot: rc $rc, tagged $na -> $(snaps main anomaly)"

  # 6e: the digest's backup line
  local line
  line=$(python3 -I -c 'import runpy,sys; g=runpy.run_path(sys.argv[1], run_name="lib"); print(g["backup_line"]({"backup_state_file": sys.argv[2], "backup_stale_hours": float(sys.argv[3])}))' \
    components/digest/vh-digest "$T/state/main.json" 36)
  echo "    $line"
  [[ $line == "backup: last good "* ]] && ok "the digest shows the last good backup" || bad "digest line: $line"
  line=$(python3 -I -c 'import runpy,sys; g=runpy.run_path(sys.argv[1], run_name="lib"); print(g["backup_line"]({"backup_state_file": sys.argv[2], "backup_stale_hours": float(sys.argv[3])}))' \
    components/digest/vh-digest "$T/state/main.json" 0.0001)
  [[ $line == "**backup: NONE for "* ]] && ok "... and NONE, in bold, once it is older than backup_stale_hours" || bad "digest line when stale: $line"
  expect 13 "case 6"
}

case7() {
  hr "7. restore end to end (VM to snapshot clean, install.sh, restore.sh)"
  mark
  # the state to come back
  run incus exec www -- sh -c "mkdir -p $WEB/sub && for i in 0 1 2 3 4 5 6 7 8 9; do echo \"<p>restore test \$i</p>\" > $WEB/p\$i.html; done; echo nested > $WEB/sub/n.html; chmod 0640 $WEB/sub/n.html; ln -sfn p0.html $WEB/l0.html; ln -sfn ../p1.html $WEB/sub/up.html"
  run incus exec znc -- sh -c "systemctl stop znc && sed -i '1i // vh-test $(date +%s)' /var/lib/znc/configs/znc.conf && systemctl start znc"
  local site0 serial0 znc0 wgpub0 ca0 sums0
  site0=$(run incus exec www -- sh -c "cd $WEB && find . -printf '%P %U %G %m %y %l\n' | LC_ALL=C sort; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum" | sha)
  serial0=$(run dig +short @"$NSIP" "$DOMAIN" SOA | awk '{print $3}')
  znc0=$(run incus exec znc -- sha256sum /var/lib/znc/configs/znc.conf | cut -d' ' -f1)
  wgpub0=$(run wg show "$WGIF" public-key)
  ca0=$(run incus exec www -- sha256sum /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt | cut -d' ' -f1)
  sums0=$(run incus exec logmon -- sh -c "ls /var/spool/logmon/defcon | grep -c '^defcon-.*jsonl$'")
  run systemctl start vh-backup-export.service >/dev/null 2>&1 && vhb main run >/dev/null 2>&1 &&
    ok "export and pull of the state to restore (serial $serial0, $sums0 summary file(s))" || { bad "export + pull failed"; expect 1 "case 7"; return; }
  # 2026-12-16 (finding 4): the site's symlinks travel as site-links.tsv (vh-untar never makes
  # them on the host), and the export holds no symlink at all
  local links nl
  links=$(run cat "$OUTBOX/current/site-links.tsv" 2>/dev/null | LC_ALL=C sort)
  nl=$(run find "$OUTBOX/current" -type l 2>/dev/null | wc -l)
  [[ $links == $'l0.html\tp0.html\nsub/up.html\t../p1.html' && $nl -eq 0 ]] &&
    ok "site-links.tsv lists the 2 site symlinks with their targets; the export holds no symlink" ||
    bad "site-links.tsv: '${links//$'\t'/ -> }', symlinks in the export: $nl"
  rm -rf "$T/r7"
  vhb main restore --to "$T/r7" --secrets "$IDP" 2>&1 | indent
  [[ -f $T/r7/secrets/host/etc/wireguard/host.key ]] && ok "vh-backup restore --secrets (the paper identity): secrets decrypted" || bad "no decrypted secrets"
  tar -C "$T/r7" -cf "$T/r7.tar" .

  "${LAB[@]}" restore clean 2>&1 | grep -v '%' | tail -n 1 | indent
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-put.sh" "$T/r7.tar" /root/r7.tar 0600
  rm -f "$T/r7.tar"
  run sh -c 'rm -rf /root/restore && install -d -m 0700 /root/restore && tar -C /root/restore -xf /root/r7.tar && rm -f /root/r7.tar'
  # what isn't in a backup: the pinned binaries (defcon; age-plugin-yubikey for the YubiKey recipient)
  "$HERE/lab-defcon.sh" >/dev/null
  "$HERE/lab-put.sh" "$B/tools/age-plugin-yubikey-0.5.1" /usr/local/lib/vanityhost/age-plugin-yubikey-0.5.1 0755
  local out rc
  out=$(run phases/restore.sh -c "$CFG" files --from /root/restore 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -E 'FAIL|changed|file\(s\)' | indent
  [[ $rc -eq 0 ]] && ok "restore.sh files: the config files and host secrets back before install.sh" || bad "restore.sh files failed (rc $rc)"
  run cmp -s /etc/vanityhost/backup/config.toml "$CFG" && ok "the restored config copy is lab.toml" || bad "the restored config copy differs from lab.toml"

  install_until_done "$CFG" "$VM_WG" "$B/restore"
  [[ $INSTALL_RC -eq 0 ]] && ok "install.sh finished after $INSTALL_RUNS run(s) (04 confirmed over crash's unchanged tunnel)" ||
    { bad "install.sh didn't finish (last exit $INSTALL_RC)"; expect 99 "case 7"; return; }
  out=$(run phases/restore.sh -c "$CFG" apply --from /root/restore 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -E 'FAIL|changed|serves' | indent
  [[ $rc -eq 0 ]] && ok "restore.sh apply" || bad "restore.sh apply failed (rc $rc)"
  out=$(run phases/10-selftest.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | tail -n 2 | indent
  [[ $rc -eq 0 ]] && ok "10-selftest passes after the restore" || bad "10-selftest failed after the restore"
  [[ $(run incus exec www -- sh -c "cd $WEB && find . -printf '%P %U %G %m %y %l\n' | LC_ALL=C sort; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum" | sha) == "$site0" ]] &&
    ok "web_root: the same files, owners, modes and symlinks (with their targets)" || bad "web_root differs from the original"
  local s1; s1=$(run dig +short @"$NSIP" "$DOMAIN" SOA | awk '{print $3}')
  [[ -n $s1 && $s1 -gt $serial0 ]] && ok "the zone serves serial $s1 > the backup's $serial0" || bad "zone serial ${s1:-none} not above $serial0"
  [[ $(run incus exec znc -- sha256sum /var/lib/znc/configs/znc.conf | cut -d' ' -f1) == "$znc0" ]] && ok "ZNC's live config is the backup's" || bad "ZNC config differs"
  local sums1; sums1=$(run incus exec logmon -- sh -c "ls /var/spool/logmon/defcon | grep -c '^defcon-.*jsonl$'")
  [[ $sums1 -ge $sums0 ]] && ok "defcon's summaries are back ($sums1 file(s), the backup had $sums0)" || bad "defcon summaries: $sums1 < $sums0"
  [[ $(run wg show "$WGIF" public-key) == "$wgpub0" ]] && ok "the WireGuard public key is unchanged" || bad "the WireGuard key changed"
  [[ $(run incus exec www -- sha256sum /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt | cut -d' ' -f1) == "$ca0" ]] &&
    ok "Caddy's local CA is the backup's (no new CA, no new ACME account)" || bad "Caddy has a new CA"
  out=$(run phases/restore.sh -c "$CFG" apply --from /root/restore 2>&1) && rc=0 || rc=$?
  [[ $rc -eq 0 ]] && grep -q 'done: 0 changed' <<<"$out" && ok "a second restore.sh apply changes nothing" ||
    { grep '  changed  ' <<<"$out" | indent; bad "the second restore.sh changed something (rc $rc)"; }
  run rm -rf /root/restore
  rm -rf "$T/r7"
  expect 15 "case 7"
}

case9() {
  hr "9. the check finds a corrupted pack"
  local pack out rc p0
  mark
  pack=$(find "$T/repo-main/data" -type f | sort | head -n 1)
  nonempty "a pack file in the repository" "$pack" || { expect 1 "case 9"; return; }
  chmod u+w "$pack"
  printf '\xff\xff\xff\xff' | dd of="$pack" bs=1 seek=64 conv=notrunc status=none
  mkcfg chk main $'check_subset = "100%"\ncheck_every_days = 0'
  cp "$T/state/main.json" "$T/state/chk.json" 2>/dev/null || true
  cp "$T/state/main.manifest.json" "$T/state/chk.manifest.json" 2>/dev/null || true
  p0=$(nposts)
  out=$(vhb chk run 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | tail -n 2 | cut -c1-200 | indent
  [[ $rc -eq 1 ]] && posts_since "$p0" | grep -q 'backup-failed: restic check' && ok "restic check --read-data-subset=100% fails, backup-failed posted" ||
    bad "the corrupted pack wasn't reported (rc $rc)"
  python3 -I -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])).get("last_check_result") != "FAILED")' "$T/state/chk.json" &&
    ok "the state file records the failed check" || bad "the state file doesn't record the failed check"
  expect 2 "case 9"
}

for CASE in "${CASES[@]}"; do
  setup
  case_begin
  "case$CASE"
  case_end
done
echo
finish "test-backup: all passed"
