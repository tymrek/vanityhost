#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-digest.sh: the digest's pull access (08-defcon step 6) and vh-digest end to end, from
# snapshot 10-selftest (a full install of lab/lab.toml, 04-wireguard confirmed).
#
# usage: lab/test-digest.sh
#   1  08-defcon apply with [defcon].pull_authorized_keys_file (lab-secrets.sh places
#      lab/vbox/build/pull_ed25519.pub): user, keys file root-owned and forced to
#      `rrsync -ro`, the sshd drop-in, ssh active
#   2  from crash over WireGuard: vh-digest pulls the spool (heartbeat at least) and writes a
#      digest with provider "none" (the template; nothing leaves crash)
#   3  the pull user can't do anything else: a command, an upload, root with the same key,
#      a TCP forward, and a backnet container (www) can't reach logmon:22
#   4  idempotent: a second 08-defcon run changes nothing
#
# Needs: crash's wg-lab up for lab/lab.toml (sudo <checkout>/lab/wg-lab.sh up)
# and the defcon binary (lab/lab-defcon.sh). The digest runs on crash from
# components/digest, with a throwaway config and spool under lab/vbox/build/digest/.
# Exit: 0 passed · 1 failed · 3 the tunnel isn't up for lab.toml.

# shellcheck disable=SC2015  # "A && ok || bad" (ok always succeeds)
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
python3 -I lab/mkconfig.py >/dev/null
read -r LOGMON PU OUT WGNET < <(python3 -I -c '
import ipaddress, tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["roles"]["logmon"]["backnet_ip"], c["defcon"].get("pull_user", "spool"), c["defcon"]["out_dir"],
      ipaddress.ip_interface(c["wireguard"]["address"]).network)')
B=$HERE/vbox/build
D=$B/digest
KEY=$B/pull_ed25519
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
pssh() { ssh -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
  -o UserKnownHostsFile="$D/known_hosts" -o StrictHostKeyChecking=yes "$@"; }

if [[ $(ip -4 route show "$WGNET" | grep -c 'dev wg-lab') -eq 0 ]]; then
  echo "crash's lab tunnel isn't set up for lab.toml ($WGNET). Run, then re-run this test:"
  echo "    sudo $ROOT/lab/wg-lab.sh up"
  exit 3
fi

hr "1. 08-defcon with pull access"
"${LAB[@]}" restore 10-selftest 2>&1 | grep -v '%' || true
"${LAB[@]}" push >/dev/null
"$HERE/lab-secrets.sh" | indent
"$HERE/lab-defcon.sh" >/dev/null
out=$(run phases/08-defcon.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
printf '%s\n' "$out" | grep -v '  unchanged  ' | indent
[[ $rc -eq 0 ]] && ok "08-defcon apply" || bad "08-defcon apply failed (rc $rc)"
st=$(run incus exec logmon -- sh -c "
  echo user: \$(id -nG $PU)
  echo ak: \$(stat -c '%U %G %a' /etc/ssh/authorized_keys/$PU) \$(grep -c '^restrict,command=\"/usr/bin/rrsync -ro $OUT\" ssh-ed25519 ' /etc/ssh/authorized_keys/$PU)
  echo sshd: \$(systemctl is-active ssh) \$(sshd -T 2>/dev/null | grep -E '^(allowusers|passwordauthentication|permitrootlogin|allowtcpforwarding) ' | tr '\n' ' ')" 2>&1) || true
printf '%s\n' "$st" | indent
grep -q "^user: defcon$" <<<"$st" && ok "$PU: group defcon only" || bad "$PU's groups"
grep -q "^ak: root root 644 1$" <<<"$st" && ok "authorized_keys/$PU root-owned 0644, the key forced to rrsync -ro $OUT" || bad "authorized_keys wrong"
# sshd -T prints in its own order: each setting is checked on its own
grep -q "^sshd: active " <<<"$st" && grep -q "allowusers $PU\b" <<<"$st" && grep -q "passwordauthentication no" <<<"$st" &&
  grep -q "permitrootlogin no" <<<"$st" && grep -q "allowtcpforwarding no" <<<"$st" &&
  ok "sshd active: AllowUsers $PU, no passwords, no root, no forwarding" || bad "sshd drop-in not in effect"

hr "2. vh-digest on crash pulls over WireGuard and writes the template digest"
rm -rf "$D"
install -d -m 0700 "$D"
run incus exec logmon -- systemctl start defcon-heartbeat.service >/dev/null 2>&1 || true
# after a snapshot restore the tunnel needs a handshake and sshd a moment: wait (≤ 60 s)
for _ in $(seq 30); do timeout 3 bash -c "</dev/tcp/$LOGMON/22" 2>/dev/null && break; sleep 2; done
ssh-keyscan -T 10 -t ed25519 "$LOGMON" 2>/dev/null > "$D/known_hosts" || true
[[ -s $D/known_hosts ]] && ok "logmon's sshd answers over WireGuard ($LOGMON:22)" || bad "no ssh host key from $LOGMON over WireGuard"
cat > "$D/config.toml" <<EOF
title = "lab digest"
remote = "$PU@$LOGMON:./"
ssh_key = "$KEY"
known_hosts = "$D/known_hosts"
local_dir = "$D/spool"
digest_dir = "$D/out"
EOF
today=$(date -u +%F)
dout=$(python3 -I components/digest/vh-digest --config "$D/config.toml" --date "$today" --dry-run 2>&1) && drc=0 || drc=$?
printf '%s\n' "$dout" | head -20 | indent
[[ -s $D/spool/heartbeat ]] && ok "the spool came over: heartbeat ($(find "$D/spool" -type f | wc -l) file(s))" || bad "nothing pulled"
if grep -q 'pull from logmon failed\|rsync failed' <<<"$dout"; then
  bad "vh-digest's pull failed, so its verdict on the summary proves nothing (rc $drc)"
elif [[ -f $D/spool/defcon-$today.jsonl ]]; then
  [[ $drc -eq 0 ]] && grep -q 'prose: template' <<<"$dout" && grep -q '^heartbeat: ' <<<"$dout" &&
    ok "digest written with the template prose (provider none) and the heartbeat line" || bad "vh-digest rc $drc"
else
  [[ $drc -eq 1 ]] && grep -q 'no summary file' <<<"$dout" && ok "no summary for $today yet (defcon writes it at the hour): vh-digest says so, exit 1" ||
    bad "vh-digest without a summary: rc $drc"
fi

hr "3. the pull user can do nothing else"
# every "refused" below is also what a dead tunnel looks like: first prove the same key, on
# the same path, still pulls (the positive control); no control, no negative checks
if ! rsync -e "ssh -i $KEY -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=$D/known_hosts" --list-only "$PU@$LOGMON:./" >/dev/null 2>&1; then
  bad "control: the pull key can't list the spool now, so the refusals below would prove nothing"
  finish "test-digest: all passed"
fi
ok "control: the pull key lists the spool over the tunnel"
o=$(pssh "$PU@$LOGMON" id 2>&1) && orc=0 || orc=$?
if grep -q 'uid=' <<<"$o"; then bad "a command ran: $o"
elif [[ $orc -ne 0 ]] && grep -q 'rrsync error: .*does not run rsync' <<<"$o"; then ok "a command is refused by rrsync (exit $orc)"
else bad "'id': not refused by rrsync (exit $orc): $(head -c 120 <<<"$o")"; fi
echo x > "$D/up.txt"
rsync -e "ssh -i $KEY -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=$D/known_hosts" "$D/up.txt" "$PU@$LOGMON:./" >/dev/null 2>&1 &&
  bad "an upload succeeded" || ok "an upload is refused (rrsync -ro)"
o=$(pssh "root@$LOGMON" true 2>&1) && bad "root logged in" ||
  { grep -q 'Permission denied' <<<"$o" && ok "root with the same key: refused (Permission denied)" || bad "root: failed oddly: $o"; }
pssh -W 127.0.0.1:514 "$PU@$LOGMON" </dev/null >/dev/null 2>&1 && bad "a TCP forward (-W) worked" || ok "a TCP forward (-W) is refused"
if ! run incus exec www -- true >/dev/null 2>&1; then bad "www doesn't answer a command: can't test the backnet"
elif run incus exec www -- timeout 4 bash -c "</dev/tcp/$LOGMON/514" >/dev/null 2>&1; then   # control: :514 is allowed
  run incus exec www -- timeout 4 bash -c "</dev/tcp/$LOGMON/22" >/dev/null 2>&1 &&
    bad "www reached logmon:22 over the backnet" || ok "the backnet can't reach logmon:22 (bridge isolation; :514 open)"
else bad "control: www can't reach logmon:514 either, so :22 blocked proves nothing"; fi

hr "4. idempotent"
out=$(run phases/08-defcon.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
n=$(grep -c '  changed  ' <<<"$out" || true)
[[ $rc -eq 0 && $n -eq 0 ]] && ok "second run: nothing changed" || { grep '  changed  ' <<<"$out" | indent; bad "second run: rc $rc, $n change(s)"; }

echo
finish "test-digest: all passed"
