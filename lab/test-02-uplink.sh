#!/usr/bin/env bash
# test-02-uplink.sh: the 02-uplink lab cases, each starting from snapshot 01-base.
#
# usage: lab/test-02-uplink.sh [CASE...]      CASE = 1, 2, 3 or 4 (default: all four)
#   1  normal run: apply; a confirm in the same SSH connection is refused; confirm from a
#      second login; the secondaries answer ping from crash; the primary is unchanged;
#      /etc/network/interfaces is the rendered one; still there after the confirm
#      timeout; after a reboot the secondaries come back from the file and SSH works
#   2  idempotent second run: apply + confirm, then lab/idempotency-check.sh 02-uplink
#   3  rollback: apply, never confirmed: the secondaries go away on their own after
#      [firewall].confirm_timeout_s; primary and /etc/network/interfaces untouched
#   4  guard: a config whose primary stanza differs from what's running (another
#      gateway) is refused before anything changes
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP ADMIN TIMEOUT GW < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["firewall"].get("confirm_timeout_s", 120), c["uplink"]["gateway"])')
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")
PREFIX=${IP%.*}
SECS=("$PREFIX.219" "$PREFIX.220" "$PREFIX.221" "$PREFIX.222")
FAILED=()

hr() { printf '\n======== %s\n' "$*"; }
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("$CASE: $*"); }
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 01-base 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
}
addrs() { run bash -c 'ip -o -4 addr show dev enp0s3 | awk "{f=\"primary\"; for(i=5;i<=NF;i++) if(\$i==\"secondary\") f=\"secondary\"; print \$4, f}" | tr "\n" " "'; }
pings() { local a n=0; for a in "${SECS[@]}"; do ping -c1 -W2 "$a" >/dev/null 2>&1 && n=$((n + 1)); done; echo "$n"; }
wait_ssh() {
  local i
  for ((i = 0; i < 180; i += 5)); do timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && return 0; sleep 5; done
  return 1
}

case1() {
  hr "case 1: normal run, confirmed from a second login, survives a reboot"
  fresh
  local out rc
  out=$(run bash -c "phases/02-uplink.sh -c $CFG apply && phases/02-uplink.sh -c $CFG confirm" 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -ne 0 ]] && grep -q "this is the SSH connection that applied" <<<"$out" &&
    ok "confirm in the applying SSH connection was refused" || bad "same-connection confirm not refused (rc=$rc)"
  out=$(run phases/02-uplink.sh -c "$CFG" confirm 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -eq 0 ]] && grep -q "changed    confirmed" <<<"$out" && ok "confirmed from a second login" ||
    bad "confirm from a second login failed (rc=$rc)"
  out=$(addrs); echo "    live: $out"
  grep -q "$IP/29 primary" <<<"$out" && ok "primary $IP unchanged" || bad "primary changed"
  [[ $(grep -o secondary <<<"$out" | wc -l) -eq 4 ]] && ok "4 secondaries live" || bad "secondaries missing"
  [[ $(pings) -eq 4 ]] && ok "crash pings .219-.222" || bad "not every secondary answers ping"
  out=$(run bash -c 'python3 -I -B lib/render.py lab/lab.toml /tmp/r >/dev/null && cmp /tmp/r/host/etc/network/interfaces /etc/network/interfaces && echo "file: = rendered"; rm -rf /tmp/r; echo "timer: $(systemctl is-active vanityhost-uplink-rollback.timer)"' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "file: = rendered" <<<"$out" && ok "/etc/network/interfaces = rendered" || bad "/etc/network/interfaces not the rendered one"
  grep -q "timer: inactive" <<<"$out" && ok "rollback timer gone" || bad "rollback timer still there"
  echo "    waiting $((TIMEOUT + 15))s, past the confirm timeout ..."
  sleep $((TIMEOUT + 15))
  [[ $(pings) -eq 4 ]] && ok "after $((TIMEOUT + 15))s: secondaries still live (no rollback)" || bad "secondaries gone after the confirm"
  echo "    rebooting the VM ..."
  run systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  if wait_ssh; then ok "SSH back after the reboot"; else bad "no SSH after the reboot"; return; fi
  out=$(addrs); echo "    live after reboot: $out"
  grep -q "$IP/29 primary" <<<"$out" && [[ $(grep -o secondary <<<"$out" | wc -l) -eq 4 ]] &&
    ok "after the reboot: primary + 4 secondaries, from /etc/network/interfaces" || bad "addresses wrong after the reboot"
  [[ $(pings) -eq 4 ]] && ok "crash pings .219-.222 after the reboot" || bad "secondaries don't answer after the reboot"
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  run phases/02-uplink.sh -c "$CFG" apply | indent
  run phases/02-uplink.sh -c "$CFG" confirm | indent
  if "$HERE/idempotency-check.sh" 02-uplink | indent; then ok "second run changed nothing"; else bad "second run changed something"; fi
}

case3() {
  hr "case 3: rollback: applied, never confirmed"
  fresh
  local before t0 out back=""
  before=$(run sha256sum /etc/network/interfaces | cut -d' ' -f1)
  t0=$(date +%s)
  run phases/02-uplink.sh -c "$CFG" apply | indent
  [[ $(pings) -eq 4 ]] && ok "secondaries live after apply" || bad "secondaries not live after apply"
  while [[ $(( $(date +%s) - t0 )) -lt $((TIMEOUT + 90)) ]]; do
    sleep 10
    out=$(addrs 2>&1) || true
    printf '    +%3ss  %s\n' "$(( $(date +%s) - t0 ))" "$out"
    if ! grep -q secondary <<<"$out"; then back=$(( $(date +%s) - t0 )); break; fi
  done
  [[ -n $back ]] && ok "secondaries removed on their own (seen from crash at +${back}s)" || { bad "secondaries never removed"; return; }
  grep -q "$IP/29 primary" <<<"$out" && ok "primary $IP untouched" || bad "primary changed"
  local armed done_ el
  read -r armed done_ < <(run bash -c '
    a=$(journalctl -o short-monotonic --no-pager -u vanityhost-uplink-rollback.timer -g "^Started" | tail -n1 | sed -E "s/^\[ *([0-9]+)\..*/\1/")
    d=$(journalctl -o short-monotonic --no-pager -t vanityhost-uplink | tail -n1 | sed -E "s/^\[ *([0-9]+)\..*/\1/")
    echo "$a $d"')
  el=$(( done_ - armed ))
  [[ $el -ge $TIMEOUT && $el -le $((TIMEOUT + 15)) ]] &&
    ok "VM journal (monotonic): rollback done ${el}s after the timer was armed (timeout ${TIMEOUT}s)" ||
    bad "VM journal: rollback ${el}s after arming"
  [[ $(run sha256sum /etc/network/interfaces | cut -d' ' -f1) == "$before" ]] &&
    ok "/etc/network/interfaces untouched (still the installer's)" || bad "/etc/network/interfaces changed"
  out=$(run bash -c 'ls /var/lib/vanityhost/uplink; grep -c "^02-uplink" /var/lib/vanityhost/state || true' 2>&1) || true
  grep -q rolled-back.env <<<"$out" && ok "pending marked rolled back" || bad "no rolled-back marker"
}

case4() {
  hr "case 4: guard: primary stanza that isn't what's running"
  fresh
  sed "s|^gateway     = \"$GW\"|gateway     = \"$PREFIX.221\"|" "$CFG" | "${SSH[@]}" 'cat > ~/vanityhost/lab/wronggw.toml'
  run bash -c 'grep -E "^gateway +=" lab/wronggw.toml' | indent
  local out rc
  out=$(run phases/02-uplink.sh -c lab/wronggw.toml apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -ne 0 ]] && grep -q "refusing" <<<"$out" && ok "refused (rc=$rc)" || bad "not refused"
  out=$(addrs); echo "    live: $out"
  ! grep -q secondary <<<"$out" && ok "nothing changed on enp0s3" || bad "addresses changed"
  out=$(run bash -c 'systemctl is-active vanityhost-uplink-rollback.timer; ls /var/lib/vanityhost/uplink 2>/dev/null | tr "\n" " "' 2>&1) || true
  grep -q "^inactive" <<<"$out" && ok "no timer armed" || bad "a timer was armed"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; 4) case4 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
