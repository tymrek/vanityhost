#!/usr/bin/env bash
# test-06-logmon.sh: the 06-logmon lab cases, each starting from snapshot 05-incus.
#
# usage: lab/test-06-logmon.sh [CASE...]      CASE = 1, 2, 3 or 4 (default: all four)
#   1  normal run + receiver behaviour: apply; container logmon at its backnet address;
#      rsyslog listening there; files and remote_dir modes. Then raw syslog lines over TCP
#      (each one claims to come from host "www" in its header); the listener has no
#      address= (every address; the container has only eth0 and lo):
#        - from the host (backnet .218)  -> remote/<hostname>/vhtest.log, never www/
#        - from a throwaway backnet container at an address not in srchost.json
#                                        -> remote/unknown/vhtest.log
#        - from a throwaway honeynet container at [roles.honey].honeynet_ip:
#            program opencanary          -> remote/honey/opencanary.log
#            program sshd (forged)       -> remote/honey/untrusted.log, tagged honey-untrusted
#      Log files root:adm 0640.
#   2  idempotent second run: lab/idempotency-check.sh 06-logmon (nothing restarted in
#      logmon either: rsyslog's and journald's InvocationID unchanged)
#   3  reboot: logmon comes back (boot.autostart) and receives again
#   4  the same reboot with the rsyslog network-online drop-in removed first: the listener
#      has no address=, so it comes up even when rsyslog starts before eth0's address
#      (each of the two fixes holds on its own)
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP HOSTNAME LOGMON PORT RDIR HONEY_IP IMAGE < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["hostname"], c["roles"]["logmon"]["backnet_ip"],
      c["logging"]["port"], c["logging"]["remote_dir"], c["roles"]["honey"]["honeynet_ip"], c["incus"]["image"])')
FAILED=()

hr() { printf '\n======== %s\n' "$*"; }
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("$CASE: $*"); }
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 05-incus 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
}
wait_ssh() {
  local i
  for ((i = 0; i < 180; i += 5)); do timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && return 0; sleep 5; done
  return 1
}
# a raw RFC 3164 line whose header claims host "www"; $1 = program, $2 = text
line() { printf '<38>Dec  1 12:00:00 www %s[1]: %s\n' "$1" "$2"; }
send_host() { run bash -c "printf '%s' '$(line "$1" "$2")' > /dev/tcp/$LOGMON/$PORT"; }
send_ct() { run incus exec "$1" -- bash -c "printf '%s' '$(line "$2" "$3")' > /dev/tcp/$LOGMON/$PORT"; }
grep_remote() { run incus exec logmon -- sh -c "grep -l -- '$1' $RDIR/*/*.log 2>/dev/null | tr '\n' ' '" 2>/dev/null || true; }

case1() {
  hr "case 1: normal run, then the receiver's behaviour"
  fresh
  local out rc
  out=$(run phases/06-logmon.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -eq 0 ]] && ok "apply succeeded" || { bad "apply failed (rc=$rc)"; return; }
  out=$(run bash -c "
    echo \"state: \$(incus list logmon -f csv -c s4)\"
    echo \"listen: \$(incus exec logmon -- ss -Hltn 'sport = :$PORT' | awk '{print \$4}' | tr '\n' ' ')\"
    echo \"ifaces: \$(incus exec logmon -- ls /sys/class/net | sort | tr '\n' ' ')\"
    echo \"rdir: \$(incus exec logmon -- stat -c '%U %G %a' $RDIR)\"
    echo \"recv: \$(incus exec logmon -- stat -c '%U %G %a' /etc/rsyslog.d/10-receive.conf)\"
    echo \"journal cap: \$(incus exec logmon -- sh -c 'grep -h SystemMaxUse /etc/systemd/journald.conf.d/*.conf')\"" 2>&1)
  printf '%s\n' "$out" | indent
  grep -q "^state: RUNNING,$LOGMON (eth0)" <<<"$out" && ok "logmon running at $LOGMON" || bad "logmon state/address wrong"
  grep -Eq "^listen: (0\.0\.0\.0|\*):$PORT( |$)" <<<"$out" && ok "rsyslog listens on port $PORT, every address (no address=)" || bad "listener wrong"
  grep -q "^ifaces: eth0 lo $" <<<"$out" && ok "the container's interfaces are eth0 and lo only" || bad "unexpected interfaces in logmon"
  grep -q "^rdir: root adm 750" <<<"$out" && ok "$RDIR root:adm 0750" || bad "$RDIR perms wrong"
  grep -q "^recv: root root 644" <<<"$out" && ok "10-receive.conf root:root 0644" || bad "10-receive.conf perms wrong"

  local tag="vh$RANDOM$RANDOM"
  send_host vhtest "$tag-host"
  run incus launch "$IMAGE" vh-unknown >/dev/null 2>&1 || true
  run incus init "$IMAGE" vh-honey >/dev/null 2>&1 || true
  run incus config device override vh-honey eth0 network=honeynet "ipv4.address=$HONEY_IP" >/dev/null 2>&1 || true
  run incus start vh-honey >/dev/null 2>&1 || true
  run bash -c 'for c in vh-unknown vh-honey; do for i in $(seq 60); do incus exec $c -- ip -4 route 2>/dev/null | grep -q ^default && break; sleep 1; done; done'
  send_ct vh-unknown vhtest "$tag-unknown" || bad "unknown container could not send"
  send_ct vh-honey opencanary "$tag-canary" || bad "honey container could not send"
  send_ct vh-honey sshd "$tag-forged" || true
  sleep 3
  out=$(grep_remote "$tag-host"); echo "    host line in: $out"
  [[ $out == "$RDIR/$HOSTNAME/vhtest.log " ]] && ok "host's line filed under $HOSTNAME/ (source address), not www/" || bad "host's line misfiled: $out"
  out=$(grep_remote "$tag-unknown"); echo "    unknown line in: $out"
  [[ $out == "$RDIR/unknown/vhtest.log " ]] && ok "unlisted sender filed under unknown/" || bad "unlisted sender misfiled: $out"
  out=$(grep_remote "$tag-canary"); echo "    opencanary line in: $out"
  [[ $out == "$RDIR/honey/opencanary.log " ]] && ok "honeypot's opencanary line under honey/opencanary.log" || bad "opencanary line misfiled: $out"
  out=$(grep_remote "$tag-forged"); echo "    forged sshd line in: $out"
  [[ $out == "$RDIR/honey/untrusted.log " ]] && ok "honeypot's forged sshd line quarantined in honey/untrusted.log" || bad "forged line not quarantined: $out"
  out=$(run incus exec logmon -- sh -c "grep -h -- '$tag-forged' $RDIR/honey/untrusted.log" 2>/dev/null || true)
  echo "    $out"
  grep -q " honey honey-untrusted: \[sshd\] " <<<"$out" && ok "quarantined as program honey-untrusted, original program kept in the text" ||
    bad "quarantine line format wrong"
  out=$(run incus exec logmon -- sh -c "stat -c '%U %G %a %n' $RDIR/*/*.log | sort -u -k1,3 | awk '{print \$1, \$2, \$3}' | sort -u | tr '\n' ' '" 2>/dev/null || true)
  [[ $out == "root adm 640 " ]] && ok "every received file root:adm 0640" || bad "received file modes: $out"
  run incus delete -f vh-unknown vh-honey >/dev/null 2>&1 || true
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  run phases/06-logmon.sh -c "$CFG" apply | tail -n 1 | indent
  local before after
  before=$(run incus exec logmon -- systemctl show -p InvocationID --value rsyslog systemd-journald logrotate.timer)
  if "$HERE/idempotency-check.sh" 06-logmon | indent; then ok "second run changed nothing on the host"; else bad "second run changed something"; fi
  after=$(run incus exec logmon -- systemctl show -p InvocationID --value rsyslog systemd-journald logrotate.timer)
  [[ $before == "$after" ]] && ok "logmon: rsyslog, journald, logrotate.timer not restarted" || bad "a unit in logmon was restarted"
}

case3() { reboot_case "case 3: reboot: logmon comes back and receives" keep; }
case4() { reboot_case "case 4: reboot without the network-online drop-in: the address-less listener alone suffices" drop; }

reboot_case() { # TITLE keep|drop
  hr "$1"
  fresh
  run phases/06-logmon.sh -c "$CFG" apply | tail -n 1 | indent
  if [[ $2 == drop ]]; then
    run incus exec logmon -- sh -c 'rm /etc/systemd/system/rsyslog.service.d/vanityhost.conf && systemctl daemon-reload' &&
      ok "drop-in removed in logmon (this case only)" || bad "could not remove the drop-in"
  fi
  echo "    rebooting the VM ..."
  run systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  if wait_ssh; then ok "SSH back after the reboot"; else bad "no SSH after the reboot"; return; fi
  local i out tag="vh$RANDOM$RANDOM"
  for ((i = 0; i < 30; i++)); do
    run incus exec logmon -- ss -Hltn "sport = :$PORT" 2>/dev/null | grep -q . && break
    sleep 2
  done
  send_host vhtest "$tag-boot" || true
  sleep 3
  out=$(grep_remote "$tag-boot"); echo "    line in: $out"
  [[ $out == "$RDIR/$HOSTNAME/vhtest.log " ]] && ok "logmon back after the reboot and receiving" || bad "logmon not receiving after the reboot"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; 4) case4 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
