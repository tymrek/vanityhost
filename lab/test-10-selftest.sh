#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-10-selftest.sh: the 10-selftest lab cases, each starting from snapshot 09-viewers.
#
# usage: lab/test-10-selftest.sh [CASE...]      CASE = 1 to 6 (default: all)
#   1  apply: every passive check passes (tests/passive) and the phase is recorded
#   2  exposure scan from crash (through lab/route-guard.sh): on every public address only
#      the expected TCP ports answer — host: 22 (break-glass, crash is [admin].home_ip in
#      the lab); www: 80, 443; honey: its enabled services; ns: 53 (crash is a configured
#      secondary in the lab); the WireGuard endpoint: none. ~45 common ports per address.
#   3  redteam (defcon in --dry-run): every red-team case passes (tests/active)
#   4  idempotent second run: lab/idempotency-check.sh 10-selftest
#   5  a broken host is caught: with the bridge isolate table deleted, apply fails, names
#      it, and doesn't record the phase
#   6  apply --report-only: every check passes, and nothing is written (no state line, no
#      results file, no file newer than a marker under /etc, /var/lib/vanityhost, /usr/local);
#      refused with redteam
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r HOST_IP WWW NS HONEY WG HONEY_PORTS < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb")); r = c["roles"]
ports = ",".join(str(s["port"]) for s in sorted(c["honey"]["services"].values(), key=lambda s: s["port"]) if s.get("enabled"))
print(c["uplink"]["host_ip"], r["www"]["public_ip"], r["ns"]["public_ip"], r["honey"]["public_ip"],
      c["wireguard"]["endpoint_ip"], ports)')

# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 09-viewers 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-secrets.sh" >/dev/null   # an older snapshot may lack the digest's pull key, which 08 needs
  # the currently pinned defcon (a snapshot may hold an earlier build): 08 is idempotent
  "$HERE/lab-defcon.sh" >/dev/null
  "${LAB[@]}" run phases/08-defcon.sh -c lab/lab.toml apply >/dev/null
}

case1() {
  hr "case 1: apply: every passive check passes"
  fresh
  local out rc
  out=$(run phases/10-selftest.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -vE '  PASS  ' | indent
  local np; np=$(grep -c '  PASS  ' <<<"$out" || true)
  [[ $rc -eq 0 && $np -gt 0 ]] && ! grep -q '  FAIL  ' <<<"$out" && ok "all passive checks passed ($np)" || bad "a passive check failed, or none ran (rc=$rc, $np passed)"
  run grep -q '^10-selftest' /var/lib/vanityhost/state && ok "phase recorded" || bad "phase not recorded"
}

case2() {
  hr "case 2: exposure scan from crash"
  fresh
  local ports="21 22 23 25 53 80 110 111 135 139 143 389 443 445 465 514 587 631 993 995 1433 1521 2049 2222 2375 3000 3306 3389 4444 5000 5355 5432 5900 6379 6443 6697 8000 8080 8443 8888 9000 9090 9200 10250 11211 27017"
  local a
  for a in "$HOST_IP" "$WWW" "$NS" "$HONEY" "$WG"; do "$HERE/route-guard.sh" "$a" >/dev/null || { bad "route guard refused $a"; return; }; done
  scan() { # ADDR -> open ports, sorted
    local p
    for p in $ports; do echo "$1 $p"; done |
      xargs -P 32 -n 2 sh -c 'if nc -z -w 2 "$0" "$1" 2>/dev/null; then echo "$1"; fi; exit 0' | sort -n | tr '\n' ' '
  }
  open_ports() { # ADDR WANT
    local got
    got=$(scan "$1")
    [[ $got == "$2" ]] && ok "$1: open = ${2:-nothing}" || bad "$1: open = '${got}', expected '${2}'"
  }
  open_ports "$HOST_IP" "22 "
  open_ports "$WWW" "80 443 "
  local hp
  hp=$(tr ',' '\n' <<<"$HONEY_PORTS" | grep -xF -f <(tr ' ' '\n' <<<"$ports") | sort -n | tr '\n' ' ')
  [[ -n $hp ]] || bad "no honeypot ports to expect (HONEY_PORTS empty?)"
  open_ports "$HONEY" "$hp"
  expect "$NS" "53 "
  if [[ $WG != "$HOST_IP" && $WG != "$WWW" && $WG != "$NS" && $WG != "$HONEY" ]]; then expect "$WG" ""; fi
}

case3() {
  hr "case 3: redteam (defcon in --dry-run)"
  fresh
  local out rc
  out=$(run phases/10-selftest.sh -c "$CFG" redteam 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -E '  (PASS|FAIL|SKIP)  ' | sed 's/^10-selftest  //' | indent
  [[ $rc -eq 0 ]] && grep -q 'red-team round passed' <<<"$out" && ok "every red-team case passed" || bad "a red-team case failed (rc=$rc)"
}

case4() {
  hr "case 4: idempotent second run"
  fresh
  run phases/10-selftest.sh -c "$CFG" apply 2>&1 | tail -n 1 | indent
  if "$HERE/idempotency-check.sh" 10-selftest | indent; then ok "second run changed nothing"; else bad "second run changed something"; fi
}

case5() {
  hr "case 5: a broken host is caught"
  fresh
  run nft delete table bridge isolate
  local out rc
  out=$(run phases/10-selftest.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  grep -E '  FAIL  ' <<<"$out" | indent
  [[ $rc -ne 0 ]] && grep -q 'FAIL  10-firewall: table bridge isolate missing' <<<"$out" && ok "apply failed and named the missing isolate table" || bad "the broken firewall wasn't caught (rc=$rc)"
  remote_absent "phase not recorded" "phase recorded although a check failed" grep -q '^10-selftest' /var/lib/vanityhost/state
}

case6() {
  hr "case 6: apply --report-only writes nothing"
  fresh
  run bash -c 'sleep 2; touch /run/vh-report-marker' >/dev/null
  local before out rc
  before=$(run sha256sum /var/lib/vanityhost/state)
  out=$(run phases/10-selftest.sh -c "$CFG" apply --report-only 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -vE '  PASS  ' | indent
  [[ $rc -eq 0 ]] && grep -q 'report only: healthy; nothing recorded' <<<"$out" && ok "report-only: all passive checks pass" || bad "report-only failed (rc=$rc)"
  [[ $(run sha256sum /var/lib/vanityhost/state) == "$before" ]] && ok "state file unchanged (10-selftest not recorded)" || bad "state file changed"
  remote_absent "no results file" "a results file was written" test -e /run/vanityhost-selftest.txt
  out=$(run bash -c 'test -e /run/vh-report-marker && find /etc /var/lib/vanityhost /usr/local -xdev -newer /run/vh-report-marker -print 2>/dev/null; echo VH-END=$?')
  if [[ $(tail -n 1 <<<"$out") != VH-END=0 ]]; then bad "couldn't look for changed files (no marker, or find failed)"
  elif [[ $(wc -l <<<"$out") -eq 1 ]]; then ok "no file under /etc, /var/lib/vanityhost or /usr/local changed"
  else bad "files changed: $(sed '$d' <<<"$out" | tr '\n' ' ')"; fi
  out=$(run phases/10-selftest.sh -c "$CFG" redteam --report-only 2>&1) && rc=0 || rc=$?
  [[ $rc -eq 2 ]] && grep -q -- '--report-only goes with apply' <<<"$out" && ok "--report-only is refused with redteam" || bad "--report-only with redteam: rc=$rc"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4 5 6)
for CASE in "${CASES[@]}"; do
  case_begin
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; 4) case4 ;; 5) case5 ;; 6) case6 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
  case_end
done
hr "summary"
finish "all cases passed: ${CASES[*]}"
