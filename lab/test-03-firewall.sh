#!/usr/bin/env bash
# test-03-firewall.sh: the 03-firewall lab cases, each starting from snapshot 02-uplink.
#
# usage: lab/test-03-firewall.sh [CASE...]      CASE = 1, 2 or 3 (default: all three)
#   1  normal run: apply; a confirm in the same SSH connection is refused; confirm from a
#      second login; checks the tables, /etc/nftables.conf, nftables.service (enabled,
#      active, no ExecStop), new SSH from crash works, 80/tcp is dropped, and the rules are
#      still there after the confirm timeout (the rollback timer is really cancelled)
#   2  idempotent second run: apply + confirm, then lab/idempotency-check.sh 03-firewall
#   3  deliberate lockout: a ruleset without crash's address (break-glass off), never
#      confirmed. New SSH connections must fail, then succeed on their own after
#      [firewall].confirm_timeout_s, with the tables rolled back.
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015  # "A && ok || bad": ok is a printf and always succeeds
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP ADMIN TIMEOUT < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["firewall"].get("confirm_timeout_s", 120))')
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")
FAILED=()

hr() { printf '\n======== %s\n' "$*"; }
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("$CASE: $*"); }
tcp() { timeout "${3:-3}" bash -c "</dev/tcp/$1/$2" 2>/dev/null; }
run() { "${LAB[@]}" run "$@"; }
fresh() {
  "${LAB[@]}" restore 02-uplink 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
}

case1() {
  hr "case 1: normal run, confirmed from a second login"
  fresh
  local out rc
  out=$(run bash -c "phases/03-firewall.sh -c $CFG apply && phases/03-firewall.sh -c $CFG confirm" 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  if [[ $rc -ne 0 ]] && grep -q "this is the SSH connection that applied" <<<"$out"; then
    ok "confirm in the applying SSH connection was refused"
  else
    bad "confirm in the applying SSH connection was not refused (rc=$rc)"
  fi
  out=$(run phases/03-firewall.sh -c "$CFG" confirm 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  [[ $rc -eq 0 ]] && grep -q "changed    confirmed" <<<"$out" && ok "confirmed from a second login" ||
    bad "confirm from a second login failed (rc=$rc)"
  out=$(run bash -c 'echo "tables: $(nft list tables | tr "\n" " ")"
    echo "timer: $(systemctl is-active vanityhost-fw-rollback.timer)"
    echo "nftables.service: $(systemctl is-enabled nftables) $(systemctl is-active nftables), ExecStop=[$(systemctl show -p ExecStop --value nftables)]"
    echo "/etc/nftables.conf: $(nft -c -f /etc/nftables.conf && echo loads) $(grep -cE "^[^#]*flush ruleset" /etc/nftables.conf) flush"' 2>&1)
  printf '%s\n' "$out" | sed 's/^/    /'
  grep -q "table inet edge" <<<"$out" && grep -q "table ip edge_nat" <<<"$out" && grep -q "table bridge isolate" <<<"$out" &&
    ok "all three tables live" || bad "tables missing"
  grep -q "^timer: inactive" <<<"$out" && ok "rollback timer gone" || bad "rollback timer still there"
  grep -q "nftables.service: enabled active, ExecStop=\[\]" <<<"$out" && ok "nftables.service enabled, active, no ExecStop" ||
    bad "nftables.service state wrong"
  grep -q "loads 0 flush" <<<"$out" && ok "/etc/nftables.conf loads, no flush ruleset" || bad "/etc/nftables.conf wrong"
  tcp "$IP" 22 && ok "new SSH connection from crash (break-glass .217) accepted" || bad "new SSH connection refused"
  local s=$SECONDS
  if tcp "$IP" 80 4; then bad "80/tcp on the host answered"; else ok "80/tcp on the host dropped (no answer for $((SECONDS - s))s)"; fi
  echo "    waiting $((TIMEOUT + 15))s, past the confirm timeout ..."
  sleep $((TIMEOUT + 15))
  out=$(run bash -c 'nft list tables | tr "\n" " "' 2>&1) || true
  tcp "$IP" 22 && grep -q "inet edge" <<<"$out" &&
    ok "after $((TIMEOUT + 15))s: SSH still accepted, tables still live (no rollback)" || bad "something rolled back after the confirm"
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  run phases/03-firewall.sh -c "$CFG" apply | sed 's/^/    /'
  run phases/03-firewall.sh -c "$CFG" confirm | sed 's/^/    /'
  if "$HERE/idempotency-check.sh" 03-firewall | sed 's/^/    /'; then
    ok "second run changed nothing"
  else
    bad "second run changed something"
  fi
}

case3() {
  hr "case 3: deliberate lockout (no rule for .217), left unconfirmed"
  fresh
  sed 's/^home_ssh_fallback = true/home_ssh_fallback = false/' "$CFG" |
    "${SSH[@]}" 'cat > ~/vanityhost/lab/lockout.toml'
  run bash -c 'grep "^home_ssh_fallback" lab/lockout.toml' | sed 's/^/    lockout.toml: /'
  local t0 out first_ok="" fails=0 now
  t0=$(date +%s)
  out=$(run phases/03-firewall.sh -c lab/lockout.toml apply 2>&1) || true
  printf '%s\n' "$out" | sed 's/^/    /'
  grep -q "WARNING: new SSH connections from" <<<"$out" && ok "apply warned that this session's address won't be admitted" ||
    bad "no lockout warning"
  while :; do
    now=$(( $(date +%s) - t0 ))
    if tcp "$IP" 22; then first_ok=$now; break; fi
    fails=$((fails + 1))
    [[ $now -lt $((TIMEOUT + 90)) ]] || break
    [[ $((fails % 6)) -eq 1 ]] && printf '    +%3ss  new SSH connection: no answer\n' "$now"
    sleep 5
  done
  if [[ -z $first_ok ]]; then
    bad "SSH never came back within $((TIMEOUT + 90))s"
    return
  fi
  printf '    +%3ss  new SSH connection: accepted\n' "$first_ok"
  [[ $fails -ge 3 ]] && ok "locked out: $fails new connection attempts failed" || bad "only $fails failed attempts: was it a lockout?"
  if [[ $first_ok -ge $((TIMEOUT - 5)) && $first_ok -le $((TIMEOUT + 30)) ]]; then
    ok "access returned on its own at +${first_ok}s (timeout ${TIMEOUT}s, apply ~1-2s after t0)"
  else
    bad "access returned at +${first_ok}s, expected about ${TIMEOUT}s"
  fi
  out=$(run bash -c 'echo "tables: [$(nft list tables | tr "\n" " ")]"; ls /var/lib/vanityhost/firewall
    journalctl -t vanityhost-firewall -o cat --no-pager | tail -n 2
    echo "phase state: $(grep -c "^03-firewall" /var/lib/vanityhost/state || true) line(s); /etc/nftables.conf: $(grep -c "table inet edge" /etc/nftables.conf || true) edge table(s)"' 2>&1) || true
  printf '%s\n' "$out" | sed 's/^/    /'
  grep -q "^tables: \[\]" <<<"$out" && ok "tables rolled back to the previous state (none)" || bad "tables not rolled back"
  grep -q "rolled-back.env" <<<"$out" && ok "pending marked rolled back" || bad "no rolled-back marker"
  grep -q "previous tables restored" <<<"$out" && ok "rollback logged (auth.warning, tag vanityhost-firewall)" || bad "no rollback log line"
  grep -q "previous tables restored (see docs/runbook.md#rollback-firewall)" <<<"$out" && ok "the rollback line names its runbook entry" || bad "no runbook anchor in the rollback line"
  grep -q "phase state: 0 line(s); /etc/nftables.conf: 0 edge" <<<"$out" && ok "nothing written to /etc, phase not recorded" ||
    bad "unconfirmed apply left traces in /etc or the state file"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
