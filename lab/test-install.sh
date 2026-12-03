#!/usr/bin/env bash
# test-install.sh: install.sh's refusals, from snapshot 01-base (the happy path is
# lab/test-m1-acceptance.sh).
#
# usage: lab/test-install.sh [CASE...]      CASE = 1 or 2 (default: both)
#   1  a config with a FAIL row (the required canary disabled): install.sh stops before
#      anything runs; the state file is unchanged
#   2  confirm only on proof: 02-uplink is applied and install.sh stops (exit 3); the session
#      that applied is then closed; the next run (a new session) must NOT confirm ("the SSH
#      session that applied it is gone"), and the rollback timer restores the previous
#      addresses by itself
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.
# shellcheck disable=SC2015  # "A && ok || bad" (ok always succeeds)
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
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 01-base 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
}
secondaries() { run bash -c 'ip -o -4 addr show dev enp0s3 | grep -c secondary || true'; }

case1() {
  hr "case 1: a config with a FAIL row stops install.sh before anything runs"
  fresh
  local before out rc
  before=$(run sha256sum /var/lib/vanityhost/state)
  python3 -I - "$CFG" <<'PY' | "${SSH[@]}" 'cat > ~/vanityhost/lab/badconfig.toml'
import re, sys
s = open(sys.argv[1]).read()
print(re.sub(r"(\[roles\.canary\][^\n]*\nenabled\s*=\s*)true", r"\1false", s, count=1), end="")
PY
  out=$(run ./install.sh -c lab/badconfig.toml 2>&1) && rc=0 || rc=$?
  grep -E '^install\.sh: |^FAIL' <<<"$out" | indent
  [[ $rc -eq 1 ]] && grep -q 'roles.canary must be enabled' <<<"$out" && grep -q 'nothing was run' <<<"$out" &&
    ok "refused before anything ran (rc=$rc), naming roles.canary" || bad "not refused (rc=$rc)"
  [[ $(run sha256sum /var/lib/vanityhost/state) == "$before" ]] && ok "state file unchanged" || bad "state file changed"
}

case2() {
  hr "case 2: the applying session is gone: no confirm, the rollback fires"
  fresh
  local out rc t0 n
  out=$(run ./install.sh -c "$CFG" --from 02 2>&1) && rc=0 || rc=$?   # this session ends with the command
  grep -E '^install\.sh: ' <<<"$out" | indent
  [[ $rc -eq 3 ]] && ok "02-uplink applied, install.sh stopped for a confirm (exit 3)" || { bad "expected exit 3, got $rc"; return; }
  t0=$(date +%s)
  [[ $(secondaries) -gt 0 ]] && ok "the secondaries are up, pending" || bad "no secondaries after the apply"
  out=$(run ./install.sh -c "$CFG" --from 02 2>&1) && rc=0 || rc=$?
  grep -E '^install\.sh: ' <<<"$out" | indent
  [[ $rc -eq 1 ]] && grep -q 'the SSH session that applied it is gone' <<<"$out" && grep -q 'NOT confirming' <<<"$out" &&
    ok "a new session with the applying one closed: not confirmed (rc=$rc)" || bad "it confirmed or failed otherwise (rc=$rc)"
  echo "    waiting for the rollback (${TIMEOUT}s after the apply) ..."
  while [[ $(( $(date +%s) - t0 )) -lt $((TIMEOUT + 60)) ]]; do
    n=$(secondaries 2>/dev/null || echo "?")
    [[ $n == 0 ]] && break
    sleep 10
  done
  [[ ${n:-?} == 0 ]] && ok "the rollback timer removed the secondaries by itself" || bad "secondaries still there ($n)"
  run test -f /var/lib/vanityhost/uplink/rolled-back.env && ok "02-uplink marked rolled back" || bad "no rolled-back marker"
  run grep -q '^02-uplink' /var/lib/vanityhost/state && bad "02-uplink recorded" || ok "02-uplink not recorded"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
