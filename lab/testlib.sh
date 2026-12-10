# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# lab/testlib.sh: sourced by the lab tests (after their own run/indent). The rule: a test
# that ran no check, or fewer than it expects, FAILs; a swallowed error is a FAIL; nothing
# passes by not looking.
#
#   ok MSG / bad MSG       one check (bad records "CASE: MSG" in FAILED)
#   mark; …; expect N WHAT exactly N checks since mark, and N > 0
#   case_begin / case_end  around each case: a case that ran no check FAILs
#   remote_absent OK BAD CMD...
#                          a check that passes on absence ("not recorded", "no file"): runs
#                          CMD in the VM and reads CMD's own exit status, printed by the VM:
#                          1 = absent (PASS), 0 = present (FAIL); anything else, or no status
#                          at all (ssh or sudo failed), is "couldn't check" (FAIL)
#   nonempty WHAT VALUE    FAIL (and return 1) when a captured output a negative check is
#                          about to read is empty: an empty output proves nothing
#   finish MSG             the summary; FAILs a run with no check at all
#   An exit before finish (set -e on an unhandled failure) prints a FAIL line saying so and
#   the failures so far. A test with its own EXIT trap calls testlib_exit at its end.
FAILED=()
FINISHED=0
testlib_exit() {
  local rc=$?
  [[ $FINISHED -eq 1 ]] && return
  printf 'FAIL  %s: the test stopped early (exit %s) after %s check(s)\n' "${CASE:+case $CASE}" "$rc" "$N_CHECKS"
  [[ ${#FAILED[@]} -eq 0 ]] || printf 'FAILED: %s\n' "${FAILED[@]}"
  exit 1
}
trap testlib_exit EXIT
N_CHECKS=0
MARK=0
CASE_MARK=0
ok() { printf 'PASS  %s\n' "$*"; N_CHECKS=$((N_CHECKS + 1)); }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("${CASE:+$CASE: }$*"); N_CHECKS=$((N_CHECKS + 1)); }
hr() { printf '\n======== %s\n' "$*"; }
mark() { MARK=$N_CHECKS; }
expect() { # N WHAT
  local got=$((N_CHECKS - MARK))
  if [[ $1 -le 0 ]]; then bad "$2: nothing to check (an empty list is a FAIL, not a pass)"
  elif [[ $got -ne $1 ]]; then bad "$2: $got check(s) ran, expected $1"; fi
}
case_begin() { CASE_MARK=$N_CHECKS; }
case_end() { [[ $N_CHECKS -gt $CASE_MARK ]] || bad "case ${CASE:-?} ran no check"; }
remote_absent() { # OK-MSG BAD-MSG CMD...
  local okm=$1 badm=$2 out rc; shift 2
  out=$(run sh -c '"$@" >/dev/null 2>&1; echo "VH-RC=$?"' sh "$@" 2>/dev/null) || true
  rc=$(sed -n 's/^VH-RC=//p' <<<"$out" | tail -n 1)
  case $rc in
    1) ok "$okm" ;;
    0) bad "$badm" ;;
    *) bad "$okm: couldn't check (${rc:+exit $rc}${rc:-no answer from the VM})" ;;
  esac
}
nonempty() { # WHAT VALUE
  [[ -n $2 ]] && return 0
  bad "$1: empty (the command that should have produced it failed?)"
  return 1
}
finish() { # MSG
  [[ $N_CHECKS -gt 0 ]] || bad "no check ran"
  FINISHED=1
  if [[ ${#FAILED[@]} -eq 0 ]]; then echo "$1 ($N_CHECKS checks)"; exit 0; fi
  printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
}
