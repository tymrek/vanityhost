# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# tests/lib.sh: sourced by every test in tests/passive and tests/active. Run by
# phases/10-selftest.sh as root on the host, with the config exported as VH_* and the
# render in $RENDER. A test prints one line per check and exits 1 if any check failed:
#   PASS  <area>: <what>
#   FAIL  <area>: <what>   (see docs/troubleshooting.md#selftest)
#   SKIP  <area>: <what>   (a role that isn't enabled, a check that can't run here)
#
# A test that ran no check, or fewer than it expects, FAILs; it never passes:
#   - done_ FAILs a test that printed no PASS/FAIL/SKIP line at all;
#   - `mark` before a loop and `expect N WHAT` after it FAIL unless exactly N checks ran
#     in between (N must be > 0: a loop over an empty list is a FAIL, not a pass);
#   - a test that stops early (set -u, an unexpected exit) or never reaches done_ FAILs;
#   - a check that passes on the absence of something ("no giveaway word", "can't
#     reach") must first prove the command that looked ran: `runs ROLE` (the container
#     answers), or a sentinel the command prints at the end.
set -uo pipefail
AREA=$(basename "$0" .sh)
FAILED=0
N_RES=0
MARK=0
DONE=0
ok() { printf 'PASS  %s: %s\n' "$AREA" "$*"; N_RES=$((N_RES + 1)); }
bad() { printf 'FAIL  %s: %s\n' "$AREA" "$*"; FAILED=1; N_RES=$((N_RES + 1)); }
skip() { printf 'SKIP  %s: %s\n' "$AREA" "$*"; N_RES=$((N_RES + 1)); }
check() { # MESSAGE CMD...: PASS if CMD succeeds
  local m=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$m"; else bad "$m"; fi
}
mark() { MARK=$N_RES; }
expect() { # N WHAT: exactly N checks since `mark`, and N > 0
  local got=$((N_RES - MARK))
  if [[ $1 -le 0 ]]; then bad "$2: expected no check at all (an empty list): that is a FAIL, not a pass"
  elif [[ $got -ne $1 ]]; then bad "$2: $got check(s) ran, expected $1"; fi
}
on() { [[ " $VH_ROLES " == *" $1 "* ]]; }
ctname() { local v="VH_CT_${1^^}"; echo "${!v:-$1}"; }   # role -> its container name (roles.<r>.name)
ct() { local c; c=$(ctname "$1"); shift; incus exec "$c" -- "$@"; }   # ct ROLE CMD...
runs() { ct "$1" true >/dev/null 2>&1; }                # the container answers a command
containers() { echo "$VH_ROLES"; }                      # every enabled role is a container
senders() { local r; for r in $VH_ROLES; do [[ $r == logmon ]] || echo "$r"; done; }   # forward to logmon
done_() {
  [[ $N_RES -gt 0 ]] || bad "no check ran"
  DONE=1
  exit "$FAILED"
}
_lib_exit() {
  local rc=$?
  [[ $DONE -eq 1 ]] && return
  if [[ $rc -ne 0 ]]; then printf 'FAIL  %s: the test stopped early (exit %s) after %s check(s)\n' "$AREA" "$rc" "$N_RES"
  else printf 'FAIL  %s: the test ended without done_ after %s check(s)\n' "$AREA" "$N_RES"; fi
  exit 1
}
trap _lib_exit EXIT
