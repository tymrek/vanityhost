# shellcheck shell=bash
# tests/lib.sh: sourced by every test in tests/passive and tests/active. Run by
# phases/10-selftest.sh as root on the host, with the config exported as VH_* and the
# render in $RENDER. A test prints one line per check and exits 1 if any check failed:
#   PASS  <area>: <what>
#   FAIL  <area>: <what>   (see docs/troubleshooting.md#selftest)
#   SKIP  <area>: <what>   (a role that isn't enabled, a check that can't run here)
set -uo pipefail
AREA=$(basename "$0" .sh)
FAILED=0
ok() { printf 'PASS  %s: %s\n' "$AREA" "$*"; }
bad() { printf 'FAIL  %s: %s\n' "$AREA" "$*"; FAILED=1; }
skip() { printf 'SKIP  %s: %s\n' "$AREA" "$*"; }
check() { # MESSAGE CMD...: PASS if CMD succeeds
  local m=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$m"; else bad "$m"; fi
}
on() { [[ " $VH_ROLES " == *" $1 "* ]]; }
ctname() { local v="VH_CT_${1^^}"; echo "${!v:-$1}"; }   # role -> its container name (roles.<r>.name)
ct() { local c; c=$(ctname "$1"); shift; incus exec "$c" -- "$@"; }   # ct ROLE CMD...
containers() { echo "$VH_ROLES"; }                      # every enabled role is a container
senders() { local r; for r in $VH_ROLES; do [[ $r == logmon ]] || echo "$r"; done; }   # forward to logmon
done_() { exit "$FAILED"; }
