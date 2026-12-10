#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 10-selftest: does the installed host do what the earlier phases promised?
#
# usage: phases/10-selftest.sh [-c CONFIG] [apply [--report-only]|redteam|coverage|status]     (as root)
#
# apply (default): the passive checks in tests/passive, safe on any host, production
#   included: they read state and trigger only harmless activity (a heartbeat, a refused
#   vh-view request).
#     10-firewall    the three vanityhost tables, policy drop, the isolation and egress
#                    rules the 2026-11-29 findings depend on, no flush ruleset
#     20-access      sshd (no passwords, no root, AllowUsers), WireGuard (port, peers, no
#                    key in the config), the viewer user (no password, no groups, sudo for
#                    exactly the viewers, keys forced to vh-view, vh-view refusing)
#     30-containers  every role running, bridges (NAT, no IPv6), honey on the honeynet, the
#                    canary at its address, incus-user masked
#     40-logging     logmon listening, srchost.json, a fresh heartbeat from every sender
#                    reaching logmon, log caps and no LLMNR in every container
#     50-defcon      the pinned binary, its config accepted, a level, a fresh heartbeat
#     60-services    www (https, headers, Caddy 2.6), ns (the installed zone's serial), OpenCanary
#                    on the canary and honey, znc
#     70-fingerprint a generated config gives nothing away inside the containers
#     80-backup      (after 11-backup) the export: timer, fresh, matching its manifest
#     82-updates     (after 12-updates) the update timer, a check in 36 h, apt timers masked
#                    in every container, the security-only drop-ins; pending updates reported
#     85-disk        (after 13-disk) the disk check: timer, fresh, / and the pool covered,
#                    nothing at its critical threshold; a steady-state WARNING
#   Records the phase only when nothing FAILed. Results: /run/vanityhost-selftest.txt.
#   --report-only: the same checks, nothing written (no state line, no results file): a
#   health check for a running host, production included. The checks themselves still log a
#   heartbeat from every host and one refused vh-view request (auth log), and refresh
#   defcon's heartbeat file, as the timers would.
# coverage (LAB ONLY, run by lab/test-coverage.sh): tests/coverage, the real-event coverage
#   harness for docs/security-review.md §1; refuses unless defcon runs --dry-run and
#   VH_COVERAGE_LAB=1. Results: /run/vanityhost-coverage.tsv.
# redteam: the active tests in tests/active (the 2026-11-29 red-team round): honeypot
#   egress, a new account, a forged log line, lateral movement, a canary hit, a stale DNS
#   secondary. THEY RAISE REAL ALERTS (a canary hit is DEFCON 1): refused unless defcon runs
#   with --dry-run ([defcon].dry_run, the lab) or VH_SELFTEST_PAGES_OK=1 is set.
# status: the last results.
#
# Exit: 0 every check passed · 1 a check failed or refused · 2 usage or config error.

PHASE=10-selftest
PHASE_WINDOW=0   # looks only: its real-event writes must page as file-changed (lib.sh)
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# --report-only (with apply): run the passive checks, record nothing (no state line, no
# results file): a health check for a running host, production included
REPORT_ONLY=0
ARGS=()
for a in "$@"; do
  if [[ $a == --report-only ]]; then REPORT_ONLY=1; else ARGS+=("$a"); fi
done
phase_init "${ARGS[@]}"
[[ $REPORT_ONLY -eq 0 || $ACTION == apply ]] || { echo "$PHASE: --report-only goes with apply" >&2; exit 2; }

TESTS=$ROOT/tests
OUT=/run/vanityhost-selftest.txt
[[ $REPORT_ONLY -eq 0 ]] || OUT=$WORK/selftest.txt   # removed on exit

run_set() { # DIR: every test in it, results to $OUT and stdout
  local dir=$1 t rc=0 n_pass n_fail n_skip
  [[ -d $dir ]] || fail "no tests in $dir"
  # the tests read the config (VH_*), the render and the config path from the environment
  local v
  for v in $(compgen -v VH_); do export "${v?}"; done
  export RENDER CONFIG
  : > "$OUT"
  local tests=("$dir"/*.sh) one n_lines trc
  # no test at all, a test that printed no result, or one that failed without saying so,
  # is a FAIL: a self-test never passes by running nothing
  [[ -e ${tests[0]} ]] || { echo "FAIL  $PHASE: no tests in $dir" | tee -a "$OUT"; return 1; }
  one=$WORK/one-test.txt
  for t in "${tests[@]}"; do
    bash "$t" > "$one" 2>&1 && trc=0 || trc=$?
    n_lines=$(grep -cE '^(PASS|FAIL|SKIP)  ' "$one" || true)
    if [[ $n_lines -eq 0 ]]; then
      echo "FAIL  $(basename "$t" .sh): printed no result (exit $trc)" >> "$one"; trc=1
    elif [[ $trc -ne 0 ]] && ! grep -q '^FAIL' "$one"; then
      echo "FAIL  $(basename "$t" .sh): exit $trc without a FAIL line" >> "$one"
    fi
    tee -a "$OUT" < "$one" | sed "s/^/$PHASE  /"
    [[ $trc -eq 0 ]] || rc=1
  done
  n_pass=$(grep -c '^PASS' "$OUT" || true); n_fail=$(grep -c '^FAIL' "$OUT" || true); n_skip=$(grep -c '^SKIP' "$OUT" || true)
  if [[ $REPORT_ONLY -eq 1 ]]; then say "$n_pass passed, $n_fail failed, $n_skip skipped"
  else say "$n_pass passed, $n_fail failed, $n_skip skipped (results: $OUT)"; fi
  return $rc
}

do_apply() {
  if run_set "$TESTS/passive"; then
    if [[ $REPORT_ONLY -eq 1 ]]; then say "report only: healthy; nothing recorded"; else phase_done; fi
  else
    if [[ $REPORT_ONLY -eq 1 ]]; then fail "self-test failed (report only: nothing recorded): see the FAIL lines above and docs/troubleshooting.md#selftest"; fi
    fail "self-test failed: see the FAIL lines above and docs/troubleshooting.md#selftest"
  fi
}

do_redteam() {
  local dry
  dry=$(incus exec "$VH_CT_LOGMON" -- systemctl show -p ExecStart --value defcon 2>/dev/null || true)
  if [[ $dry != *--dry-run* && ${VH_SELFTEST_PAGES_OK:-0} != 1 ]]; then
    fail "redteam raises real alerts (a canary hit is DEFCON 1) and defcon is not in --dry-run: set VH_SELFTEST_PAGES_OK=1 to run it anyway, and expect pages"
  fi
  run_set "$TESTS/active" || fail "red-team test failed: see the FAIL lines above"
  say "red-team round passed"
}

do_coverage() {
  # LAB ONLY: tests/coverage creates and deletes users, adds keys, stops defcon for a minute
  local dry
  dry=$(incus exec "$VH_CT_LOGMON" -- systemctl show -p ExecStart --value defcon 2>/dev/null || true)
  [[ $dry == *--dry-run* && ${VH_COVERAGE_LAB:-0} == 1 ]] ||
    fail "coverage is lab-only: it changes accounts, keys and services (defcon must run with --dry-run and VH_COVERAGE_LAB=1 must be set; lab/test-coverage.sh does both)"
  export VH_COVERAGE_OUT=/run/vanityhost-coverage.tsv
  VH_COVERAGE_CONFIG=$(realpath -- "$CONFIG"); export VH_COVERAGE_CONFIG   # 14-planned re-applies 14-integrity
  OUT=/run/vanityhost-coverage.txt   # not the self-test's results
  run_set "$TESTS/coverage" || fail "coverage: see the FAIL lines above (results: $VH_COVERAGE_OUT)"
  say "coverage: results in $VH_COVERAGE_OUT"
}

do_status() {
  if [[ -f $OUT ]]; then
    say "last results ($(stat -c %y "$OUT" | cut -d. -f1)):"
    grep -E '^(FAIL|SKIP)' "$OUT" | sed "s/^/$PHASE  /"
    say "$(grep -c '^PASS' "$OUT" || true) passed, $(grep -c '^FAIL' "$OUT" || true) failed"
  else
    say "no results since the last boot"
  fi
}

case $ACTION in
  apply) do_apply ;;
  redteam) do_redteam ;;
  coverage) do_coverage ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, redteam, coverage, status)" >&2; exit 2 ;;
esac
