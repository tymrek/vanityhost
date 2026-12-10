#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# install.sh: install (or re-apply) a vanityhost host from one config, phase by phase.
#
# usage: sudo ./install.sh [-c CONFIG] [--from NN] [--only NN] [--no-preflight]
#   -c CONFIG       the host config (default ./config.toml)
#   --from NN       start at phase NN (e.g. --from 05)
#   --only NN       run only phase NN
#   --no-preflight  skip preflight.sh on a first install
#
# First it validates the config (lib/config.py check: no FAIL rows; a full render), before
# anything runs. Then, before the first phase of a fresh host (no 01-base in
# /var/lib/vanityhost/state), preflight.sh, stopping on a FAIL. Then phases/01-base …
# 14-integrity in number order (`apply`), except 10-selftest, which runs LAST so that it
# checks the whole install (11-backup … 14-integrity included); each phase is idempotent: on
# an installed host a full run changes nothing. --from NN still ends with 10-selftest.
#
# 02-uplink, 03-firewall and 04-wireguard can lock you out, so their apply only arms a
# rollback timer, and the change must be confirmed from a NEW SSH session (04: one that
# comes in over the WireGuard tunnel) within [firewall].confirm_timeout_s. Never on a timer
# or a keypress: install.sh stops after such an apply (exit 3). Keeping that session open,
# you open a NEW SSH session from your side, over the path the phase just switched to, and
# run the SAME command again. That login is the proof: install.sh confirms only when this
# run is that new session (the phase checks it; 04 that it came over the tunnel) AND the
# session that applied is still open; otherwise it confirms nothing and the rollback timer
# restores the previous state. A fresh install takes four runs; a re-run of an installed
# host one (nothing pending).
#
# Log: /var/log/vanityhost-install.log (appended).
# Exit: 0 every phase ok (10-selftest passed) · 1 a phase failed · 2 usage ·
#       3 stopped for a confirm from a new SSH session.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CONFIG=./config.toml
FROM=01
ONLY=""
PREFLIGHT=1
usage() { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case $1 in
    -c) [[ $# -ge 2 ]] || usage; CONFIG=$2; shift 2 ;;
    --from) [[ $# -ge 2 && $2 =~ ^[0-9]{2}$ ]] || usage; FROM=$2; shift 2 ;;
    --only) [[ $# -ge 2 && $2 =~ ^[0-9]{2}$ ]] || usage; ONLY=$2; shift 2 ;;
    --no-preflight) PREFLIGHT=0; shift ;;
    -h|--help) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) usage ;;
  esac
done
[[ $(id -u) -eq 0 ]] || { echo "install.sh: run as root (sudo)" >&2; exit 2; }
[[ -r $CONFIG ]] || { echo "install.sh: $CONFIG not readable" >&2; exit 2; }
CONFIG=$(cd "$(dirname "$CONFIG")" && pwd)/$(basename "$CONFIG")
cd "$ROOT"

LOG=/var/log/vanityhost-install.log
STATE=/var/lib/vanityhost/state
say() { echo "install.sh: $*" | tee -a "$LOG"; }
{ echo; echo "==== $(date -Is) install.sh -c $CONFIG ${ONLY:+--only $ONLY }--from $FROM"; } >> "$LOG"

# phases with a confirm step, and where they keep their pending apply
declare -A PENDING=([02]=/var/lib/vanityhost/uplink [03]=/var/lib/vanityhost/firewall [04]=/var/lib/vanityhost/wireguard)

run() { # PHASE-SCRIPT ACTION
  local rc=0
  "phases/$1" -c "$CONFIG" "$2" 2>&1 | tee -a "$LOG" || rc=${PIPESTATUS[0]}
  return "$rc"
}

stop_for_confirm() { # NN NAME
  local how="SSH to the host as usual"
  [[ $1 == 04 ]] && how="SSH to the host OVER THE WIREGUARD TUNNEL (its tunnel address)"
  local secs
  secs=$(python3 -I -B -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb")).get("firewall", {}).get("confirm_timeout_s", 120))' "$CONFIG")
  say "$2 is applied but NOT confirmed. KEEP THIS SESSION OPEN. Within ${secs} s, from your side,"
  say "open a NEW SSH session ($how) and run"
  say "    cd $ROOT && sudo ./install.sh -c $CONFIG${ONLY:+ --only $ONLY}"
  say "That login is the proof the new path works: the run confirms $2 and carries on. If you"
  say "can't log in that way, do nothing: the change is rolled back by itself."
  exit 3
}

# 1. the config, before anything runs: config.py's checks, then a full render
say "validating $CONFIG"
chk=$(python3 -I -B lib/config.py check "$CONFIG" 2>&1) || { printf '%s\n' "$chk" | tee -a "$LOG"; say "the config doesn't load: stopping"; exit 1; }
if grep -q $'^FAIL\t' <<<"$chk"; then
  grep $'^FAIL\t' <<<"$chk" | tee -a "$LOG"
  say "the config has FAIL rows (above): nothing was run"
  exit 1
fi
RT=$(mktemp -d); trap 'rm -rf "$RT"' EXIT
python3 -I -B lib/render.py "$CONFIG" "$RT/render" >/dev/null 2>"$RT/err" ||
  { tee -a "$LOG" < "$RT/err"; say "the config doesn't render (above): nothing was run"; exit 1; }
say "config ok: $(grep -c $'^PASS\t' <<<"$chk") checks passed, it renders"

# 2. preflight, once, before the first phase of a fresh host
if [[ $PREFLIGHT -eq 1 && -z $ONLY && $FROM == 01 ]] && ! grep -qs '^01-base' "$STATE"; then
  say "fresh host: preflight.sh first"
  if ! ./preflight.sh -c "$CONFIG" --no-color 2>&1 | tee -a "$LOG"; then
    say "preflight reported a FAIL: fix it first (or --no-preflight if you know why)"
    exit 1
  fi
fi

# 10-selftest last: it checks what 11-14 install (its number stays: state files, docs, fix sets)
PHASES=()
for p in phases/[0-9][0-9]-*.sh; do [[ $p == phases/10-selftest.sh ]] || PHASES+=("$p"); done
PHASES+=(phases/10-selftest.sh)
for p in "${PHASES[@]}"; do
  script=$(basename "$p")
  nn=${script:0:2}
  name=${script%.sh}
  if [[ -n $ONLY ]]; then [[ $nn == "$ONLY" ]] || continue
  elif (( 10#$nn < 10#$FROM )); then continue; fi
  if [[ -n ${PENDING[$nn]:-} && -f ${PENDING[$nn]}/pending.env ]]; then
    # Confirm only on proof: this run is a fresh SSH login over the path the phase switched
    # to (the phase checks it's a new session, and for 04 that it came over the tunnel),
    # AND the session that applied is still open (the operator's way back). Otherwise
    # nothing is confirmed and the rollback timer restores the previous state.
    applied_pid=$(sed -n 's/^APPLY_SSHD_PID=//p' "${PENDING[$nn]}/pending.env")
    comm=$(cat "/proc/${applied_pid:-0}/comm" 2>/dev/null || true)
    if [[ $comm != sshd* ]]; then
      say "$name: the SSH session that applied it is gone (sshd pid ${applied_pid:-?}). Confirm only"
      say "while that session stays open, from a second one. NOT confirming: the rollback timer will"
      say "restore the previous state; then run install.sh again and keep the first session open."
      exit 1
    fi
    say "---- $name: confirming (new SSH session; the applying session, sshd pid $applied_pid, is still open)"
    run "$script" confirm || { say "$name: confirm refused or failed (see above): not confirmed, the rollback timer stays armed"; exit 1; }
    continue
  fi
  say "---- $name"
  run "$script" apply || { say "$name failed (see above): stopping. Fix it and run install.sh again${ONLY:+ --only $ONLY} --from $nn."; exit 1; }
  if [[ -n ${PENDING[$nn]:-} && -f ${PENDING[$nn]}/pending.env ]]; then
    stop_for_confirm "$nn" "$name"
  fi
done
say "done: every phase ran${ONLY:+ (only $ONLY)}; log: $LOG"
