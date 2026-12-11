# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# phases/lib.sh: shared by every phase. Sourced, never run.
#
# A phase sets PHASE=NN-name, sources this file, and calls `phase_init "$@"`, which:
#   - parses [-c CONFIG] [ACTION] (CONFIG default ./config.toml; ACTION default "apply",
#     phases that take others say so), requires root, loads the config as VH_*
#   - renders every template once into $RENDER (lib/render.py; removed on exit)
#   - sets up the change log: every helper reports "changed" or "unchanged"
# and ends with `phase_done`, which records the phase in $STATE_FILE and prints a summary.
#
# Idempotency contract: a second run with the same config changes nothing: no file is
# rewritten (contents, mode and owner are compared first), no package is installed, no
# unit is reloaded or restarted. Actions run only when something they depend on changed.

set -euo pipefail
export LC_ALL=C

PHASES_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$PHASES_DIR")
STATE_DIR=/var/lib/vanityhost
STATE_FILE=$STATE_DIR/state
N_CHANGED=0
N_UNCHANGED=0
APT_UPDATED=0

say() { printf '%s  %s\n' "$PHASE" "$*"; }
changed() { N_CHANGED=$((N_CHANGED + 1)); printf '%s  changed    %s\n' "$PHASE" "$*"; }
unchanged() { N_UNCHANGED=$((N_UNCHANGED + 1)); printf '%s  unchanged  %s\n' "$PHASE" "$*"; }
fail() { printf '%s  FAIL       %s\n' "$PHASE" "$*" >&2; exit 1; }

WINDOW_OPEN=0
_phase_exit() {
  local rc=$?
  rm -rf "$WORK"
  [[ $WINDOW_OPEN -eq 1 ]] && logger -p authpriv.notice -t vh-phase -- "END phase=$PHASE action=$ACTION pid=$$ rc=$rc t=$(date +%s)" 2>/dev/null
  return $rc
}

phase_init() {
  CONFIG=./config.toml
  ACTION=apply
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -c) [[ $# -ge 2 ]] || { echo "usage: $0 [-c CONFIG] [ACTION]" >&2; exit 2; }; CONFIG=$2; shift 2 ;;
      -h|--help) sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 2 ;;
      -*) echo "$PHASE: unknown option $1" >&2; exit 2 ;;
      *) ACTION=$1; shift ;;
    esac
  done
  [[ $(id -u) -eq 0 ]] || { echo "$PHASE: run as root" >&2; exit 2; }
  [[ -r $CONFIG ]] || { echo "$PHASE: $CONFIG not readable" >&2; exit 2; }
  local env
  env=$(python3 -I -B "$ROOT/lib/config.py" env "$CONFIG") || exit 2
  eval "$env"
  WORK=$(mktemp -d)
  trap _phase_exit EXIT
  # A change window for defcon (14-integrity): a watched-file write between START and END is
  # file-changed-planned (DEFCON 4), not file-changed (2). Read-only actions open none; a
  # phase that only looks (10-selftest) sets PHASE_WINDOW=0 before sourcing this file.
  case $ACTION in
    status|check|verify|show|diff|plan|dry-run|redteam|coverage|help) ;;
    *) if [[ ${PHASE_WINDOW:-1} == 1 ]]; then
         logger -p authpriv.notice -t vh-phase -- "START phase=$PHASE action=$ACTION pid=$$ t=$(date +%s)" 2>/dev/null || true
         WINDOW_OPEN=1
       fi ;;
  esac
  RENDER=$WORK/render
  python3 -I -B "$ROOT/lib/render.py" "$CONFIG" "$RENDER" >/dev/null || fail "lib/render.py failed"
  say "config $CONFIG, host $VH_HOST_HOSTNAME${ACTION:+, action $ACTION}"
}

# _install SRC PATH MODE OWNER GROUP: put SRC's bytes at PATH unless already identical.
# Status 0 if PATH changed, 1 if it was identical (contents, mode, owner).
_install() {
  local src=$1 path=$2 mode=$3 owner=$4 group=$5 tmp
  if [[ -f $path ]] && cmp -s "$src" "$path" &&
     [[ $(stat -c '%a %U %G' "$path") == "${mode#0} $owner $group" ]]; then
    unchanged "$path"
    return 1
  fi
  install -d -m 0755 "$(dirname "$path")"
  tmp=$(mktemp "$(dirname "$path")/.vh.XXXXXX")
  cat "$src" > "$tmp"
  chown "$owner:$group" "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$path"
  changed "$path"
  return 0
}

# install_file TARGET PATH MODE [OWNER [GROUP]]: install $RENDER/TARGET/PATH at PATH.
install_file() {
  local src=$RENDER/$1$2
  [[ -f $src ]] || fail "not rendered: $1$2"
  _install "$src" "$2" "$3" "${4:-root}" "${5:-root}"
}

# install_content PATH MODE [OWNER [GROUP]] < CONTENT: same, for generated content.
install_content() {
  local src
  src=$(mktemp -p "$WORK")
  cat > "$src"
  _install "$src" "$1" "$2" "${3:-root}" "${4:-root}"
}

# pkg_install PKG...: install the missing ones (apt-get update at most once per run).
pkg_install() {
  local p missing=()
  for p in "$@"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    unchanged "packages: $*"
    return 1
  fi
  # explicit exit checks: callers use "pkg_install ... || true" (0 = changed), which turns
  # errexit off in here. M1 2026-12-10: unattended-upgrade held the dpkg lock, apt-get failed,
  # and this said "packages installed". Now it waits for the lock (10 min) and verifies.
  local out
  if [[ $APT_UPDATED -eq 0 ]]; then
    out=$(DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 update -qq 2>&1) ||
      fail "apt-get update failed: $(tail -n 3 <<<"$out" | tr '\n' ' ')"
    APT_UPDATED=1
  fi
  out=$(DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends -o DPkg::Lock::Timeout=600 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${missing[@]}" 2>&1) ||
    fail "apt-get install ${missing[*]} failed: $(tail -n 3 <<<"$out" | tr '\n' ' ')"
  for p in "${missing[@]}"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' ||
      fail "$p isn't installed after apt-get install (exit 0)"
  done
  changed "packages installed: ${missing[*]}"
  return 0
}

# unit_enable_now UNIT: enable and start it unless it already is both.
unit_enable_now() {
  local u=$1 en ac
  en=$(systemctl is-enabled "$u" 2>/dev/null || true)
  ac=$(systemctl is-active "$u" 2>/dev/null || true)
  if [[ $en == enabled && $ac == active ]]; then
    unchanged "$u enabled and active"
    return 1
  fi
  local out
  if ! out=$(systemctl enable --now "$u" 2>&1); then
    # what it said, and the unit's state: a FAIL that says why (M1 2026-12-10: auditd, no reason given)
    en=$(systemctl is-enabled "$u" 2>/dev/null || true); ac=$(systemctl is-active "$u" 2>/dev/null || true)
    if [[ $en == enabled && $ac == active ]]; then
      say "systemctl enable --now $u returned an error, but $u is enabled and active: $(tail -n 2 <<<"$out" | tr '\n' ' ')"
    else
      journalctl -u "$u" -n 10 --no-pager >&2 || true
      fail "systemctl enable --now $u ($en/$ac): $(tail -n 3 <<<"$out" | tr '\n' ' ')"
    fi
  fi
  changed "$u enabled and started (was: $en/$ac)"
  return 0
}

# phase_done: record the phase (rewritten only when the line differs) and summarise.
phase_done() {
  local line="$PHASE ok" cur=""
  install -d -m 0755 "$STATE_DIR"
  [[ -f $STATE_FILE ]] && cur=$(grep -E "^$PHASE " "$STATE_FILE" || true)
  if [[ $cur != "$line" ]]; then
    { grep -vE "^$PHASE " "$STATE_FILE" 2>/dev/null || true; echo "$line"; } | sort > "$STATE_FILE.tmp"
    mv -f "$STATE_FILE.tmp" "$STATE_FILE"
    changed "$STATE_FILE: $line"
  fi
  # 14-integrity: what this phase changed on purpose becomes AIDE's new baseline (logged
  # ACCEPTED reason=phase:<phase>, one BASELINE line: defcon aide-accepted, DEFCON 4)
  if [[ $N_CHANGED -gt 0 && $WINDOW_OPEN -eq 1 && -x /usr/local/sbin/vh-aide && -f /var/lib/aide/vh-aide.db ]]; then
    if /usr/local/sbin/vh-aide --accept "$PHASE"; then say "AIDE re-baselined (vh-aide --accept $PHASE)"
    else say "WARNING: vh-aide --accept $PHASE failed: tonight's AIDE run pages these changes"; fi
  fi
  say "done: $N_CHANGED changed, $N_UNCHANGED unchanged"
}
