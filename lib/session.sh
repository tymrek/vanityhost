# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# shellcheck disable=SC2034  # VH_SESSION_* are set for the code that sources this file
# session.sh: how did the person running this reach the host?
#
# Sourced by preflight.sh and the phases:   . lib/session.sh; vh_session
# Run directly, it prints shell assignments: bash lib/session.sh
#
# vh_session sets:
#   VH_SESSION_KIND       ssh | console
#   VH_SESSION_SOURCE     the admin's source address (first field of SSH_CONNECTION), or ""
#   VH_SESSION_METHOD     environ | loginctl | none: where the answer came from
#   VH_SESSION_SSHD_PID   pid of the sshd / sshd-session ancestor, or ""
#
# Why not just $SSH_CONNECTION: sudo drops it. So walk the process ancestry up to the
# per-connection sshd process (comm "sshd", or "sshd-session" since OpenSSH 9.8) and read
# SSH_CONNECTION from the environ of the nearest ancestor below it (the login shell; sshd's
# own environ doesn't carry it). Reading another process's environ needs the same uid or
# root, which is the case under sudo. If the ancestry doesn't lead to sshd (tmux/screen
# reparent the shell) or gives no address, ask logind about the audit session instead.

vh_session() {
  VH_SESSION_KIND=console VH_SESSION_SOURCE="" VH_SESSION_METHOD=none VH_SESSION_SSHD_PID=""
  local pid=$$ comm ppid conn="" e
  while [[ -n $pid && $pid -gt 1 ]]; do
    comm=$(cat "/proc/$pid/comm" 2>/dev/null) || break
    if [[ $comm == sshd || $comm == sshd-session ]]; then
      VH_SESSION_KIND=ssh VH_SESSION_SSHD_PID=$pid
      break
    fi
    if [[ -z $conn ]]; then
      e=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n1) || true
      conn=${e:-}
    fi
    ppid=$(awk '/^PPid:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null) || break
    pid=$ppid
  done
  if [[ $VH_SESSION_KIND == ssh && -n $conn ]]; then
    VH_SESSION_SOURCE=${conn%% *} VH_SESSION_METHOD=environ
    return 0
  fi

  # fallback: logind, keyed by the audit session id (inherited, survives sudo and tmux)
  local sid k v remote="" host="" service=""
  sid=$(cat /proc/self/sessionid 2>/dev/null || true)
  if [[ -n $sid && $sid != 4294967295 ]] && command -v loginctl >/dev/null 2>&1; then
    while IFS='=' read -r k v; do
      case $k in Remote) remote=$v ;; RemoteHost) host=$v ;; Service) service=$v ;; esac
    done < <(loginctl show-session "$sid" -p Remote -p RemoteHost -p Service 2>/dev/null || true)
    if [[ $remote == yes && ( $service == sshd || $service == sshd-session ) ]]; then
      VH_SESSION_KIND=ssh VH_SESSION_SOURCE=$host VH_SESSION_METHOD=loginctl
    fi
  fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  set -euo pipefail
  vh_session
  for kv in KIND SOURCE METHOD SSHD_PID; do
    v=VH_SESSION_$kv
    printf '%s=%q\n' "$v" "${!v}"
  done
fi
