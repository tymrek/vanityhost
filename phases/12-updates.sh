#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 12-updates: Debian-security updates inside the containers (docs/design/container-updates.md).
#
# usage: phases/12-updates.sh [-c CONFIG] [apply|status|run]     (as root)
#
# apply (default; [updates].enabled = false: the host timer is stopped and disabled, nothing else)
#   1. www, ns, znc, logmon (those enabled): unattended-upgrades and (with [updates].needrestart)
#      needrestart installed; /etc/apt/apt.conf.d/52security-only (Debian-security origins
#      only, never a reboot, .debs cleaned; Acquire::http::Proxy with [updates].apt_proxy) and
#      /etc/needrestart/conf.d/50-auto.conf (restart what maps an upgraded library). Neutral
#      files: nothing in them names the installer or a role.
#   2. Every container, canary and honey included: apt-daily.timer and apt-daily-upgrade.timer
#      masked (the host drives the updates; in the decoys they would only log CANARY-OUT /
#      HONEY-OUT).
#   3. The host: /usr/local/sbin/vh-ct-update, /etc/vanityhost/ct-update.json (its settings),
#      vh-ct-update.service and .timer (daily at [updates].schedule), enabled.
#   4. No check yet: one `vh-ct-update --scan-only` (counts, upgrades nothing; the first real
#      run is the timer's), so updates.json is in logmon for the digest from day one.
#   Idempotent: a second run changes nothing.
# status   the timer, the last run per role (pending, age, last applied), the host's reboot
# run      vh-ct-update now (upgrades; prints its lines)
#
# Exit: 0 ok · 1 failed · 2 usage or config error.

PHASE=12-updates
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=phases/ct.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/ct.sh"
phase_init "$@"

UNITS=(vh-ct-update.service vh-ct-update.timer)
SUMMARY=/var/lib/vanityhost/updates/updates.json
AUTO=(www ns znc logmon)

on() { [[ " $VH_ROLES " == *" $1 "* ]]; }
ctn() { local v="VH_CT_${1^^}"; printf '%s' "${!v}"; }

do_apply() {
  if [[ ${VH_UPDATES_ENABLED:-1} != 1 ]]; then
    if systemctl is-enabled vh-ct-update.timer >/dev/null 2>&1; then
      systemctl disable --now vh-ct-update.timer >/dev/null 2>&1
      changed "[updates].enabled = false: vh-ct-update.timer stopped and disabled"
    else say "[updates].enabled = false: nothing to do"; fi
    phase_done
    return
  fi
  local r c t u=0 f first=0 nr=${VH_UPDATES_NEEDRESTART:-1}
  for r in "${AUTO[@]}"; do
    on "$r" || continue
    c=$(ctn "$r")
    if [[ $nr == 1 ]]; then ct_pkg "$c" unattended-upgrades needrestart || true
    else ct_pkg "$c" unattended-upgrades || true; fi
    ct_install_file "$c" "$r" /etc/apt/apt.conf.d/52security-only 0644 || true
    if [[ $nr == 1 ]]; then ct_install_file "$c" "$r" /etc/needrestart/conf.d/50-auto.conf 0644 || true
    elif ct_x "$c" test -e /etc/needrestart/conf.d/50-auto.conf; then
      ct_x "$c" rm -f /etc/needrestart/conf.d/50-auto.conf; changed "$c: needrestart drop-in removed ([updates].needrestart = false)"
    fi
  done
  for r in $VH_ROLES; do
    c=$(ctn "$r")
    for t in apt-daily.timer apt-daily-upgrade.timer; do
      if [[ $(ct_x "$c" systemctl is-enabled "$t" 2>/dev/null || true) == masked ]]; then unchanged "$c: $t masked"
      else ct_x "$c" systemctl mask --now "$t" >/dev/null 2>&1 || fail "$c: systemctl mask $t"; changed "$c: $t masked (the host drives updates)"; fi
    done
  done
  pkg_install unattended-upgrades python3 || true
  install -d -m 0750 /var/lib/vanityhost/updates
  install_file host /usr/local/sbin/vh-ct-update 0755 || true
  install_file host /etc/vanityhost/ct-update.json 0644 || true
  for f in "${UNITS[@]}"; do install_file host "/etc/systemd/system/$f" 0644 && u=1; done
  [[ $u -eq 0 ]] || { systemctl daemon-reload; changed "systemd daemon-reload (vh-ct-update)"; }
  [[ -f $SUMMARY ]] || first=1
  unit_enable_now vh-ct-update.timer || true
  if [[ $first -eq 1 ]]; then
    say "no check yet: vh-ct-update --scan-only (counts, upgrades nothing)"
    /usr/local/sbin/vh-ct-update --scan-only >/dev/null || fail "the first scan failed: journalctl -t vh-updates"
    [[ -f $SUMMARY ]] || fail "the first scan wrote no $SUMMARY"
    incus exec "$VH_CT_LOGMON" -- test -f "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/updates.json" ||
      fail "the first scan didn't push updates.json into $VH_CT_LOGMON (journalctl -t vh-updates)"
    changed "first scan: $(summary)"
  fi
  phase_done
}

summary() {
  python3 -I - "$SUMMARY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
parts = [f"{r} {v['pending_security']} pending" + (f" ({v['oldest_days']} d)" if v.get("oldest_days") else "") +
         (f" [{v['status']}]" if v["status"] not in ("ok", "applied", "skipped") else "") for r, v in d["roles"].items()]
h = d["host"]
parts.append("host reboot " + (f"required ({h['reboot_days']} d)" if h["reboot_required"] else "not required"))
print("; ".join(parts))
PY
}

do_status() {
  [[ ${VH_UPDATES_ENABLED:-1} == 1 ]] || { say "[updates].enabled = false"; return; }
  say "timer: $(systemctl is-enabled vh-ct-update.timer 2>/dev/null || true)/$(systemctl is-active vh-ct-update.timer 2>/dev/null || true), next $(systemctl show -p NextElapseUSecRealtime --value vh-ct-update.timer 2>/dev/null)"
  say "last run: $(systemctl show -p Result --value vh-ct-update.service 2>/dev/null) ($(systemctl show -p ExecMainExitTimestamp --value vh-ct-update.service 2>/dev/null))"
  if [[ -f $SUMMARY ]]; then say "last check: $(summary)"; else say "last check: none"; fi
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  run) /usr/local/sbin/vh-ct-update --print ;;
  *) echo "$PHASE: unknown action $ACTION (apply|status|run)" >&2; exit 2 ;;
esac
