#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 13-disk: host and per-container disk alerting (docs/design/disk-alerting.md).
#
# usage: phases/13-disk.sh [-c CONFIG] [apply|status|check]     (as root)
#
# apply (default; [disk].enabled = false: the timer is stopped and disabled, nothing else)
#   1. /usr/local/sbin/vh-diskcheck, its settings /etc/vanityhost/disk.json (rendered from
#      [disk] and [incus]), vh-diskcheck.service and .timer (every [disk].interval), enabled.
#   2. One check now: it must run, write /var/lib/vanityhost/disk.json and push it into
#      logmon's defcon out_dir (vh-digest's disk line). Nothing is installed in a container.
#   The defcon side (host_name, disk_overdue_minutes) is in defcon.toml: 08-defcon.
#   Idempotent: a second run changes nothing.
# status   the timer, the last check's summary per filesystem, the active alerts
# check    run vh-diskcheck now (and print its lines)
#
# Exit: 0 ok · 1 failed · 2 usage or config error.

PHASE=13-disk
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
phase_init "$@"

UNITS=(vh-diskcheck.service vh-diskcheck.timer)
SUMMARY=/var/lib/vanityhost/disk.json

enabled() { python3 -I -B -c 'import sys,tomllib; c=tomllib.load(open(sys.argv[1],"rb")); sys.exit(0 if c.get("disk",{}).get("enabled",True) else 1)' "$CONFIG"; }

do_apply() {
  if ! enabled; then
    if systemctl is-enabled vh-diskcheck.timer >/dev/null 2>&1; then
      systemctl disable --now vh-diskcheck.timer >/dev/null 2>&1
      changed "[disk].enabled = false: vh-diskcheck.timer stopped and disabled"
    else say "[disk].enabled = false: nothing to do"; fi
    phase_done
    return
  fi
  local u=0 f first=0
  pkg_install python3 util-linux coreutils || true
  install -d -m 0755 /var/lib/vanityhost
  install_file host /usr/local/sbin/vh-diskcheck 0755 || true
  install_file host /etc/vanityhost/disk.json 0644 || true
  for f in "${UNITS[@]}"; do install_file host "/etc/systemd/system/$f" 0644 && u=1; done
  [[ $u -eq 0 ]] || { systemctl daemon-reload; changed "systemd daemon-reload (vh-diskcheck)"; }
  [[ -f $SUMMARY ]] || first=1
  unit_enable_now vh-diskcheck.timer || true
  if [[ $first -eq 1 ]]; then
    say "no check yet: running vh-diskcheck once"
    systemctl start vh-diskcheck.service || fail "the first check failed: journalctl -u vh-diskcheck"
    [[ -f $SUMMARY ]] || fail "the first check wrote no $SUMMARY"
    incus exec "$VH_CT_LOGMON" -- test -f "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/disk.json" ||
      fail "the first check didn't push disk.json into $VH_CT_LOGMON (journalctl -u vh-diskcheck)"
    changed "first check: $(summary)"
  fi
  phase_done
}

summary() {
  python3 -I - "$SUMMARY" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
parts = []
for m, v in sorted(d["mounts"].items()):
    fill = "never" if v["days_to_full"] is None else f"{v['days_to_full']} d"
    parts.append(f"{m} {v['bytes_pct']}% (inodes {v['inodes_pct']}%, fill {fill})")
print("; ".join(parts) + (", active: " + " ".join(d["active"]) if d["active"] else ""))
PY
}

do_status() {
  enabled || { say "[disk].enabled = false"; return; }
  say "timer: $(systemctl is-enabled vh-diskcheck.timer 2>/dev/null || true)/$(systemctl is-active vh-diskcheck.timer 2>/dev/null || true)"
  say "last run: $(systemctl show -p Result --value vh-diskcheck.service 2>/dev/null) ($(systemctl show -p ExecMainExitTimestamp --value vh-diskcheck.service 2>/dev/null))"
  if [[ -f $SUMMARY ]]; then say "last check: $(summary)"; else say "last check: none"; fi
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  check) /usr/local/sbin/vh-diskcheck --print ;;
  *) echo "$PHASE: unknown action $ACTION (apply|status|check)" >&2; exit 2 ;;
esac
