#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 14-integrity: host auditd file watches and the nightly AIDE run (docs/security-review.md
# §2b, SR-05). Host only: the containers' files are watched through their rootfs paths
# (a write from inside an unprivileged container is a host audit record: lab proof in §2b).
#
# usage: phases/14-integrity.sh [-c CONFIG] [apply|status|check]     (as root)
#
# apply (default; [integrity].enabled = false: nothing is installed, and the phase says so)
#   1. auditd, audispd-plugins, aide (host only; nothing in a container).
#   2. audispd's syslog plugin (program audispd, facility authpriv: forwarded to logmon) and
#      /etc/rsyslog.d/40-audit.conf (only the record types defcon reads go on).
#   3. SR-08: vh-incus-events.service (Incus lifecycle events to syslog, tag vh-incus) and
#      vh-wgcheck.timer (every minute: the WireGuard peers against the config, tag vh-wg).
#      The audit rules also watch dpkg's status file (packages) and clock_settime/settimeofday.
#   3b. /etc/apt/apt.conf.d/50vh-phase (every dpkg run on the host is a vh-phase window),
#      /usr/local/sbin/vh-aide, /etc/aide/vh-aide.conf, /etc/vanityhost/aide.json,
#      vh-aide.service and .timer ([integrity].aide_time, default 04:30; Nice 19, idle I/O);
#      the first AIDE database if there is none.
#   4. LAST: /etc/audit/rules.d/50-vanityhost.rules (Debian's audit.rules removed: its -D
#      would run after ours) and the load, which ends with -e 2: the rules are locked until
#      the next reboot. If they are already locked and differ, the new file waits for the
#      reboot (the phase says so; docs/sysop.md#changing-the-audit-rules).
#   Every phase that changes something re-baselines AIDE at its end (lib.sh phase_done:
#   vh-aide --accept PHASE), and logs a START/END window (vh-phase) in which defcon scores a
#   watched-file write DEFCON 4 (file-changed-planned) instead of 2.
#   Idempotent: a second run changes nothing.
# status   the lock, the rules loaded vs rendered, the timer, the last AIDE run
# check    vh-aide --check now (prints its lines)
#
# Exit: 0 ok · 1 failed · 2 usage or config error.

PHASE=14-integrity
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
phase_init "$@"

RULES=/etc/audit/rules.d/50-vanityhost.rules
UNITS=(vh-aide.service vh-aide.timer)

# rendered watch rules whose parent directory exists (auditctl refuses the others)
wanted_rules() {
  local line path
  while IFS= read -r line; do
    if [[ $line == "-w "* ]]; then
      path=${line#-w }; path=${path%% *}
      if [[ ! -d $(dirname -- "$path") ]]; then
        say "skipped (no $(dirname -- "$path")): $line" >&2
        continue
      fi
    fi
    printf '%s\n' "$line"
  done < "$RENDER/host$RULES"
}

# the watches, plus the number of syscall rules (auditctl -l prints those as "-F key=")
loaded_watches() { auditctl -l 2>/dev/null | grep '^-w ' | sort; echo "syscall rules: $(auditctl -l 2>/dev/null | grep -c '^-a ' || true)"; }
file_watches() { grep '^-w ' "$1" | sort; echo "syscall rules: $(grep -c '^-a ' "$1" || true)"; }
locked() { auditctl -s 2>/dev/null | grep -qx 'enabled 2'; }

do_apply() {
  if [[ ${VH_INTEGRITY_ENABLED:-1} != 1 ]]; then
    say "[integrity].enabled = false: nothing to do"
    phase_done
    return
  fi
  local u=0 f plug=0 rs=0 ie=0
  pkg_install auditd audispd-plugins aide || true
  install_file host /etc/audit/plugins.d/syslog.conf 0640 && plug=1
  if install_file host /etc/rsyslog.d/40-audit.conf 0644; then
    rsyslogd -N1 >/dev/null 2>&1 || fail "rsyslogd -N1 rejects the configuration (40-audit.conf)"
    rs=1
  fi
  install_file host /etc/apt/apt.conf.d/50vh-phase 0644 || true
  install_file host /etc/aide/vh-aide.conf 0600 || true
  install_file host /etc/vanityhost/aide.json 0644 || true
  install_file host /usr/local/sbin/vh-aide 0755 || true
  for f in "${UNITS[@]}"; do install_file host "/etc/systemd/system/$f" 0644 && u=1; done
  for f in vh-incus-events.service vh-wgcheck.service vh-wgcheck.timer; do install_file host "/etc/systemd/system/$f" 0644 && u=1; done
  install_file host /usr/local/sbin/vh-incus-events 0755 && ie=1
  install_file host /usr/local/sbin/vh-wgcheck 0755 || true
  install_file host /etc/vanityhost/wgcheck.json 0600 || true
  [[ $u -eq 0 ]] || { systemctl daemon-reload; changed "systemd daemon-reload (vh-aide, vh-incus-events, vh-wgcheck)"; }
  unit_enable_now vh-aide.timer || true
  unit_enable_now vh-wgcheck.timer || true
  unit_enable_now vh-incus-events.service && ie=0
  [[ $ie -eq 0 ]] || { systemctl restart vh-incus-events.service; changed "vh-incus-events restarted (new script)"; }
  [[ $rs -eq 0 ]] || { systemctl restart rsyslog; changed "rsyslog restarted (40-audit.conf)"; }
  unit_enable_now auditd.service || true
  if [[ $plug -eq 1 ]]; then
    auditctl --signal reload >/dev/null 2>&1 || fail "auditctl --signal reload (the syslog plugin)"
    changed "auditd reloaded (the syslog plugin)"
  fi
  if [[ ! -d /var/lib/aide ]] || [[ $(stat -c '%a %U' /var/lib/aide) != "700 root" ]]; then
    install -d -m 0700 -o root -g root /var/lib/aide
    changed "/var/lib/aide (0700 root: the database holds checksums of shadow and the host keys)"
  fi
  if [[ ! -f /var/lib/aide/vh-aide.db ]]; then
    say "no AIDE database: vh-aide --init (a few minutes)"
    /usr/local/sbin/vh-aide --init || fail "vh-aide --init failed (journalctl -t vh-aide)"
    changed "/var/lib/aide/vh-aide.db: the first database"
  fi

  # 4. LAST: the rules and the lock
  if [[ -f /etc/audit/rules.d/audit.rules ]]; then
    rm -f /etc/audit/rules.d/audit.rules
    changed "/etc/audit/rules.d/audit.rules removed (Debian's default: its -D would follow ours)"
  fi
  install_content "$RULES" 0640 < <(wanted_rules) || true
  if [[ $(loaded_watches) == "$(file_watches "$RULES")" ]] && locked; then
    unchanged "audit rules loaded and locked ($(auditctl -l | grep -c '^-w ') watches)"
  elif locked; then
    say "WARNING: the audit rules are locked (-e 2) and differ from $RULES: they load at the next reboot (docs/sysop.md#changing-the-audit-rules)"
  else
    augenrules --load >/dev/null 2>&1 || fail "augenrules --load failed (auditctl -R $RULES shows why)"
    locked || fail "the audit rules loaded but are not locked (auditctl -s)"
    [[ $(loaded_watches) == "$(file_watches "$RULES")" ]] || fail "the loaded watches differ from $RULES"
    changed "audit rules loaded and locked until reboot ($(auditctl -l | grep -c '^-w ') watches, -e 2)"
  fi
  phase_done
}

do_status() {
  say "auditd: $(systemctl is-active auditd 2>/dev/null || true), $(auditctl -s 2>/dev/null | grep -E '^(enabled|lost|backlog) ' | tr '\n' ' ')"
  if [[ -f $RULES ]]; then
    if [[ $(loaded_watches) == "$(file_watches "$RULES")" ]]; then say "rules: $(loaded_watches | wc -l) watches loaded = $RULES"
    else say "rules: loaded and $RULES differ (a reboot loads the file)"; fi
  fi
  say "timer: $(systemctl is-enabled vh-aide.timer 2>/dev/null || true)/$(systemctl is-active vh-aide.timer 2>/dev/null || true), next $(systemctl show -p NextElapseUSecRealtime --value vh-aide.timer 2>/dev/null)"
  [[ -f /var/lib/vanityhost/aide.json ]] && say "last AIDE run: $(python3 -I -c 'import json,sys,time; d=json.load(open(sys.argv[1])); print(time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["checked_at"])), d.get("mode"), "accepted", d.get("accepted"), "paged", d.get("paged"))' /var/lib/vanityhost/aide.json)"
  return 0
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  check) /usr/local/sbin/vh-aide --check --print ;;
  *) echo "$PHASE: unknown action $ACTION (apply|status|check)" >&2; exit 2 ;;
esac
