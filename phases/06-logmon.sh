#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 06-logmon: the logmon container and its rsyslog receiver.
#
# usage: phases/06-logmon.sh [-c CONFIG] [apply|status]     (as root)
#
# apply (default)
#   1. Container logmon from [incus].image on [backnet].bridge at
#      [roles.logmon].backnet_ip (default profile: autostart, snapshot schedule), with
#      the container baseline (phases/ct.sh: resolved without LLMNR/mDNS).
#   2. In it: rsyslog and logrotate; the receiver /etc/rsyslog.d/10-receive.conf (imtcp
#      on [logging].port, every address in the container: eth0 and lo; host name from the sender's source
#      address via srchost.json, never from the message; anything from the honeypot that
#      isn't opencanary or heartbeat goes to honey/untrusted.log under a program name
#      defcon ignores), /etc/rsyslog.d/srchost.json; /etc/rsyslog.d/20-local.conf: logmon's
#      own events (the senders' [logging.forward] filter) into remote_dir/logmon/, where
#      defcon reads them (SR-02); logrotate for [logging].remote_dir,
#      and the local log caps (journald SystemMaxUse, /etc/logrotate.d/rsyslog, logrotate
#      hourly). [logging].remote_dir: root:adm 0750. A drop-in orders rsyslog after
#      network-online.target: without it, after a reboot rsyslog starts before eth0 has
#      its address, the bind fails and it runs on without a listener.
#   3. rsyslogd -N1 validates the new configuration before anything is restarted; on
#      failure the previous files are put back and nothing restarts.
#   4. Restarts only what changed: rsyslog for 10-receive.conf or 20-local.conf (a HUP for srchost.json
#      alone: the lookup table reloads on HUP), systemd-journald for its cap, logrotate.timer
#      for its drop-in. Then checks rsyslog listens on [logging].port.
#   defcon (08-defcon) and the senders' forwarding (07-roles) are separate phases.
#   Idempotent: a second run changes nothing and restarts nothing.
# status
#   the container, rsyslog, the listener, and the newest files under remote_dir.
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=06-logmon
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=phases/ct.sh
. "$PHASES_DIR/ct.sh"
phase_init "$@"

C=$VH_CT_LOGMON
IP=$VH_ROLES_LOGMON_BACKNET_IP
PORT=$VH_LOGGING_PORT
RDIR=$VH_LOGGING_REMOTE_DIR
RSY=(/etc/rsyslog.d/10-receive.conf /etc/rsyslog.d/20-local.conf /etc/rsyslog.d/srchost.json)

preconditions() {
  [[ ${VH_ROLES_LOGMON_ENABLED:-1} == 1 ]] || fail "roles.logmon is disabled: logmon is required"
  { command -v incus >/dev/null && incus info >/dev/null 2>&1; } || fail "Incus is not running (05-incus first)"
  incus network show "$VH_BACKNET_BRIDGE" >/dev/null 2>&1 || fail "no Incus network $VH_BACKNET_BRIDGE (05-incus first)"
  python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]) not in ipaddress.ip_network(sys.argv[2]))' \
    "$IP" "$VH_BACKNET_CIDR" || fail "[roles.logmon].backnet_ip $IP is not inside [backnet].cidr $VH_BACKNET_CIDR"
}

do_apply() {
  preconditions
  ct_ensure "$C" "$VH_BACKNET_BRIDGE" "$IP"
  ct_baseline "$C" logmon
  ct_pkg "$C" rsyslog logrotate || true

  local recv=0 table=0 journal=0 timer=0
  ct_install_file "$C" logmon /etc/rsyslog.d/10-receive.conf && recv=1
  ct_install_file "$C" logmon /etc/rsyslog.d/20-local.conf && recv=1
  ct_install_file "$C" logmon /etc/rsyslog.d/srchost.json && table=1
  # rsyslog after network-online: otherwise, after a reboot, the bind to $IP fails and
  # rsyslog runs on without the listener. Takes effect at the next start.
  if ct_install_file "$C" logmon /etc/systemd/system/rsyslog.service.d/vanityhost.conf; then
    ct_x "$C" systemctl daemon-reload
    changed "$C: systemd daemon-reload (rsyslog drop-in)"
  fi
  # Debian's rsyslog.service sets NoNewPrivileges; the image's lxc generator turns it off: put back
  if ct_install_file "$C" logmon /etc/systemd/system/rsyslog.service.d/zzzz-sandbox.conf; then
    ct_x "$C" systemctl daemon-reload; recv=1
    changed "$C: systemd daemon-reload (rsyslog NoNewPrivileges drop-in; rsyslog restarts below)"
  fi
  ct_install_file "$C" logmon /etc/logrotate.d/remote || true
  ct_install_file "$C" logmon /etc/systemd/journald.conf.d/size.conf && journal=1
  ct_install_file "$C" logmon /etc/logrotate.d/rsyslog || true
  ct_install_file "$C" logmon /etc/systemd/system/logrotate.timer.d/hourly.conf && timer=1

  if [[ $(ct_x "$C" stat -c '%U %G %a' "$RDIR" 2>/dev/null || true) == "root adm 750" ]]; then
    unchanged "$C:$RDIR root:adm 0750"
  else
    ct_x "$C" install -d -o root -g adm -m 0750 "$RDIR"
    changed "$C:$RDIR root:adm 0750"
  fi

  if [[ $recv -eq 1 || $table -eq 1 ]]; then
    if ! ct_x "$C" rsyslogd -N1 >"$WORK/n1.out" 2>&1; then
      sed 's/^/    /' "$WORK/n1.out" >&2
      local f
      for f in "${RSY[@]}"; do ct_restore "$C" "$f"; done
      fail "rsyslogd -N1 rejected the new configuration: previous files put back, rsyslog not restarted"
    fi
    say "rsyslogd -N1: configuration valid"
  fi
  ct_unit_enable_now "$C" rsyslog.service || true
  if [[ $recv -eq 1 ]]; then
    ct_x "$C" systemctl restart rsyslog.service
    changed "$C: rsyslog restarted (receiver changed)"
  elif [[ $table -eq 1 ]]; then
    ct_x "$C" systemctl kill -s HUP rsyslog.service
    changed "$C: rsyslog HUP (srchost.json reloaded)"
  fi
  if [[ $journal -eq 1 ]]; then
    ct_x "$C" systemctl restart systemd-journald.service
    ct_x "$C" journalctl --vacuum-size="$VH_LOGGING_LOCAL_JOURNAL_MAX_USE" >/dev/null 2>&1 || true
    changed "$C: systemd-journald restarted (cap $VH_LOGGING_LOCAL_JOURNAL_MAX_USE)"
  fi
  if [[ $timer -eq 1 ]]; then
    ct_x "$C" systemctl daemon-reload
    ct_x "$C" systemctl restart logrotate.timer
    changed "$C: logrotate.timer restarted ($VH_LOGGING_LOCAL_LOGROTATE_TIMER)"
  fi

  local i
  for ((i = 0; i < 10; i++)); do
    ct_x "$C" ss -Hltn "sport = :$PORT" 2>/dev/null | grep -q . && break
    sleep 1
  done
  ct_x "$C" ss -Hltn "sport = :$PORT" 2>/dev/null | grep -q . ||
    fail "rsyslog in $C is not listening on port $PORT"
  say "rsyslog in $C listens on port $PORT/tcp: $(ct_x "$C" ss -Hltn "sport = :$PORT" | awk '{print $4}' | tr '\n' ' ')"
  phase_done
}

do_status() {
  if ! incus info "$C" >/dev/null 2>&1; then say "container $C: absent"; return; fi
  say "container $C: $(incus list -f csv -c ns4 | awk -F, -v n="$C" '$1 == n {print $2 "," $3}')"   # exact name
  say "rsyslog: $(ct_x "$C" systemctl is-active rsyslog.service 2>/dev/null || true)"
  ct_x "$C" ss -Hltn "sport = :$PORT" 2>/dev/null | sed "s/^/$PHASE  listen: /"
  ct_x "$C" sh -c "ls -lt '$RDIR'/*/*.log 2>/dev/null | head -n 10" | sed "s/^/$PHASE  /"
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, status)" >&2; exit 2 ;;
esac
