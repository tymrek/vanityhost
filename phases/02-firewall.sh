#!/usr/bin/env bash
# 02-firewall: nftables tables inet edge, ip edge_nat and bridge isolate, with auto-revert.
#
# usage: phases/02-firewall.sh [-c CONFIG] [apply|confirm|status]     (as root)
#
# apply (default)
#   1. Render; build one transaction from nftables.conf with nftables-isolate.nft inlined;
#      `nft -c` checks it. If the live tables and the rendered rules both equal the last
#      confirmed ones, nothing is loaded (idempotent); the /etc files and the unit are
#      checked as confirm would leave them.
#   2. Save the whole ruleset (`nft -s list ruleset`) to $FW/ruleset.before.nft, and the
#      three tables as they are now (or their absence) to $FW/rollback.nft; check that it
#      loads. Rollback restores exactly those three tables: other tables (Incus's) are
#      never touched, and nothing here or in the rollback flushes the ruleset.
#   3. Arm the rollback: `systemd-run --on-active=<[firewall].confirm_timeout_s>` runs
#      $FW/rollback.sh from PID 1, independent of the SSH session that applied.
#   4. Load the new tables: one `nft -f`, so all three change in one atomic transaction.
#   5. Nothing is written to /etc yet. Print how to confirm.
# confirm
#   Only from a NEW SSH session: its sshd process started after the apply (compared in
#   uptime, so a clock step after a VM restore or an NTP sync can't fool it), not the
#   applying sshd process, and in a different login session (audit session id). That proves new connections still get
#   in. Cancels the timer, checks the live tables are still the applied ones, then writes
#   /etc/nftables-isolate.nft, /etc/nftables.conf and the nftables.service drop-in (no
#   flush on stop), enables nftables.service and records the phase.
# status
#   pending (and the timer), confirmed, or rolled back.
#
# Exit: 0 ok (apply: tables loaded and pending, or nothing to do) · 1 failed or refused ·
# 2 usage or config error.

PHASE=02-firewall
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=lib/session.sh
. "$ROOT/lib/session.sh"
phase_init "$@"

FW=$STATE_DIR/firewall
TIMER=vanityhost-fw-rollback
TIMEOUT=${VH_FIREWALL_CONFIRM_TIMEOUT_S:-120}
TABLES=("inet edge" "ip edge_nat" "bridge isolate")
ISO_INCLUDE='include "/etc/nftables-isolate.nft"'

list_tables() { # the three tables as nft prints them (stateless), or "absent"
  local t fam name
  for t in "${TABLES[@]}"; do
    read -r fam name <<<"$t"
    echo "# table $fam $name"
    nft -s list table "$fam" "$name" 2>/dev/null || echo "# absent"
  done
}

timer_state() { systemctl is-active "$TIMER.timer" 2>/dev/null || true; }
uptime_s() { awk '{print int($1)}' /proc/uptime; }
proc_start_s() { # PID -> its start, in seconds since boot (field 22 of /proc/PID/stat)
  local rest
  rest=$(sed 's/^.*) //' "/proc/$1/stat") || return 1
  awk -v hz="$(getconf CLK_TCK)" '{print int($20 / hz)}' <<<"$rest"
}

build_pending() { # -> $WORK/pending.nft
  local conf=$RENDER/host/etc/nftables.conf iso=$RENDER/host/etc/nftables-isolate.nft
  [[ $(grep -cxF "$ISO_INCLUDE" "$conf") -eq 1 ]] || fail "rendered nftables.conf lacks: $ISO_INCLUDE"
  awk -v inc="$ISO_INCLUDE" -v iso="$iso" '
    $0 == inc { while ((getline l < iso) > 0) if (l !~ /^#!/) print l; next }
    { print }' "$conf" > "$WORK/pending.nft"
  nft -c -f "$WORK/pending.nft" || fail "nft -c rejected the rendered rules: nothing changed"
}

modules() {
  local m
  install_file host /etc/modules-load.d/vanityhost.conf 0644 || true
  while read -r m; do
    [[ -n $m && $m != \#* ]] || continue
    if [[ -d /sys/module/$m ]]; then
      unchanged "module $m loaded"
    else
      modprobe "$m" || fail "modprobe $m"
      changed "module $m loaded"
    fi
  done < /etc/modules-load.d/vanityhost.conf
}

persist() { # /etc files, drop-in, unit: as a confirmed install leaves them
  install_file host /etc/nftables-isolate.nft 0644 || true
  install_file host /etc/nftables.conf 0755 || true
  if install_file host /etc/systemd/system/nftables.service.d/vanityhost.conf 0644; then
    systemctl daemon-reload
    changed "systemd daemon-reload (nftables.service drop-in)"
  fi
  [[ -z $(systemctl show -p ExecStop --value nftables.service) ]] ||
    fail "nftables.service still has an ExecStop (would flush the ruleset)"
  if [[ $(systemctl is-enabled nftables.service 2>/dev/null || true) == enabled ]]; then
    unchanged "nftables.service enabled"
  else
    systemctl enable nftables.service >/dev/null 2>&1 || fail "systemctl enable nftables"
    changed "nftables.service enabled (loads /etc/nftables.conf at boot)"
  fi
  if [[ $(systemctl is-active nftables.service 2>/dev/null || true) == active ]]; then
    unchanged "nftables.service active"
  else
    # loads /etc/nftables.conf: the same tables that are live now, replaced atomically
    systemctl start nftables.service || fail "systemctl start nftables"
    changed "nftables.service started"
  fi
}

session_warning() { # will the applying session's address still get in after this ruleset?
  vh_session
  [[ $VH_SESSION_KIND == ssh && -n $VH_SESSION_SOURCE ]] || return 0
  local src=$VH_SESSION_SOURCE
  if [[ $VH_ADMIN_HOME_SSH_FALLBACK == 1 && $src == "$VH_ADMIN_HOME_IP" ]]; then
    say "session: SSH from $src = home_ip: admitted by the break-glass rule"
  elif python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]) not in ipaddress.ip_network(sys.argv[2]))' "$src" "$VH_WG_NET" 2>/dev/null; then
    say "session: SSH from $src over WireGuard: admitted"
  else
    say "WARNING: new SSH connections from $src are NOT admitted by these rules; without a confirm they roll back in ${TIMEOUT}s"
  fi
}

do_apply() {
  [[ $(timer_state) != active ]] ||
    fail "an unconfirmed apply is pending ($FW/pending.env): confirm it from a new SSH session, or wait for the rollback"
  modules
  build_pending
  local want
  want=$(sha256sum < "$WORK/pending.nft" | cut -d' ' -f1)
  if [[ -f $FW/confirmed.sha256 && -f $FW/confirmed.list && $(cat "$FW/confirmed.sha256") == "$want" ]] &&
     [[ "$(list_tables)" == "$(cat "$FW/confirmed.list")" ]]; then
    unchanged "live tables = confirmed rules ($want)"
    persist
    phase_done
    return
  fi

  install -d -m 0700 "$FW"
  local t fam name
  (umask 077
   nft -s list ruleset > "$FW/ruleset.before.nft"
   for t in "${TABLES[@]}"; do
     read -r fam name <<<"$t"
     echo "table $fam $name"
     echo "delete table $fam $name"
     nft -s list table "$fam" "$name" 2>/dev/null || true
   done > "$FW/rollback.nft")
  changed "saved $FW/ruleset.before.nft (whole ruleset) and $FW/rollback.nft (the three tables)"
  nft -c -f "$FW/rollback.nft" || fail "the rollback file would not load: refusing to apply"

  cat > "$FW/rollback.sh" <<EOF
#!/bin/sh
# Written by phases/02-firewall.sh apply. Run by $TIMER.timer from PID 1 if no confirm
# came within ${TIMEOUT}s. Restores the three vanityhost tables as they were; nothing else.
D=$FW
if nft -f "\$D/rollback.nft"; then
  mv -f "\$D/pending.env" "\$D/rolled-back.env" 2>/dev/null
  rm -f "\$D/pending.nft" "\$D/pending.list"
  logger -p auth.warning -t vanityhost-firewall "02-firewall not confirmed within ${TIMEOUT}s: previous tables restored"
else
  logger -p auth.crit -t vanityhost-firewall "02-firewall rollback FAILED: nft -f \$D/rollback.nft"
  exit 1
fi
EOF
  chmod 0700 "$FW/rollback.sh"

  vh_session
  local now sid
  now=$(uptime_s)
  sid=$(cat /proc/self/sessionid 2>/dev/null || echo unknown)
  systemctl stop "$TIMER.timer" "$TIMER.service" >/dev/null 2>&1 || true
  systemctl reset-failed "$TIMER.timer" "$TIMER.service" >/dev/null 2>&1 || true
  systemd-run --quiet --collect --unit="$TIMER" --on-active="${TIMEOUT}s" \
    --timer-property=AccuracySec=1s /bin/sh "$FW/rollback.sh" || fail "systemd-run: could not arm the rollback timer"
  [[ $(timer_state) == active ]] || fail "rollback timer not active: nothing loaded"
  changed "rollback armed: $TIMER.timer fires in ${TIMEOUT}s (PID 1, independent of this session)"

  cp "$WORK/pending.nft" "$FW/pending.nft"
  printf 'APPLIED_UPTIME=%s\nAPPLIED_DATE=%s\nAPPLY_SID=%s\nAPPLY_SSHD_PID=%s\nAPPLY_SHA256=%s\n' \
    "$now" "$(date +%s)" "$sid" "${VH_SESSION_SSHD_PID:-}" "$want" > "$FW/pending.env"
  if ! nft -f "$FW/pending.nft"; then
    systemctl stop "$TIMER.timer" >/dev/null 2>&1 || true
    rm -f "$FW/pending.env" "$FW/pending.nft"
    fail "nft -f failed: the transaction was not applied, rollback cancelled"
  fi
  list_tables > "$FW/pending.list"
  changed "loaded inet edge, ip edge_nat, bridge isolate (one transaction)"
  session_warning
  say "PENDING: confirm from a NEW SSH session within ${TIMEOUT}s:  sudo $0 -c $CONFIG confirm"
  say "done: $N_CHANGED changed, $N_UNCHANGED unchanged (not confirmed yet)"
}

do_confirm() {
  if [[ ! -f $FW/pending.env ]]; then
    [[ -f $FW/rolled-back.env ]] && fail "nothing to confirm: the last apply was rolled back (run apply again)"
    fail "nothing to confirm: no pending apply"
  fi
  local APPLIED_UPTIME APPLY_SID APPLY_SSHD_PID APPLY_SHA256
  # shellcheck disable=SC1091
  . "$FW/pending.env"
  vh_session
  [[ $VH_SESSION_KIND == ssh && -n $VH_SESSION_SSHD_PID ]] ||
    fail "confirm must run in a NEW SSH session (this one: $VH_SESSION_KIND, via $VH_SESSION_METHOD)"
  local sid started
  sid=$(cat /proc/self/sessionid 2>/dev/null || echo unknown)
  [[ $VH_SESSION_SSHD_PID != "$APPLY_SSHD_PID" ]] ||
    fail "this is the SSH connection that applied: open a new one and confirm there"
  [[ $sid != "$APPLY_SID" ]] ||
    fail "this is the login session that applied: log in again (a new SSH connection) and confirm there"
  started=$(proc_start_s "$VH_SESSION_SSHD_PID") || fail "can't read the start time of sshd pid $VH_SESSION_SSHD_PID"
  [[ $started -ge $APPLIED_UPTIME ]] ||
    fail "this SSH session started $(( APPLIED_UPTIME - started ))s before the apply: it proves nothing about new connections; open a new one"
  say "session: new SSH connection from ${VH_SESSION_SOURCE:-?} (sshd pid $VH_SESSION_SSHD_PID, started $(( started - APPLIED_UPTIME ))s after the apply)"

  case $(systemctl is-active "$TIMER.service" 2>/dev/null || true) in
    active|activating) fail "the rollback is running right now: run apply again" ;;
  esac
  systemctl stop "$TIMER.timer" >/dev/null 2>&1 || true
  [[ $(timer_state) != active ]] || fail "could not stop $TIMER.timer"
  [[ -f $FW/pending.env ]] || fail "rolled back meanwhile: run apply again"
  [[ "$(list_tables)" == "$(cat "$FW/pending.list")" ]] ||
    fail "live tables differ from the applied ones (changed meanwhile): run apply again"
  changed "rollback timer cancelled"

  build_pending
  [[ $(sha256sum < "$WORK/pending.nft" | cut -d' ' -f1) == "$APPLY_SHA256" ]] ||
    fail "the rendered rules changed since the apply: run apply again"
  persist
  list_tables > "$FW/confirmed.list"   # as loaded from /etc/nftables.conf by the unit
  cmp -s "$FW/confirmed.list" "$FW/pending.list" ||
    fail "tables loaded from /etc/nftables.conf differ from the applied ones"
  mv -f "$FW/pending.nft" "$FW/confirmed.nft"
  rm -f "$FW/pending.list"
  echo "$APPLY_SHA256" > "$FW/confirmed.sha256"
  rm -f "$FW/pending.env" "$FW/rolled-back.env"
  changed "confirmed ($APPLY_SHA256)"
  phase_done
}

do_status() {
  if [[ -f $FW/pending.env ]]; then
    say "PENDING since $(date -d "@$(sed -n 's/^APPLIED_DATE=//p' "$FW/pending.env")" '+%F %T %Z')"
    systemctl list-timers --all --no-pager "$TIMER.timer" | sed "s/^/$PHASE  /"
  elif [[ -f $FW/confirmed.sha256 ]]; then
    say "confirmed: $(cat "$FW/confirmed.sha256")"
    if [[ "$(list_tables)" == "$(cat "$FW/confirmed.list")" ]]; then
      say "live tables = confirmed"
    else
      say "live tables DIFFER from the confirmed ones (run apply)"
    fi
  else
    say "never confirmed"
  fi
  [[ -f $FW/rolled-back.env ]] && say "last apply was rolled back (applied $(date -d "@$(sed -n 's/^APPLIED_DATE=//p' "$FW/rolled-back.env")" '+%F %T %Z'))"
  return 0
}

case $ACTION in
  apply) do_apply ;;
  confirm) do_confirm ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, confirm, status)" >&2; exit 2 ;;
esac
