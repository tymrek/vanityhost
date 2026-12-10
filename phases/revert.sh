# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# shellcheck disable=SC2034  # REV_APPLY_SHA256 is set for the phase that sources this file
# phases/revert.sh: apply now, confirm from a new SSH session, or roll back on a timer.
# Shared by the phases that can lock people out (03-firewall, 04-wireguard). Sourced
# after phases/lib.sh and lib/session.sh.
#
# The phase sets, before calling anything here:
#   REV_DIR      state directory (root-only), e.g. /var/lib/vanityhost/firewall
#   REV_TIMER    transient unit name for the rollback timer
#   REV_TIMEOUT  seconds until the rollback fires
#   REV_DONE_MSG what the rollback log line says it restored
#
#   revert_busy                 fail if an unconfirmed apply is still pending
#   revert_arm BODY SHA         write $REV_DIR/rollback.sh around the shell commands in
#                               BODY, arm `systemd-run --on-active=$REV_TIMEOUT` (PID 1,
#                               independent of the SSH session), record pending.env
#   revert_disarm               the apply itself failed: stop the timer, drop pending.env
#   revert_require_new_session  confirm side: the caller is in a NEW SSH session (sshd
#                               started after the apply by uptime, not the applying sshd
#                               pid, another audit session); sets REV_APPLY_SHA256
#   revert_cancel               stop the timer; fail if the rollback ran or is running
#   revert_finish               drop pending.env and rolled-back.env (after a confirm)
#   revert_status               pending (with the timer) / rolled back
#
# rollback.sh, on success, renames pending.env to rolled-back.env, removes the other
# pending.* files and logs at auth.warning (forwarded to logmon); on failure it logs at
# auth.crit. Tag: vanityhost-<phase>. Both lines name their runbook entry
# (docs/runbook.md#rollback-<phase> / #rollback-failed).

revert_timer_state() { systemctl is-active "$REV_TIMER.timer" 2>/dev/null || true; }
revert_uptime() { awk '{print int($1)}' /proc/uptime; }
revert_proc_start() { # PID -> its start, in seconds since boot (field 22 of /proc/PID/stat)
  local rest
  rest=$(sed 's/^.*) //' "/proc/$1/stat") || return 1
  awk -v hz="$(getconf CLK_TCK)" '{print int($20 / hz)}' <<<"$rest"
}

revert_busy() {
  [[ $(revert_timer_state) != active ]] ||
    fail "an unconfirmed apply is pending ($REV_DIR/pending.env): confirm it from a new SSH session, or wait for the rollback"
}

revert_arm() { # BODY SHA
  local body=$1 sha=$2 tag=vanityhost-${PHASE#*-} now sid
  install -d -m 0700 "$REV_DIR"
  cat > "$REV_DIR/rollback.sh" <<EOF
#!/bin/sh
# Written by phases/$PHASE.sh apply. Run by $REV_TIMER.timer from PID 1 if no confirm
# came within ${REV_TIMEOUT}s.
D=$REV_DIR
restore() {
$body
}
if restore; then
  mv -f "\$D/pending.env" "\$D/rolled-back.env" 2>/dev/null
  rm -rf "\$D"/pending.*
  logger -p auth.warning -t $tag "$PHASE not confirmed within ${REV_TIMEOUT}s: $REV_DONE_MSG (see docs/runbook.md#rollback-${PHASE#*-})"
else
  logger -p auth.crit -t $tag "$PHASE rollback FAILED (\$D/rollback.sh) (see docs/runbook.md#rollback-failed)"
  exit 1
fi
EOF
  chmod 0700 "$REV_DIR/rollback.sh"
  sh -n "$REV_DIR/rollback.sh" || fail "rollback script has a syntax error: refusing to apply"

  vh_session
  now=$(revert_uptime)
  sid=$(cat /proc/self/sessionid 2>/dev/null || echo unknown)
  systemctl stop "$REV_TIMER.timer" "$REV_TIMER.service" >/dev/null 2>&1 || true
  systemctl reset-failed "$REV_TIMER.timer" "$REV_TIMER.service" >/dev/null 2>&1 || true
  systemd-run --quiet --collect --unit="$REV_TIMER" --on-active="${REV_TIMEOUT}s" \
    --timer-property=AccuracySec=1s /bin/sh "$REV_DIR/rollback.sh" || fail "systemd-run: could not arm the rollback timer"
  [[ $(revert_timer_state) == active ]] || fail "rollback timer not active: nothing applied"
  printf 'APPLIED_UPTIME=%s\nAPPLIED_DATE=%s\nAPPLY_SID=%s\nAPPLY_SSHD_PID=%s\nAPPLY_SHA256=%s\n' \
    "$now" "$(date +%s)" "$sid" "${VH_SESSION_SSHD_PID:-}" "$sha" > "$REV_DIR/pending.env"
  changed "rollback armed: $REV_TIMER.timer fires in ${REV_TIMEOUT}s (PID 1, independent of this session)"
}

revert_disarm() {
  systemctl stop "$REV_TIMER.timer" >/dev/null 2>&1 || true
  rm -rf "$REV_DIR"/pending.*
}

revert_require_new_session() {
  if [[ ! -f $REV_DIR/pending.env ]]; then
    [[ -f $REV_DIR/rolled-back.env ]] && fail "nothing to confirm: the last apply was rolled back (run apply again)"
    fail "nothing to confirm: no pending apply"
  fi
  local APPLIED_UPTIME APPLY_SID APPLY_SSHD_PID APPLY_SHA256 sid started
  # shellcheck disable=SC1091
  . "$REV_DIR/pending.env"
  vh_session
  [[ $VH_SESSION_KIND == ssh && -n $VH_SESSION_SSHD_PID ]] ||
    fail "confirm must run in a NEW SSH session (this one: $VH_SESSION_KIND, via $VH_SESSION_METHOD)"
  sid=$(cat /proc/self/sessionid 2>/dev/null || echo unknown)
  [[ $VH_SESSION_SSHD_PID != "$APPLY_SSHD_PID" ]] ||
    fail "this is the SSH connection that applied: open a new one and confirm there"
  [[ $sid != "$APPLY_SID" ]] ||
    fail "this is the login session that applied: log in again (a new SSH connection) and confirm there"
  started=$(revert_proc_start "$VH_SESSION_SSHD_PID") || fail "can't read the start time of sshd pid $VH_SESSION_SSHD_PID"
  [[ $started -ge $APPLIED_UPTIME ]] ||
    fail "this SSH session started $(( APPLIED_UPTIME - started ))s before the apply: it proves nothing about new connections; open a new one"
  say "session: new SSH connection from ${VH_SESSION_SOURCE:-?} (sshd pid $VH_SESSION_SSHD_PID, started $(( started - APPLIED_UPTIME ))s after the apply)"
  REV_APPLY_SHA256=$APPLY_SHA256
}

revert_cancel() {
  case $(systemctl is-active "$REV_TIMER.service" 2>/dev/null || true) in
    active|activating) fail "the rollback is running right now: run apply again" ;;
  esac
  systemctl stop "$REV_TIMER.timer" >/dev/null 2>&1 || true
  [[ $(revert_timer_state) != active ]] || fail "could not stop $REV_TIMER.timer"
  [[ -f $REV_DIR/pending.env ]] || fail "rolled back meanwhile: run apply again"
  changed "rollback timer cancelled"
}

revert_finish() { rm -f "$REV_DIR/pending.env" "$REV_DIR/rolled-back.env"; }

revert_status() {
  local d
  if [[ -f $REV_DIR/pending.env ]]; then
    d=$(sed -n 's/^APPLIED_DATE=//p' "$REV_DIR/pending.env")
    say "PENDING since $(date -d "@$d" '+%F %T %Z')"
    systemctl list-timers --all --no-pager "$REV_TIMER.timer" | sed "s/^/$PHASE  /"
  fi
  if [[ -f $REV_DIR/rolled-back.env ]]; then
    d=$(sed -n 's/^APPLIED_DATE=//p' "$REV_DIR/rolled-back.env")
    say "last apply was rolled back (applied $(date -d "@$d" '+%F %T %Z'))"
  fi
  return 0
}
