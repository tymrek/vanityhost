#!/usr/bin/env bash
# 04-wireguard: the admin tunnel ([wireguard].interface, default wg0): address, listen
# port, peers; the private key is loaded by PostUp and never appears in the config.
#
# usage: phases/04-wireguard.sh [-c CONFIG] [apply|confirm|status]     (as root)
#
# apply (default)
#   1. Key: [wireguard].private_key_file is created (wg genkey, 0600) if absent; an
#      existing key is never replaced, and no private key is ever printed. The public key
#      is printed: the peers need it.
#   2. Render <if>.conf. If it equals the confirmed one, /etc has it, the unit is enabled
#      and active and the live interface (address, port, public key, peers) is the
#      confirmed one, nothing changes (idempotent).
#   3. Record how the interface was before (unit-managed, up by hand, or absent), arm the
#      PID-1 rollback timer (phases/revert.sh), then bring the interface up from a pending
#      copy (`wg-quick up $WG/pending.d/<if>.conf`). /etc is not written yet.
# confirm
#   Only from a NEW SSH session (phases/revert.sh). Cancels the timer, checks the live
#   interface is the applied one, installs /etc/wireguard/<if>.conf (0600) and a
#   wg-quick@<if> drop-in with an empty ExecReload, then hands the interface to the unit
#   (`wg-quick down`, `systemctl enable --now wg-quick@<if>`: a sub-second bounce that an
#   SSH session over the tunnel survives).
#   Why the drop-in: Debian's unit reloads with `wg syncconf %i <(wg-quick strip %i)`.
#   The stripped config has no PrivateKey (PostUp loads it), so a reload would remove the
#   key and kill the tunnel. With the drop-in, `systemctl reload` is refused; config
#   changes go through this phase (a restart).
# status
#   pending (and the timer), confirmed, or rolled back.
#
# Exit: 0 ok (apply: interface up and pending, or nothing to do) · 1 failed or refused ·
# 2 usage or config error.

PHASE=04-wireguard
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=lib/session.sh
. "$ROOT/lib/session.sh"
# shellcheck source=phases/revert.sh
. "$PHASES_DIR/revert.sh"
phase_init "$@"

WG=$STATE_DIR/wireguard
IF=$VH_WIREGUARD_INTERFACE
UNIT=wg-quick@$IF.service
CONF=/etc/wireguard/$IF.conf
DROPIN=/etc/systemd/system/wg-quick@$IF.service.d/vanityhost.conf
KEY=$VH_WIREGUARD_PRIVATE_KEY_FILE
TIMEOUT=${VH_FIREWALL_CONFIRM_TIMEOUT_S:-120}
REV_DIR=$WG REV_TIMER=vanityhost-wg-rollback REV_TIMEOUT=$TIMEOUT REV_DONE_MSG="previous $IF restored"

live() { # the interface as the kernel has it, or "absent"
  if ! ip link show dev "$IF" >/dev/null 2>&1; then echo "absent"; return; fi
  echo "address: $(ip -o -4 addr show dev "$IF" | awk '{print $4}' | sort | tr '\n' ' ')"
  echo "port:    $(wg show "$IF" listen-port)"
  echo "public:  $(wg show "$IF" public-key)"
  wg show "$IF" allowed-ips | sort | sed 's/^/peer:    /'
}

key() {
  if [[ -s $KEY ]]; then
    [[ $(stat -c '%a %U' "$KEY") == "600 root" ]] || { chmod 0600 "$KEY"; chown root:root "$KEY"; changed "$KEY mode 0600 root"; }
    unchanged "$KEY (existing key kept)"
  else
    install -d -m 0700 "$(dirname "$KEY")"
    (umask 077; wg genkey > "$KEY.new") && mv -f "$KEY.new" "$KEY"
    changed "$KEY generated (0600)"
  fi
  PUB=$(wg pubkey < "$KEY")
  say "public key: $PUB"
}

persist() { # /etc file, drop-in, unit: as a confirmed install leaves them (no restart)
  install_file host "$CONF" 0600 || true
  if install_file host "$DROPIN" 0644; then
    systemctl daemon-reload
    changed "systemd daemon-reload ($UNIT drop-in)"
  fi
  [[ -z $(systemctl show -p ExecReload --value "$UNIT") ]] ||
    fail "$UNIT still has an ExecReload (wg syncconf + wg-quick strip would drop the PostUp key)"
}

unit_state() { echo "$(systemctl is-enabled "$UNIT" 2>/dev/null || true)/$(systemctl is-active "$UNIT" 2>/dev/null || true)"; }

do_apply() {
  revert_busy
  pkg_install wireguard-tools || true
  key
  local src=$RENDER/host$CONF want
  [[ -f $src ]] || fail "not rendered: $CONF"
  want=$(sha256sum < "$src" | cut -d' ' -f1)
  if [[ -f $WG/confirmed.sha256 && $(cat "$WG/confirmed.sha256") == "$want" ]] &&
     [[ $(unit_state) == enabled/active && "$(live)" == "$(cat "$WG/confirmed.live")" ]]; then
    unchanged "$IF live = confirmed ($want)"
    persist
    phase_done
    return
  fi

  local prev
  if [[ $(systemctl is-active "$UNIT" 2>/dev/null || true) == active ]]; then prev=unit
  elif ip link show dev "$IF" >/dev/null 2>&1; then prev=manual
  else prev=none; fi
  install -d -m 0700 "$WG"
  live > "$WG/before.live"
  echo "$prev" > "$WG/rollback.prev"
  [[ $prev != manual || -f $CONF ]] || fail "$IF is up but not from $CONF: can't promise a rollback, refusing"
  changed "saved how $IF was: $prev ($WG/before.live)"

  # The restore commands, used by rollback.sh on the timer and right here if the bring-up
  # fails. $D is expanded where they run, not here.
  # shellcheck disable=SC2016
  local restore='  wg-quick down "$D/pending.d/'"$IF"'.conf" 2>/dev/null || ip link del dev '"$IF"' 2>/dev/null
  case "$(cat "$D/rollback.prev")" in
    unit)   systemctl start '"$UNIT"' ;;
    manual) wg-quick up '"$CONF"' ;;
    none)   ! ip link show dev '"$IF"' >/dev/null 2>&1 ;;
  esac'
  revert_arm "$restore" "$want"
  install -d -m 0700 "$WG/pending.d"
  install -m 0600 "$src" "$WG/pending.d/$IF.conf"
  case $prev in
    unit) systemctl stop "$UNIT" ;;
    manual) wg-quick down "$IF" >/dev/null 2>&1 ;;
  esac
  if ! wg-quick up "$WG/pending.d/$IF.conf" >/dev/null 2>"$WORK/up.err"; then
    sed 's/^/    /' "$WORK/up.err" >&2
    # put it back now rather than in ${TIMEOUT}s
    D=$WG sh -c "$restore" || say "WARNING: restoring $IF ($prev) failed; check by hand"
    revert_disarm
    fail "wg-quick up failed: $IF put back as it was ($prev)"
  fi
  live > "$WG/pending.live"
  changed "$IF up from the pending config: $(grep -c '^peer:' "$WG/pending.live") peer(s), $(sed -n 's/^address: //p' "$WG/pending.live")"
  say "PENDING: confirm from a NEW SSH session within ${TIMEOUT}s:  sudo $0 -c $CONFIG confirm"
  say "done: $N_CHANGED changed, $N_UNCHANGED unchanged (not confirmed yet)"
}

do_confirm() {
  revert_require_new_session
  revert_cancel
  [[ "$(live)" == "$(cat "$WG/pending.live")" ]] ||
    fail "$IF differs from the applied one (changed meanwhile): run apply again"
  local src=$RENDER/host$CONF
  [[ $(sha256sum < "$src" | cut -d' ' -f1) == "$REV_APPLY_SHA256" ]] ||
    fail "the rendered $IF.conf changed since the apply: run apply again"
  persist
  # hand the interface to the unit
  wg-quick down "$WG/pending.d/$IF.conf" >/dev/null 2>&1 || fail "wg-quick down (pending) failed"
  systemctl enable --now "$UNIT" >/dev/null 2>&1 || fail "systemctl enable --now $UNIT"
  changed "$UNIT enabled and started"
  live > "$WG/confirmed.live"
  cmp -s "$WG/confirmed.live" "$WG/pending.live" ||
    fail "$IF from $CONF differs from the applied one"
  echo "$REV_APPLY_SHA256" > "$WG/confirmed.sha256"
  rm -rf "$WG/pending.d" "$WG/pending.live"
  revert_finish
  changed "confirmed ($REV_APPLY_SHA256)"
  phase_done
}

do_status() {
  revert_status
  if [[ -f $WG/confirmed.sha256 ]]; then
    say "confirmed: $(cat "$WG/confirmed.sha256"), unit $(unit_state)"
    if [[ "$(live)" == "$(cat "$WG/confirmed.live")" ]]; then say "live $IF = confirmed"
    else say "live $IF DIFFERS from the confirmed one (run apply)"; fi
  elif [[ ! -f $WG/pending.env ]]; then
    say "never confirmed"
  fi
  live | sed "s/^/$PHASE  /"
}

case $ACTION in
  apply) do_apply ;;
  confirm) do_confirm ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, confirm, status)" >&2; exit 2 ;;
esac
