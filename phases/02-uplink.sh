#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 02-uplink: the secondary public addresses on the uplink NIC ([uplink].interface).
#
# usage: phases/02-uplink.sh [-c CONFIG] [apply|confirm|status]     (as root)
#
# The primary is never touched: the NIC is never taken down, its primary address and the
# default route are never changed, and nothing runs ifup/ifdown or restarts networking.
# Guard, checked by apply and again by confirm: the primary stanza of the rendered
# /etc/network/interfaces must be identical to what's running: the same interface,
# [uplink].host_ip/<prefix> as its primary (not secondary) address, and the default route
# via [uplink].gateway on it. Otherwise the phase refuses.
#
# apply (default)
#   Desired secondaries = every other `address` of that interface in the rendered file
#   (the per-role public addresses and [wireguard].endpoint_ip). Adds the missing ones
#   with `ip addr add`, removes addresses inside [uplink].block that the file doesn't list
#   (never the primary), under the PID-1 rollback timer (phases/revert.sh), which puts the
#   previous set back. /etc/network/interfaces is not written yet.
#   Idempotent when the live set, /etc/network/interfaces and the confirmed rules agree.
# confirm
#   Only from a NEW SSH session. Cancels the timer, checks the live set is the applied
#   one, re-checks the primary stanza, writes /etc/network/interfaces (used at the next
#   boot; nothing is reloaded now) and records the phase.
# status
#   pending / confirmed / rolled back, and the live addresses.
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=02-uplink
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=lib/session.sh
. "$ROOT/lib/session.sh"
# shellcheck source=phases/revert.sh
. "$PHASES_DIR/revert.sh"
phase_init "$@"

UP=$STATE_DIR/uplink
IF=$VH_UPLINK_INTERFACE
BLOCK=$VH_UPLINK_BLOCK
IFACES=/etc/network/interfaces
TIMEOUT=${VH_FIREWALL_CONFIRM_TIMEOUT_S:-120}
REV_DIR=$UP REV_TIMER=vanityhost-uplink-rollback REV_TIMEOUT=$TIMEOUT REV_DONE_MSG="previous addresses on $IF restored"
SRC=$RENDER/host$IFACES

# rendered file -> "PRIMARY<TAB>GATEWAY" on line 1, then one secondary CIDR per line
parse_rendered() {
  awk -v ifn="$IF" '
    $1 == "iface" { cur = ($2 == ifn && $3 == "inet" && $4 == "static") }
    cur && $1 == "address" { if (!p) p = $2; else sec[++n] = $2 }
    cur && $1 == "gateway" && !g { g = $2 }
    END { print p "\t" g; for (i = 1; i <= n; i++) print sec[i] }' "$SRC"
}

live_block() { # addresses on $IF inside the block, sorted, with "primary"/"secondary"
  local a flag
  while read -r a flag; do
    python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_interface(sys.argv[1]).ip not in ipaddress.ip_network(sys.argv[2]))' "$a" "$BLOCK" &&
      echo "$a $flag"
  done < <(ip -o -4 addr show dev "$IF" | awk '{f = "primary"; for (i = 5; i <= NF; i++) if ($i == "secondary") f = "secondary"; print $4, f}') | sort
}

check_primary() { # the rendered primary stanza must be what's running
  local want_p want_g
  IFS=$'\t' read -r want_p want_g < <(parse_rendered | head -n1)
  [[ -n $want_p && -n $want_g ]] || fail "rendered $IFACES has no static stanza with address and gateway for $IF"
  [[ $want_p == "$VH_UPLINK_HOST_IP/"* ]] || fail "rendered primary $want_p is not [uplink].host_ip"
  ip link show dev "$IF" >/dev/null 2>&1 || fail "$IF does not exist"
  grep -qx "$want_p primary" < <(live_block) ||
    fail "$want_p is not the running primary address of $IF: this phase never changes the primary (refusing)"
  local gw
  gw=$(ip -4 route show default dev "$IF" | awk '$1 == "default" && $2 == "via" {print $3; exit}')
  [[ $gw == "$want_g" ]] ||
    fail "the default route via $IF is '${gw:-none}', the rendered stanza says $want_g: refusing"
  say "primary stanza = running: $IF $want_p, default via $want_g"
}

desired() { parse_rendered | tail -n +2 | sort -u; }
live_secondaries() { live_block | awk '$2 == "secondary" {print $1}' | sort -u; }
live_extra_primary() { live_block | awk -v p="$VH_UPLINK_HOST_IP" '$2 == "primary" && $1 !~ "^"p"/" {print $1}'; }

ifupdown_guard() {
  dpkg-query -W -f='${Status}' ifupdown 2>/dev/null | grep -q 'install ok installed' ||
    fail "ifupdown is not installed: this phase writes $IFACES for it (refusing)"
}

do_apply() {
  revert_busy
  ifupdown_guard
  [[ -f $SRC ]] || fail "not rendered: $IFACES"
  check_primary
  [[ -z $(live_extra_primary) ]] || fail "another primary address inside $BLOCK on $IF: $(live_extra_primary | tr '\n' ' ')"
  local want add=() del=() a
  want=$(sha256sum < "$SRC" | cut -d' ' -f1)
  mapfile -t add < <(comm -23 <(desired) <(live_secondaries))
  mapfile -t del < <(comm -13 <(desired) <(live_secondaries))
  if [[ ${#add[@]} -eq 0 && ${#del[@]} -eq 0 && -f $UP/confirmed.sha256 &&
        $(cat "$UP/confirmed.sha256") == "$want" ]] && cmp -s "$SRC" "$IFACES"; then
    unchanged "$IF secondaries = confirmed: $(desired | tr '\n' ' ')"
    install_file host "$IFACES" 0644 || true
    phase_done
    return
  fi

  install -d -m 0700 "$UP"
  live_block > "$UP/before.live"
  # the rollback undoes exactly what this apply does: delete what it adds, re-add what it removes
  local body=""
  for a in "${add[@]}"; do body+="  ip addr del $a dev $IF 2>/dev/null"$'\n'; done
  for a in "${del[@]}"; do body+="  ip addr add $a dev $IF 2>/dev/null"$'\n'; done
  body+="  true"
  revert_arm "$body" "$want"
  for a in "${add[@]}"; do
    ip addr add "$a" dev "$IF" || { D=$UP sh -c "$body"; revert_disarm; fail "ip addr add $a failed: put back"; }
    changed "added $a on $IF"
  done
  for a in "${del[@]}"; do
    ip addr del "$a" dev "$IF" || { D=$UP sh -c "$body"; revert_disarm; fail "ip addr del $a failed: put back"; }
    changed "removed $a from $IF (not in the config)"
  done
  [[ ${#add[@]} -gt 0 || ${#del[@]} -gt 0 ]] || unchanged "$IF secondaries already as configured (the file is new)"
  live_block > "$UP/pending.live"
  check_primary
  say "PENDING: confirm from a NEW SSH session within ${TIMEOUT}s:  sudo $0 -c $CONFIG confirm"
  say "done: $N_CHANGED changed, $N_UNCHANGED unchanged (not confirmed yet)"
}

do_confirm() {
  revert_require_new_session
  revert_cancel
  [[ "$(live_block)" == "$(cat "$UP/pending.live")" ]] ||
    fail "addresses on $IF differ from the applied ones (changed meanwhile): run apply again"
  [[ $(sha256sum < "$SRC" | cut -d' ' -f1) == "$REV_APPLY_SHA256" ]] ||
    fail "the rendered $IFACES changed since the apply: run apply again"
  check_primary
  install_file host "$IFACES" 0644 || true
  echo "$REV_APPLY_SHA256" > "$UP/confirmed.sha256"
  live_block > "$UP/confirmed.live"
  rm -f "$UP/pending.live"
  revert_finish
  changed "confirmed ($REV_APPLY_SHA256)"
  phase_done
}

do_status() {
  revert_status
  if [[ -f $UP/confirmed.sha256 ]]; then
    say "confirmed: $(cat "$UP/confirmed.sha256")"
  elif [[ ! -f $UP/pending.env ]]; then
    say "never confirmed"
  fi
  live_block | sed "s/^/$PHASE  live: /"
}

case $ACTION in
  apply) do_apply ;;
  confirm) do_confirm ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, confirm, status)" >&2; exit 2 ;;
esac
