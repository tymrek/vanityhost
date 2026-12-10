#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 30-containers: every role container running, on the right bridge, and the bridges as designed.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
mark
for c in $(containers); do
  [[ $(incus list "$(ctname "$c")" -f csv -c s 2>/dev/null) == RUNNING ]] && ok "$c running" || bad "$c not running"
done
expect "$(wc -w <<<"$VH_ROLES")" "containers running ([roles] enabled)"
[[ $(incus network get "$VH_BACKNET_BRIDGE" ipv6.address) == none ]] && ok "$VH_BACKNET_BRIDGE: no IPv6" || bad "$VH_BACKNET_BRIDGE has IPv6"
want_nat=$([[ $VH_BACKNET_NAT == 1 ]] && echo true || echo false)
[[ $(incus network get "$VH_BACKNET_BRIDGE" ipv4.nat) == "$want_nat" ]] && ok "$VH_BACKNET_BRIDGE: NAT $want_nat" || bad "$VH_BACKNET_BRIDGE NAT"
if on honey; then
  [[ $(incus network get "$VH_HONEYNET_BRIDGE" ipv4.nat) == false ]] && ok "$VH_HONEYNET_BRIDGE: NAT off (source addresses stay real)" || bad "$VH_HONEYNET_BRIDGE has NAT"
  [[ $(incus config device get "$VH_CT_HONEY" eth0 network) == "$VH_HONEYNET_BRIDGE" ]] && ok "honey on $VH_HONEYNET_BRIDGE" || bad "honey not on $VH_HONEYNET_BRIDGE"
fi
[[ $(incus config device get "$VH_CT_CANARY" eth0 ipv4.address) == "$VH_ROLES_CANARY_BACKNET_IP" ]] && ok "canary at $VH_ROLES_CANARY_BACKNET_IP" || bad "canary address"
mark
for u in incus-user.socket incus-user.service; do
  [[ $(systemctl is-enabled "$u" 2>/dev/null) == masked ]] && ok "$u masked" || bad "$u not masked"
done
expect 2 "incus-user units"
done_
