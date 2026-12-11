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
# addendum 7: a bounded DHCP pool, and no container leases from it (each has a fixed address
# outside it), so a container launched without one can't take a reserved address
mark
ip2n() { local IFS=.; read -r a b c d <<<"$1"; echo $(( (a << 24) + (b << 16) + (c << 8) + d )); }
pools=("$VH_BACKNET_BRIDGE=$VH_BACKNET_DHCP_RANGE")
on honey && pools+=("$VH_HONEYNET_BRIDGE=$VH_HONEYNET_DHCP_RANGE")
for br in "${pools[@]}"; do
  b=${br%%=*} want=${br#*=}
  have=$(incus network get "$b" ipv4.dhcp.ranges)
  [[ -n $want && $have == "$want" ]] && ok "$b: DHCP pool $have" || bad "$b: ipv4.dhcp.ranges '${have:-unset}', want '$want' (re-run 05-incus)"
  lo=$(ip2n "${want%-*}") hi=$(ip2n "${want#*-}") dyn=""
  while read -r c; do
    [[ -n $c ]] || continue
    [[ $(incus config device get "$c" eth0 network 2>/dev/null) == "$b" ]] || continue
    a=$(incus config device get "$c" eth0 ipv4.address 2>/dev/null || true)
    if [[ -z $a ]]; then dyn+=" $c(no fixed address)"
    elif (( $(ip2n "$a") >= lo && $(ip2n "$a") <= hi )); then dyn+=" $c($a)"; fi
  done < <(incus list -f csv -c n)
  [[ -z $dyn ]] && ok "$b: every container has a fixed address outside the pool" || bad "$b: containers in or from the DHCP pool:$dyn"
done
expect "$(( 2 * ${#pools[@]} ))" "DHCP pool checks"
# 2026-12-11: NoNewPrivileges in effect (the process's own view) for rsyslog in every container,
# caddy in www, named in ns: the lxc generator's zzz-lxc-service.conf turns it off, the render's
# zzzz-sandbox.conf puts it back (docs/security.md#nonewprivileges-in-containers)
mark
nnp_rows=()
for c in $(containers); do nnp_rows+=("$(ctname "$c") rsyslog.service"); done
on www && nnp_rows+=("$VH_CT_WWW caddy.service")
on ns && nnp_rows+=("$VH_CT_NS named.service")
for r in "${nnp_rows[@]}"; do
  read -r c u <<<"$r"
  pid=$(incus exec "$c" -- systemctl show -p MainPID --value "$u" 2>/dev/null)
  # shellcheck disable=SC2016  # awk's $2
  nnp=$(incus exec "$c" -- awk '/^NoNewPrivs:/ {print $2}' "/proc/${pid:-0}/status" 2>/dev/null)
  [[ ${pid:-0} != 0 && $nnp == 1 ]] && ok "$c: $u runs with NoNewPrivs 1 (pid $pid)" || bad "$c: $u pid '${pid:-?}' NoNewPrivs '${nnp:-?}' (zzzz-sandbox.conf missing, or not restarted since)"
done
expect "${#nnp_rows[@]}" "NoNewPrivileges in the core containers"
# 2026-12-11: anti-spoofing on every NIC of every container (core and manifest roles):
# mac_filtering and ipv4_filtering (Incus), and bridge isolate's IPv6 drop in the loaded
# ruleset (docs/security.md#anti-spoofing)
mark
nics=$(incus query /1.0/instances?recursion=1 2>/dev/null | python3 -I -c '
import json, sys
for i in json.load(sys.stdin):
    if i["type"] != "container":
        continue
    for d, v in sorted(i["expanded_devices"].items()):
        if v.get("type") == "nic":
            k = [x for x in ("mac", "ipv4") if v.get(f"security.{x}_filtering") != "true"]
            print(i["name"], d, v.get("network", "?"), ",".join(k) or "-")' 2>/dev/null)
n=0
while read -r c d net miss; do
  [[ -n $c ]] || continue
  n=$((n + 1))
  [[ $miss == - ]] && ok "$c: $d ($net) mac and ipv4 filtering on" || bad "$c: $d ($net) filtering off for: $miss (07-roles: ct_nic_filter)"
done <<<"$nics"
[[ $n -gt 0 ]] || bad "no container NIC listed: the anti-spoofing check proved nothing"
# the first rule of bridge isolate's forward chain drops every IPv6 frame between containers
first=$(nft list chain bridge isolate forward 2>/dev/null | grep -vE '^\s*(#|$|table|chain|type|\})' | head -n 1 | sed 's/^\s*//; s/packets [0-9]* bytes [0-9]*/packets N bytes N/')
[[ $first == "ether type ip6 counter packets N bytes N drop" ]] && ok "bridge isolate: every IPv6 frame between containers dropped (first rule, counted)" ||
  bad "bridge isolate's first forward rule is '$first', not the IPv6 drop"
expect "$(( $(grep -c . <<<"$nics") + 1 ))" "anti-spoofing on container NICs"
mark
for u in incus-user.socket incus-user.service; do
  [[ $(systemctl is-enabled "$u" 2>/dev/null) == masked ]] && ok "$u masked" || bad "$u not masked"
done
expect 2 "incus-user units"
done_
