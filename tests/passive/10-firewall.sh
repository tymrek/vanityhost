#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 10-firewall: the vanityhost nftables tables and the rules the 2026-11-29 findings depend on.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
T=$(nft list ruleset 2>/dev/null)
[[ -n $T ]] || bad "nft list ruleset printed nothing (nft failed?)"
mark
for t in "inet edge" "ip edge_nat" "bridge isolate"; do
  grep -q "^table $t {" <<<"$T" && ok "table $t loaded" || bad "table $t missing"
done
expect 3 "tables"

E=$(nft list table inet edge 2>/dev/null)
grep -q 'hook input priority filter; policy drop;' <<<"$E" && ok "input policy drop" || bad "input policy is not drop"
grep -q 'hook forward priority filter; policy drop;' <<<"$E" && ok "forward policy drop" || bad "forward policy is not drop"
grep -q 'log prefix "TELESCOPE: "' <<<"$E" && ok "telescope logging" || bad "no TELESCOPE log rule"
I=$(nft list table bridge isolate 2>/dev/null)
grep -q "tcp dport $VH_LOGGING_PORT accept" <<<"$I" && ok "isolate: containers -> logmon:$VH_LOGGING_PORT allowed" || bad "isolate: no logmon rule"
grep -q 'meta pkttype { broadcast, multicast } drop' <<<"$I" && ok "isolate: broadcast/multicast dropped unlogged" || bad "isolate: no pkttype drop"
grep -q 'log prefix "FWD-DROP: "' <<<"$I" && ok "isolate: everything else logged FWD-DROP" || bad "isolate: no FWD-DROP log"
grep -q "ip daddr $VH_ROLES_CANARY_BACKNET_IP accept" <<<"$I" && ok "isolate: backnet -> canary allowed" || bad "isolate: no canary rule"
[[ $(grep -c "ip saddr $VH_ROLES_CANARY_BACKNET_IP .*log prefix \"CANARY-OUT: \"" <<<"$E") -eq 2 ]] && ok "canary IPv4 egress logged (input and forward)" || bad "CANARY-OUT rules missing (IPv4)"
# SR-18: its IPv6 by its fixed MAC (log + drop in input and forward); the eth0 MAC itself: 20-access
[[ $(grep -c "ether saddr $VH_ROLES_CANARY_HWADDR meta nfproto ipv6 .*log prefix \"CANARY-OUT: \"" <<<"$E") -eq 2 ]] && ok "canary IPv6 egress logged by its MAC (input and forward, SR-18)" || bad "CANARY-OUT rules missing (IPv6 by MAC $VH_ROLES_CANARY_HWADDR)"
if on honey; then
  grep -q 'log prefix "HONEY-OUT: "' <<<"$E" && ok "honeypot egress logged (HONEY-OUT)" || bad "no HONEY-OUT rule"
  grep -q 'tcp flags & (syn | ack) != syn drop' <<<"$E" && ok "honeypot stale replies dropped unlogged" || bad "no stale-reply rule"
else skip "honey not enabled"; fi
if on ns; then
  grep -q 'ip saddr @dns_secondaries' <<<"$E" && ok "port 53 only from the DNS secondaries (no reflection)" || bad "DNS not restricted to the secondaries"
else skip "ns not enabled"; fi
if [[ ! -r /etc/nftables.conf ]]; then bad "/etc/nftables.conf missing"
elif grep -qE '^[^#]*flush ruleset' /etc/nftables.conf; then bad "/etc/nftables.conf flushes the whole ruleset"
else ok "no flush ruleset (Incus keeps its tables)"; fi
check "nftables.service enabled" systemctl is-enabled --quiet nftables.service
# Decision #6 (role template): the backnet's dnsmasq refuses rebinding answers (05-incus)
rd=$(incus network get "${VH_BACKNET_BRIDGE:-x}" raw.dnsmasq 2>/dev/null)
grep -qx 'stop-dns-rebind' <<<"$rd" && grep -qx "rebind-domain-ok=/${VH_SITE_DOMAIN:-x}/" <<<"$rd" &&
  ok "backnet dnsmasq: stop-dns-rebind (the site's domain excepted)" || bad "backnet dnsmasq has no stop-dns-rebind (raw.dnsmasq: ${rd:-unset})"
# SR-16: no DNS server for the honeypot (05-incus: dns.mode=none, raw.dnsmasq port=0); the
# control: dnsmasq's DHCP socket on the same address is seen
if [[ ${VH_ROLES_HONEY_ENABLED:-0} == 1 ]]; then
  hip=${VH_HONEYNET_HOST_IP:-}
  if [[ -z $hip ]]; then bad "no [honeynet].host_ip: can't check the honeynet's DNS"
  elif ! ss -Hlnup | grep -q 'dnsmasq'; then bad "no dnsmasq socket seen at all: the honeynet DNS check would prove nothing"
  elif ss -Hlnu "src $hip:53" | grep -q . || ss -Hlnt "src $hip:53" | grep -q .; then bad "something listens on the honeynet's $hip:53 (SR-16)"
  else ok "nothing serves DNS on the honeynet ($hip:53)"; fi
fi
done_
