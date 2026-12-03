#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 60-services: each role answers on its own address (from the host, over the backnet).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
if on www; then
  h=$(curl -sk -o /dev/null -D - --max-time 8 --resolve "www.$VH_SITE_DOMAIN:443:$VH_ROLES_WWW_BACKNET_IP" "https://www.$VH_SITE_DOMAIN/selftest-$$" 2>/dev/null)
  grep -qi '^strict-transport-security:' <<<"$h" && ! grep -qi '^server:' <<<"$h" &&
    ok "www: https answers (a 404 too) with HSTS and no Server header" || bad "www: https or its headers"
  [[ $(ct www caddy version 2>/dev/null | awk '{print $1}' | sed 's/^v//') == 2.6.* ]] && ok "www: Debian's caddy 2.6" || bad "www: caddy isn't 2.6"
else skip "www not enabled"; fi
if on ns; then
  want=$(ct ns cat "/var/lib/bind/db.$VH_SITE_DOMAIN" 2>/dev/null | awk '/SOA/ {f=1} f && /[0-9]{10}/ {match($0, /[0-9]{10}/); print substr($0, RSTART, 10); exit}')
  got=$(dig +short +time=3 +tries=1 @"$VH_ROLES_NS_BACKNET_IP" "$VH_SITE_DOMAIN" SOA 2>/dev/null | awk '{print $3}')
  [[ -n $got && $got == "$want" ]] && ok "ns: serves $VH_SITE_DOMAIN, serial $got (the installed zone's)" || bad "ns: serves serial '$got', the installed zone has '$want'"
else skip "ns not enabled"; fi
oc_ports() { # CONTAINER PORT...: OpenCanary listening on each
  local c=$1 p miss=""; shift
  for p in "$@"; do ct "$c" ss -Hltn "sport = :$p" | grep -q . || miss+=" $p"; done
  [[ -z $miss ]] && ok "$c: listening on $*" || bad "$c: not listening on$miss"
}
oc_ports canary "$VH_CANARY_SERVICES_SSH_PORT" "$VH_CANARY_SERVICES_HTTP_PORT" 445 "$VH_CANARY_SERVICES_MYSQL_PORT"
if on honey; then
  # shellcheck disable=SC2046  # one port per word
  oc_ports honey $(python3 -I -c 'import sys, tomllib
c = tomllib.load(open(sys.argv[1], "rb"))
print(" ".join(str(s["port"]) for s in c["honey"]["services"].values() if s.get("enabled")))' "$CONFIG")
else skip "honey not enabled"; fi
if on znc; then
  ct znc ss -Hltn "sport = :$VH_ROLES_ZNC_PORT" | grep -q . && ok "znc listening on $VH_ROLES_ZNC_PORT" || bad "znc not listening"
else skip "znc not enabled"; fi
done_
