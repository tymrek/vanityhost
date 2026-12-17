#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 60-services: each role answers on its own address (from the host, over the backnet).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
if on www; then
  h=$(curl -sk -o /dev/null -D - --max-time 8 --resolve "www.$VH_SITE_DOMAIN:443:$VH_ROLES_WWW_BACKNET_IP" "https://www.$VH_SITE_DOMAIN/selftest-$$" 2>/dev/null)
  # what the config asks for: HSTS when [site.headers] has it; the Server header stripped
  # ([site].strip_server_header) or Caddy's own, as on any stock Caddy host
  if [[ -n ${VH_SITE_HEADERS_STRICT_TRANSPORT_SECURITY:-} ]]; then
    hsts=yes; grep -qi '^strict-transport-security:' <<<"$h" || hsts=no
  else hsts=n/a; fi
  if [[ ${VH_SITE_STRIP_SERVER_HEADER:-0} == 1 ]]; then
    want="no Server header"; ! grep -qi '^server:' <<<"$h" && srv=ok || srv=no
  else
    want="Server: Caddy"; grep -qi '^server: *caddy' <<<"$h" && srv=ok || srv=no
  fi
  [[ -n $h && $hsts != no && $srv == ok ]] &&
    ok "www: https answers (a 404 too); HSTS $hsts; $want" || bad "www: https or its headers (HSTS $hsts; want $want: $srv)"
  # a missing page is a 404: a 403 means Caddy can't read web_root (a restore once left it
  # 0750 root:root, 2026-12-03, and the headers above still looked right)
  code=$(head -n 1 <<<"$h" | awk '{print $2}')
  [[ $code == 404 ]] && ok "www: a missing page is 404 (Caddy reads web_root)" || bad "www: a missing page answered '${code:-nothing}', not 404"
  ct www runuser -u caddy -- test -r "$VH_SITE_WEB_ROOT" -a -x "$VH_SITE_WEB_ROOT" 2>/dev/null &&
    ok "www: the caddy user can read $VH_SITE_WEB_ROOT" || bad "www: the caddy user can't read $VH_SITE_WEB_ROOT"
  [[ $(ct www caddy version 2>/dev/null | awk '{print $1}' | sed 's/^v//') == 2.6.* ]] && ok "www: Debian's caddy 2.6" || bad "www: caddy isn't 2.6"
  # the apex redirect (2026-12-16, neon's review finding 6): its 301 carries every security
  # header the site carries (the site's own answer above is the reference, so this can't pass
  # by both lacking them) and, with strip_server_header, no Server header
  if [[ -n ${VH_SITE_CANONICAL:-} && ${VH_SITE_APEX_REDIRECT:-1} == 1 ]]; then
    a=$(curl -sk -o /dev/null -D - --max-time 8 --resolve "$VH_SITE_DOMAIN:443:$VH_ROLES_WWW_BACKNET_IP" "https://$VH_SITE_DOMAIN/selftest-$$" 2>/dev/null)
    miss="" n=0
    for hd in strict-transport-security x-content-type-options referrer-policy; do
      grep -qi "^$hd:" <<<"$h" || continue
      n=$((n + 1)); grep -qi "^$hd:" <<<"$a" || miss+=" $hd"
    done
    srv=ok; [[ ${VH_SITE_STRIP_SERVER_HEADER:-0} == 1 ]] && grep -qi '^server:' <<<"$a" && srv="a Server header"
    [[ $(head -n 1 <<<"$a" | awk '{print $2}') == 301 && $n -gt 0 && -z $miss && $srv == ok ]] &&
      grep -qi "^location: https://$VH_SITE_CANONICAL.$VH_SITE_DOMAIN/selftest-$$" <<<"$a" &&
      ok "www: the apex 301 -> https://$VH_SITE_CANONICAL.$VH_SITE_DOMAIN carries the site's $n security headers, no Server header" ||
      bad "www: the apex redirect: $(head -n 1 <<<"$a" | tr -d '\r'); missing:${miss:- none} of the site's $n headers; $srv"
  else skip "www: no apex redirect configured"; fi
else skip "www not enabled"; fi
if on ns; then
  want=$(ct ns cat "/var/lib/bind/db.$VH_SITE_DOMAIN" 2>/dev/null | awk '/SOA/ {f=1} f && /[0-9]{10}/ {match($0, /[0-9]{10}/); print substr($0, RSTART, 10); exit}')
  got=$(dig +short +time=3 +tries=1 @"$VH_ROLES_NS_BACKNET_IP" "$VH_SITE_DOMAIN" SOA 2>/dev/null | awk '{print $3}')
  [[ -n $got && $got == "$want" ]] && ok "ns: serves $VH_SITE_DOMAIN, serial $got (the installed zone's)" || bad "ns: serves serial '$got', the installed zone has '$want'"
else skip "ns not enabled"; fi
oc_ports() { # CONTAINER PORT...: OpenCanary listening on each (no port at all is a FAIL)
  local c=$1 p miss="" n=0; shift
  [[ $# -gt 0 ]] || { bad "$c: no ports configured to check"; return; }
  runs "$c" || { bad "$c: doesn't answer a command"; return; }
  for p in "$@"; do ct "$c" ss -Hltn "sport = :$p" | grep -q . || miss+=" $p"; n=$((n + 1)); done
  [[ $n -eq $# && -z $miss ]] && ok "$c: listening on $*" || bad "$c: not listening on$miss"
}
# shellcheck disable=SC2086  # one port per word
oc_ports canary $VH_CANARY_PORTS
if on honey; then
  # shellcheck disable=SC2086
  oc_ports honey $VH_HONEY_PORTS
else skip "honey not enabled"; fi
if on znc; then
  ct znc ss -Hltn "sport = :$VH_ROLES_ZNC_PORT" | grep -q . && ok "znc listening on $VH_ROLES_ZNC_PORT" || bad "znc not listening"
else skip "znc not enabled"; fi
# NoNewPrivileges in effect, in systemd's view and the process's own (/proc/PID/status): the
# image's lxc generator turns it off for every service (zzz-lxc-service.conf); render's
# zzzz-sandbox.conf drop-in puts the unit's own setting back (fix set 2026-12-10-nnp)
nnp() { # ROLE UNIT
  local s pid v
  s=$(ct "$1" systemctl show -p NoNewPrivileges --value "$2" 2>/dev/null)
  pid=$(ct "$1" systemctl show -p MainPID --value "$2" 2>/dev/null)
  # shellcheck disable=SC2016  # awk's $2
  v=$(ct "$1" awk '/^NoNewPrivs:/ {print $2}' "/proc/${pid:-0}/status" 2>/dev/null)
  [[ $s == yes && ${pid:-0} != 0 && $v == 1 ]] && ok "$1: $2 runs with NoNewPrivileges (pid $pid)" ||
    bad "$1: $2 NoNewPrivileges=${s:-?}, the process's NoNewPrivs=${v:-?} (pid ${pid:-?}; the zzzz-sandbox.conf drop-in)"
}
nnp logmon defcon.service
if on znc; then nnp znc znc.service; else skip "znc not enabled (NoNewPrivileges)"; fi
done_
