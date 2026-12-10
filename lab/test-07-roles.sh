#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-07-roles.sh: the 07-roles lab cases, each starting from snapshot 06-logmon.
#
# usage: lab/test-07-roles.sh [CASE...]      CASE = 1 to 9 (default: all)
#   1  normal run, then behaviour, from crash through lab/route-guard.sh:
#      www   https on its public address (Caddy's local CA in the lab): HSTS, no Server
#            header; the apex redirects to www; Debian's caddy 2.6.x; the access log
#            reaches logmon (www/caddy-access.log)
#      ns    SOA from crash (a configured secondary in the lab) with the rendered serial;
#            AXFR to crash works
#      honey FTP banner on its public address, its HTTP page GET / is a 200; the event reaches logmon
#            (honey/opencanary.log); OpenCanary's venv is Python 3.13 and opencanary
#            0.9.10; opencanary.conf 0600 with the honeycreds filled (placeholder gone;
#            nothing printed); eth0 on the honeynet; no egress
#      znc   znc.conf 0600 znc:znc = the secrets file (by hash, without the adminlog line
#            SR-03 adds) and LoadModule = adminlog in it; TLS on its port over the
#            lab tunnel (crash's wg-lab)
#      www   a 404 also carries HSTS and no Server header
#      all   a heartbeat from the host and each role container arrives at logmon
#   2  idempotent second run: lab/idempotency-check.sh 07-roles, and nothing restarted in
#      the containers (caddy, named, opencanary, rsyslog InvocationIDs unchanged)
#   3  drift: a package removed from OpenCanary's venv -> the next run reinstalls it
#      (eth0 to the backnet and back), the freeze matches again, honey is back on the
#      honeynet and OpenCanary runs
#   4  the Caddy guard: a caddy that reports another version (a fake v2.8.4) -> the role
#      fails and refuses
#   5  reboot: every container, caddy, named, opencanary and znc back; honey on the honeynet
#   6  no link noise: resolved in every container shows -LLMNR -mDNS; after single-label
#      lookups and log traffic, no FWD-DROP with DPT=5355 and none for multicast or
#      broadcast (dropped unlogged) in the VM's kernel log for 5 min; a unicast block
#      (www -> ns tcp/22) is still logged
#   7  the internal canary: listens on 22/80/445/3306 at its backnet address, GET / is a 200; a probe from
#      www is logged at logmon with www's real address, one from crash over the tunnel
#      with crash's tunnel address; a non-existent backnet address gets "No route to host"
#      in the prober and no FWD-DROP (ARP fails, the packet is never bridged), the control
#      www -> ns tcp/22 is a FWD-DROP; the canary reaches only logmon:514 (the internet and
#      the host: CANARY-OUT; www: FWD-DROP)
#   8  refresh-canary: apt full-upgrade on a dynamic address, then back at its address with
#      OpenCanary running and no egress
#   9  the zone serial: a re-run keeps it (the rendered serial is today's date, but only the
#      serial differs); a changed zone (TTL) gets a higher one; the same change again is
#      unchanged
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP HOSTNAME DOMAIN WWW_PUB NS_PUB HONEY_PUB HONEY_IP RDIR OCV ZNC_IP ZNC_PORT ZNC_SECRET ZNC_DIR \
        CANARY WWW_IP NS_IP LOGMON_IP HOST_BACK MY_WG BACKNET < <(python3 -I -c '
import ipaddress, tomllib
c = tomllib.load(open("lab/lab.toml", "rb")); r = c["roles"]
o = tomllib.load(open("lab/lab.override.toml", "rb"))
me = [p["address"] for p in o["wireguard"]["peers"] if p["name"] == "crash-lab"][0]
print(c["uplink"]["host_ip"], c["host"]["hostname"], c["site"]["domain"], r["www"]["public_ip"],
      r["ns"]["public_ip"], r["honey"]["public_ip"], r["honey"]["honeynet_ip"],
      c["logging"]["remote_dir"], c["honey"]["version"], r["znc"]["backnet_ip"], r["znc"]["port"],
      c["secrets"]["znc_config_file"], r["znc"]["datadir"], r["canary"]["backnet_ip"], r["www"]["backnet_ip"],
      r["ns"]["backnet_ip"], r["logmon"]["backnet_ip"], c["backnet"]["host_ip"],
      ipaddress.ip_interface(me).ip, c["backnet"]["cidr"])')
ADMIN=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb"))["host"]["admin_user"])')
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")

# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
guard() { "$HERE/route-guard.sh" "$1" >/dev/null || { echo "route guard refused $1" >&2; exit 3; }; }
fresh() {
  "${LAB[@]}" restore 06-logmon 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-secrets.sh" >/dev/null   # lab-only secrets in the VM (never printed)
}
apply() { # prints the phase's output indented; returns its exit status
  local out rc
  out=$(run phases/07-roles.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -v '  unchanged  ' | indent
  return $rc
}
wait_ssh() {
  local i
  for ((i = 0; i < 180; i += 5)); do timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && return 0; sleep 5; done
  return 1
}
in_logmon() { # FILE PATTERN, waits up to 20 s
  local i
  for ((i = 0; i < 10; i++)); do
    run incus exec logmon -- grep -q -- "$2" "$RDIR/$1" 2>/dev/null && return 0
    sleep 2
  done
  return 1
}

case1() {
  hr "case 1: normal run, then behaviour from crash"
  fresh
  apply && ok "apply succeeded" || { bad "apply failed"; return; }
  guard "$WWW_PUB"; guard "$NS_PUB"; guard "$HONEY_PUB"
  local out tag="vh$RANDOM$RANDOM"

  # www
  # a real file (the web root's content is the operator's; this one is lab-only): Caddy
  # sends the configured headers on a 200, not on its own error responses
  run incus exec www -- sh -c "echo lab > /srv/www/$tag.txt" >/dev/null
  out=$(curl -sk -o /dev/null -D - --max-time 10 --resolve "www.$DOMAIN:443:$WWW_PUB" "https://www.$DOMAIN/$tag.txt" 2>&1) || true
  echo "$out" | head -n 1 | indent
  grep -q '^HTTP/[0-9.]* 200' <<<"$out" && grep -qi '^strict-transport-security: max-age=31536000' <<<"$out" &&
    ok "www: https on $WWW_PUB serves the file with HSTS" || bad "www: no 200/HSTS"
  if ! grep -q '^HTTP/' <<<"$out"; then bad "www: no response to look for a Server header in"
  elif grep -qi '^server:' <<<"$out"; then bad "www: Server header present"
  else ok "www: no Server header"; fi
  out=$(curl -sk -o /dev/null -D - --max-time 10 --resolve "www.$DOMAIN:443:$WWW_PUB" "https://www.$DOMAIN/no-such-$tag" 2>&1) || true
  echo "$out" | head -n 1 | indent
  grep -q '^HTTP/[0-9.]* 404' <<<"$out" && grep -qi '^strict-transport-security: max-age=31536000' <<<"$out" &&
    ! grep -qi '^server:' <<<"$out" && ok "www: a 404 carries HSTS and no Server header (handle_errors imports the snippet)" ||
    bad "www: the 404 lacks HSTS or has a Server header"
  out=$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 10 --resolve "$DOMAIN:443:$WWW_PUB" "https://$DOMAIN/x" 2>&1) || true
  [[ $out == "301 https://www.$DOMAIN/x" ]] && ok "www: apex -> https://www.$DOMAIN/x (301)" || bad "www: apex redirect wrong: $out"
  out=$(run incus exec www -- sh -c 'caddy version; dpkg-query -W -f="\${Version}" caddy; echo; apt-cache policy caddy | grep -m1 -E "^ +[0-9]+ https?://"' 2>&1)
  printf '%s\n' "$out" | indent
  grep -q '^v\?2\.6\.' <<<"$out" && grep -q 'deb.debian.org' <<<"$out" && ok "www: caddy 2.6.x from Debian's archive" || bad "www: caddy not Debian's 2.6"
  in_logmon www/caddy-access.log "$tag" && ok "www: access log line reached logmon (www/caddy-access.log)" || bad "www: access log not at logmon"

  # ns
  local serial
  serial=$(dig +short +time=3 +tries=1 @"$NS_PUB" "$DOMAIN" SOA | awk '{print $3}')
  [[ $serial =~ ^[0-9]{10}$ ]] && ok "ns: SOA from crash via $NS_PUB, serial $serial" || bad "ns: no SOA from crash"
  out=$(dig +time=3 +tries=1 @"$NS_PUB" "$DOMAIN" AXFR 2>&1 | grep -c "IN" || true)
  [[ $out -gt 3 ]] && ok "ns: AXFR to crash ($out records)" || bad "ns: AXFR refused or empty"

  # honey
  # read the banner line, then try a login: OpenCanary's FTP module logs login attempts
  out=$(timeout 8 bash -c "exec 3<>/dev/tcp/$HONEY_PUB/21; IFS= read -r l <&3; echo \"\$l\"
    printf 'USER $tag\r\n' >&3; IFS= read -r l <&3; printf 'PASS x\r\n' >&3; IFS= read -r l <&3" 2>&1 | tr -d '\r' | head -n 1) || true
  echo "    ftp banner: $out"
  grep -q "FTP server ready" <<<"$out" && ok "honey: FTP banner on $HONEY_PUB:21" || bad "honey: no FTP banner"
  in_logmon honey/opencanary.log "$tag" && ok "honey: the FTP login attempt reached logmon (honey/opencanary.log)" || bad "honey: no event at logmon"
  # the HTTP page answers (OpenCanary 0.9.10's basicLogin skin 500s on GET /: nasLogin only)
  out=$(page_get - "$HONEY_PUB")
  [[ $out == "HTTP/1."?" 200"* ]] && ok "honey: login page (GET /, one redirect followed) on $HONEY_PUB:80 -> ${out#HTTP/1.? }" || bad "honey: login page GET / -> '${out:-no answer}', not 200"
  out=$(run bash -c "incus exec honey -- sh -c '
    echo py: \$(/opt/opencanary/bin/python -c \"import sys; print(\\\"%d.%d\\\" % sys.version_info[:2])\")
    echo oc: \$(/opt/opencanary/bin/pip show opencanary | awk \"/^Version:/ {print \\\$2}\")
    echo conf: \$(stat -c \"%a %U\" /etc/opencanaryd/opencanary.conf) placeholder=\$(grep -c REPLACED_AT_INSTALL /etc/opencanaryd/opencanary.conf)
    echo unit: \$(systemctl is-active opencanary)
    timeout 5 bash -c \"</dev/tcp/1.1.1.1/443\" 2>/dev/null && echo egress: open || echo egress: blocked'
    echo net: \$(incus config device get honey eth0 network) \$(incus config device get honey eth0 ipv4.address)" 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "^py: 3.13" <<<"$out" && grep -q "^oc: $OCV" <<<"$out" && ok "honey: opencanary $OCV on Python 3.13" || bad "honey: venv wrong"
  grep -q "^conf: 600 root placeholder=0" <<<"$out" && ok "honey: opencanary.conf 0600 root, honeycreds filled" || bad "honey: conf mode or placeholder"
  grep -q "^unit: active" <<<"$out" && ok "honey: opencanary running" || bad "honey: opencanary not running"
  grep -q "^egress: blocked" <<<"$out" && ok "honey: no egress" || bad "honey: has egress"
  grep -q "^net: honeynet $HONEY_IP" <<<"$out" && ok "honey: eth0 on the honeynet at $HONEY_IP" || bad "honey: eth0 not on the honeynet"

  # znc: reachable over WireGuard (crash's wg-lab reaches the lab backnet)
  out=$(run bash -c "
    echo conf: \$(incus exec znc -- stat -c '%a %U %G' $ZNC_DIR/configs/znc.conf)
    a=\$(incus exec znc -- grep -vx 'LoadModule = adminlog' $ZNC_DIR/configs/znc.conf | sha256sum | cut -d' ' -f1)
    b=\$(grep -vx 'LoadModule = adminlog' $ZNC_SECRET | sha256sum | cut -d' ' -f1)
    [ -n \"\$a\" ] && [ \"\$a\" = \"\$b\" ] && echo same: yes || echo same: no
    incus exec znc -- grep -qx 'LoadModule = adminlog' $ZNC_DIR/configs/znc.conf && echo adminlog: yes || echo adminlog: no
    echo unit: \$(incus exec znc -- systemctl is-active znc)" 2>&1) || true
  printf '%s\n' "$out" | indent
  # SR-03: the role adds "LoadModule = adminlog" to the installed copy (failed logins to
  # syslog), so the two are compared without that line, and the line must be there
  grep -q "^conf: 600 znc znc" <<<"$out" && grep -q "^same: yes" <<<"$out" &&
    ok "znc: znc.conf 0600 znc:znc, the secrets file's content (by hash, without the adminlog line)" || bad "znc: znc.conf mode/content wrong"
  grep -q "^adminlog: yes" <<<"$out" && ok "znc: LoadModule = adminlog in the installed znc.conf (SR-03)" || bad "znc: adminlog not loaded"
  grep -q "^unit: active" <<<"$out" && ok "znc: running" || bad "znc: not running"
  guard "$ZNC_IP"
  if timeout 15 openssl s_client -connect "$ZNC_IP:$ZNC_PORT" </dev/null 2>/dev/null | grep -q '^CONNECTED'; then
    ok "znc: TLS on $ZNC_IP:$ZNC_PORT over the lab tunnel (wg-lab)"
  else
    bad "znc: no TLS over the tunnel"
  fi

  # heartbeats
  run bash -c 'systemctl start heartbeat.service; for c in www ns znc honey canary; do incus exec $c -- systemctl start heartbeat.service; done' >/dev/null 2>&1 || true
  local h
  mark
  for h in "$HOSTNAME" www ns znc honey canary; do
    in_logmon "$h/heartbeat.log" "alive" && ok "heartbeat from $h at logmon" || bad "no heartbeat from $h"
  done
  expect 6 "heartbeats (the host and five senders)"
}

ids() { run bash -c 'for c in www ns honey canary; do for u in caddy named opencanary smbd rsyslog; do
  incus exec $c -- systemctl show -p InvocationID --value $u 2>/dev/null | sed "s/^/$c $u /"; done; done' 2>/dev/null; }

case2() {
  hr "case 2: idempotent second run"
  fresh
  apply | tail -n 1
  local before after
  before=$(ids)
  if "$HERE/idempotency-check.sh" 07-roles | indent; then ok "second run changed nothing on the host"; else bad "second run changed something"; fi
  after=$(ids)
  [[ $before == "$after" ]] && ok "containers: caddy, named, opencanary, rsyslog not restarted" || { bad "a unit in a container was restarted"; diff <(echo "$before") <(echo "$after") | indent || true; }
}

case3() {
  hr "case 3: drift in OpenCanary's venv is repaired"
  fresh
  apply | tail -n 1
  run incus exec honey -- /opt/opencanary/bin/pip uninstall -y -q six >/dev/null 2>&1 && ok "removed six from the venv" || bad "could not remove six"
  local out
  out=$(apply 2>&1) || true
  printf '%s\n' "$out" | grep -E 'honey|FAIL' | head -n 12
  grep -q "venv differs from the constraints" <<<"$out" && grep -q "missing:  six==1.17.0" <<<"$out" &&
    ok "drift detected: six missing" || bad "drift not detected"
  grep -q "honey: pip freeze = " <<<"$out" && ok "reinstalled; freeze = constraints" || bad "not reinstalled"
  out=$(run bash -c 'echo net: $(incus config device get honey eth0 network); incus exec honey -- systemctl is-active opencanary' 2>&1) || true
  grep -q "^net: honeynet" <<<"$out" && grep -q "^active" <<<"$out" && ok "honey back on the honeynet, OpenCanary running" || bad "honey not back: $out"
}

case4() {
  hr "case 4: a caddy that isn't Debian's 2.6 is refused"
  fresh
  apply | tail -n 1
  run incus exec www -- sh -c 'mv /usr/bin/caddy /usr/bin/caddy.real && printf "#!/bin/sh\necho v2.8.4 h1:fake\n" > /usr/bin/caddy && chmod 0755 /usr/bin/caddy' &&
    ok "caddy replaced by a fake v2.8.4" || bad "could not fake caddy"
  local out rc
  out=$(run phases/07-roles.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  grep -E 'caddy|FAIL' <<<"$out" | indent
  [[ $rc -ne 0 ]] && grep -q "caddy version is '2.8.4', expected 2.6.\*" <<<"$out" && ok "role failed and refused (rc=$rc)" || bad "fake caddy accepted (rc=$rc)"
  run incus exec www -- mv -f /usr/bin/caddy.real /usr/bin/caddy >/dev/null 2>&1 || true
}

case5() {
  hr "case 5: reboot"
  fresh
  apply | tail -n 1
  echo "    rebooting the VM ..."
  run systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  if wait_ssh; then ok "SSH back after the reboot"; else bad "no SSH after the reboot"; return; fi
  sleep 15
  local out
  out=$(run bash -c 'incus list -f csv -c ns | tr "\n" " "; echo
    echo "caddy: $(incus exec www -- systemctl is-active caddy)"
    echo "named: $(incus exec ns -- systemctl is-active named)"
    echo "opencanary: $(incus exec honey -- systemctl is-active opencanary)"
    echo "znc: $(incus exec znc -- systemctl is-active znc)"
    echo "honey net: $(incus config device get honey eth0 network)"' 2>&1) || true
  printf '%s\n' "$out" | indent
  local n_run n_all
  n_run=$(head -n 1 <<<"$out" | grep -o RUNNING | wc -l); n_all=$(head -n 1 <<<"$out" | grep -o ',' | wc -l)
  [[ $n_all -ge 5 && $n_run -eq $n_all ]] && ok "all $n_all containers running (logmon, www, ns, znc, honey)" || bad "not every container running ($n_run of $n_all)"
  grep -q "^caddy: active" <<<"$out" && grep -q "^named: active" <<<"$out" && grep -q "^opencanary: active" <<<"$out" &&
    grep -q "^znc: active" <<<"$out" && ok "caddy, named, opencanary, znc active" || bad "a service is down after the reboot"
  grep -q "^honey net: honeynet" <<<"$out" && ok "honey still on the honeynet" || bad "honey not on the honeynet"
  local serial
  serial=$(dig +short +time=3 +tries=2 @"$NS_PUB" "$DOMAIN" SOA | awk '{print $3}')
  [[ -n $serial ]] && ok "ns answers from crash after the reboot" || bad "ns silent after the reboot"
}

case6() {
  hr "case 6: no LLMNR noise: no FWD-DROP with DPT=5355 over 5 minutes"
  fresh
  apply | tail -n 1
  local out t0
  out=$(run bash -c 'for c in logmon www ns honey; do echo "$c: $(incus exec $c -- sh -c "resolvectl status 2>/dev/null | grep -m1 Protocols")"; done' 2>&1) || true
  printf '%s\n' "$out" | indent
  [[ $(grep -c -- '-LLMNR -mDNS' <<<"$out") -eq 4 ]] && ok "resolved in logmon, www, ns, honey: -LLMNR -mDNS" || bad "LLMNR/mDNS still on somewhere"
  t0=$(run date +%s)
  # what used to trigger LLMNR: single-label lookups in the containers, and log traffic
  run bash -c 'for c in logmon www ns honey; do incus exec $c -- sh -c "getent hosts www ns honey logmon irc >/dev/null; systemctl start heartbeat.service 2>/dev/null"; done; systemctl start heartbeat.service' >/dev/null 2>&1 || true
  echo "    watching the VM's kernel log for 300 s ..."
  sleep 300
  out=$(run bash -c "journalctl -k --since @$t0 --no-pager | grep FWD-DROP | grep -c 'DPT=5355' || true" 2>&1)
  [[ $out == 0 ]] && ok "no FWD-DROP with DPT=5355 in 300 s" || bad "$out FWD-DROP lines with DPT=5355 in 300 s"
  out=$(run bash -c "journalctl -k --since @$t0 --no-pager | grep FWD-DROP | grep -cE 'DST=(22[4-9]|23[0-9])\\.|DST=255\\.255\\.255\\.255|DST=ff0|MAC=(01:00:5e|33:33|ff:ff:ff:ff:ff:ff)' || true" 2>&1)
  [[ $out == 0 ]] && ok "no FWD-DROP for multicast or broadcast in 300 s (dropped unlogged)" || bad "$out multicast/broadcast FWD-DROP lines in 300 s"
  out=$(run bash -c "journalctl -k --since @$t0 --no-pager | grep -c FWD-DROP || true" 2>&1)
  echo "    (all FWD-DROP lines in the window: $out)"
  # a real block between containers is still logged: www -> ns tcp/22 (unicast)
  t0=$(run date +%s)
  run incus exec www -- timeout 3 bash -c "</dev/tcp/$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb"))["roles"]["ns"]["backnet_ip"])')/22" >/dev/null 2>&1 || true
  sleep 2
  out=$(run bash -c "journalctl -k --since @$t0 --no-pager | grep FWD-DROP | grep -c 'DPT=22 ' || true" 2>&1)
  [[ $out -ge 1 ]] && ok "unicast www -> ns tcp/22 still logged as FWD-DROP ($out lines)" || bad "unicast block not logged"
}

# an OpenCanary HTTP login attempt on the canary, from container FROM or from crash ("-")
page_get() { # [CT|-] ADDR: the status line of GET /, following one redirect (nasLogin: 302 -> its page)
  local ct=$1 a=$2 req loc out
  req="exec 3<>/dev/tcp/$a/80; printf 'GET %s HTTP/1.0\r\nHost: $a\r\n\r\n' \"\$P\" >&3; head -c 2000 <&3"
  fetch() { if [[ $ct == - ]]; then P=$1 timeout 8 bash -c "$req" 2>/dev/null; else run incus exec "$ct" -- env P="$1" timeout 8 bash -c "$req" 2>/dev/null; fi; }
  out=$(fetch / | tr -d '\r') || true
  if [[ $(head -n 1 <<<"$out") == "HTTP/1."?" 30"[1278]* ]]; then
    loc=$(sed -n 's/^[Ll]ocation: *//p' <<<"$out" | head -n 1)
    case $loc in http://* | https://*) loc=/${loc#*://*/} ;; /*) ;; *) loc=/$loc ;; esac   # absolute URL -> its path
    out=$(fetch "${loc:-/}" | tr -d '\r') || true
  fi
  head -n 1 <<<"$out"
}

canary_http() { # FROM TAG
  local body="username=$2&password=x"
  local req="printf 'POST /index.html HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${#body}\r\n\r\n$body' >&3"
  if [[ $1 == - ]]; then
    timeout 6 bash -c "exec 3<>/dev/tcp/$CANARY/80; $req; head -c 100 <&3" 2>/dev/null | head -n 1
  else
    run incus exec "$1" -- timeout 6 bash -c "exec 3<>/dev/tcp/$CANARY/80; $req; head -c 100 <&3" 2>/dev/null | head -n 1
  fi
}

case7() {
  hr "case 7: the internal canary"
  fresh
  apply | tail -n 1
  local out tag="vh$RANDOM$RANDOM" t0 i
  out=$(run bash -c "incus exec canary -- sh -c 'for p in 22 80 445 3306; do ss -Hltn \"sport = :\$p\" | grep -q . && echo \$p; done' | tr '\n' ' '")
  [[ $out == "22 80 445 3306 " ]] && ok "canary listens on ssh 22, http 80, smb 445, mysql 3306" || bad "canary ports: $out"
  out=$(run incus config device get canary eth0 ipv4.address)
  [[ $out == "$CANARY" ]] && ok "canary on the backnet at $CANARY" || bad "canary address $out"
  # the page itself, not just the port (production, 2026-12-10: OpenCanary 0.9.10's basicLogin
  # skin has no redirect.html, so every GET / was a 500 while port 80 listened)
  out=$(page_get www "$CANARY")
  [[ $out == "HTTP/1."?" 200"* ]] && ok "canary's login page (GET /, one redirect followed) -> ${out#HTTP/1.? }" || bad "canary's login page: GET / -> '${out:-no answer}', not 200"

  # 1. from www (backnet): the hit is logged with www's real source address
  canary_http www "$tag-www" | indent
  for ((i = 0; i < 10; i++)); do
    out=$(run incus exec logmon -- sh -c "grep -h -- '$tag-www' $RDIR/canary/opencanary.log" 2>/dev/null) && break; sleep 2
  done
  grep -q "\"src_host\": \"$WWW_IP\"" <<<"$out" && ok "probe from www logged at logmon (canary/opencanary.log) with www's address $WWW_IP" ||
    bad "probe from www not logged with $WWW_IP"
  # 2. from the WireGuard side (crash over wg-lab): reachable, logged with crash's tunnel address
  guard "$CANARY"
  canary_http - "$tag-wg" | indent
  for ((i = 0; i < 10; i++)); do
    out=$(run incus exec logmon -- sh -c "grep -h -- '$tag-wg' $RDIR/canary/opencanary.log" 2>/dev/null) && break; sleep 2
  done
  grep -q "\"src_host\": \"$MY_WG\"" <<<"$out" && ok "probe over WireGuard logged with crash's tunnel address $MY_WG" ||
    bad "probe over WireGuard not logged with $MY_WG"

  # 3. a non-existent backnet address: nothing answers ARP, so the packet never reaches the
  #    bridge and nothing is logged (scans of empty addresses are invisible to the firewall;
  #    the canary is what catches a sweep). Control: www -> ns tcp/22 is a FWD-DROP.
  local ghost
  ghost=$(python3 -I -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1]); print(n.network_address + 250)' "$BACKNET")
  t0=$(run date +%s)
  out=$(run incus exec www -- timeout 4 bash -c "</dev/tcp/$ghost/22" 2>&1) || true
  echo "    www -> $ghost:22: ${out##*: }"
  run incus exec www -- timeout 3 bash -c "</dev/tcp/$NS_IP/22" >/dev/null 2>&1 || true
  sleep 3
  out=$(run bash -c "journalctl -k --since @$t0 --no-pager | grep FWD-DROP" 2>&1) || true
  ! grep -q "DST=$ghost " <<<"$out" && grep -q "No route to host" <<<"$(run incus exec www -- timeout 4 bash -c "</dev/tcp/$ghost/22" 2>&1 || true)" &&
    ok "non-existent $ghost: 'No route to host' in www (ARP fails), no FWD-DROP (never bridged)" || bad "non-existent address: unexpected result"
  grep -q "SRC=$WWW_IP DST=$NS_IP .*DPT=22 " <<<"$out" && ok "control: www -> ns tcp/22 is a FWD-DROP" || bad "control FWD-DROP missing"

  # 4. the canary reaches nothing but logmon:514
  t0=$(run date +%s)
  local dst res
  # logmon:514 must be open: the positive control that the probe itself works ("blocked"
  # is also what a failed `run` looks like)
  mark
  for dst in 1.1.1.1/443 "$WWW_IP/80" "$HOST_BACK/53" "$LOGMON_IP/514"; do
    res=$(run incus exec canary -- timeout 4 bash -c "</dev/tcp/$dst" >/dev/null 2>&1 && echo open || echo blocked)
    echo "    canary -> $dst: $res"
    if [[ $dst == "$LOGMON_IP/514" ]]; then
      [[ $res == open ]] && ok "canary -> logmon:514 open" || bad "canary can't reach logmon:514"
    else
      [[ $res == blocked ]] && ok "canary -> $dst blocked" || bad "canary reached $dst"
    fi
  done
  expect 4 "canary egress probes"
  sleep 3
  out=$(run bash -c "journalctl -k --since @$t0 --no-pager | grep -E 'CANARY-OUT|FWD-DROP' | grep 'SRC=$CANARY '" 2>&1) || true
  grep -q "CANARY-OUT: .*DST=1.1.1.1 " <<<"$out" && grep -q "CANARY-OUT: .*DST=$HOST_BACK " <<<"$out" &&
    ok "canary egress to the internet and the host logged as CANARY-OUT" || bad "no CANARY-OUT lines"
  grep -q "FWD-DROP: .*SRC=$CANARY DST=$WWW_IP " <<<"$out" && ok "canary -> www dropped by bridge isolate (FWD-DROP)" || bad "canary -> www not logged"
}

case8() {
  hr "case 8: refresh-canary (the monthly security update)"
  fresh
  apply | tail -n 1
  local out rc
  out=$(run phases/07-roles.sh -c "$CFG" refresh-canary 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -E 'canary:|FAIL|done' | grep -v '  unchanged  container' | indent
  [[ $rc -eq 0 ]] && grep -qE "canary: (packages upgraded|packages already current)" <<<"$out" &&
    ok "refresh-canary ran apt full-upgrade on a dynamic address (rc=0)" || bad "refresh-canary failed (rc=$rc)"
  out=$(run bash -c 'echo "addr: $(incus config device get canary eth0 ipv4.address)"
    echo "oc: $(incus exec canary -- systemctl is-active opencanary)"
    incus exec canary -- timeout 4 bash -c "</dev/tcp/1.1.1.1/443" 2>/dev/null && echo "egress: open" || echo "egress: blocked"' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "^addr: $CANARY" <<<"$out" && grep -q "^oc: active" <<<"$out" && grep -q "^egress: blocked" <<<"$out" &&
    ok "canary back at $CANARY, OpenCanary running, no egress" || bad "canary not back as it was"
}

case9() {
  hr "case 9: the zone serial moves only when the zone's content does"
  fresh
  apply | tail -n 1
  local s0 s1 s2 out
  s0=$(dig +short +time=3 @"$NS_PUB" "$DOMAIN" SOA | awk '{print $3}')
  out=$(run phases/07-roles.sh -c "$CFG" apply 2>&1)
  grep -q "unchanged  ns:/var/lib/bind/db.$DOMAIN" <<<"$out" && ok "re-run with the same zone: unchanged (serial $s0 kept)" || bad "re-run rewrote the zone"
  sed 's/^ttl          = 300/ttl          = 301/' "$CFG" | "${SSH[@]}" 'cat > ~/vanityhost/lab/zonechange.toml'
  run bash -c 'grep -E "^ttl +=" lab/zonechange.toml' | indent
  run phases/07-roles.sh -c lab/zonechange.toml apply 2>&1 | grep -E "db\.$DOMAIN|rndc reload|serial" | indent
  s1=$(dig +short +time=3 @"$NS_PUB" "$DOMAIN" SOA | awk '{print $3}')
  [[ $s1 -gt $s0 ]] && ok "a changed zone (TTL 301) is served with a higher serial ($s0 -> $s1)" || bad "serial didn't go up ($s0 -> $s1)"
  out=$(run phases/07-roles.sh -c lab/zonechange.toml apply 2>&1)
  s2=$(dig +short +time=3 @"$NS_PUB" "$DOMAIN" SOA | awk '{print $3}')
  grep -q "unchanged  ns:/var/lib/bind/db.$DOMAIN" <<<"$out" && [[ $s2 == "$s1" ]] && ok "the same change again: unchanged, serial $s2" || bad "second run changed the zone ($s1 -> $s2)"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4 5 6 7 8 9)
for CASE in "${CASES[@]}"; do
  case_begin
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; 4) case4 ;; 5) case5 ;; 6) case6 ;; 7) case7 ;; 8) case8 ;; 9) case9 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
  case_end
done
hr "summary"
finish "all cases passed: ${CASES[*]}"
