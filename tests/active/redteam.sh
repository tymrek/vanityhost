#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# redteam: the 2026-11-29 red-team round, automated. Every case does what an attacker (or a
# mistake) would, then checks the system reacted: the firewall dropped and logged it, logmon
# quarantined it, defcon raised the expected rule. ALERTS ARE REAL: run by
# `phases/10-selftest.sh redteam`, which refuses unless defcon runs with --dry-run (the lab)
# or VH_SELFTEST_PAGES_OK=1. In dry-run the alerts are read from defcon's journal; otherwise
# they went to Discord/ntfy and this test can't see them (acknowledge them). A case whose
# rule and key already have an open (unacknowledged) incident is folded into it and not
# paged again until the repeat: run it on a freshly restored lab VM, or after acking.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
R=$VH_LOGGING_REMOTE_DIR
TAG="selftest$$"
DRY=0
[[ $(ct logmon systemctl show -p ExecStart --value defcon) == *--dry-run* ]] && DRY=1
T0=$(date +%s)
sleep 1
alert() { # RULE LEVEL: defcon raised RULE (dry-run: seen in its journal within 60 s)
  [[ $DRY -eq 1 ]] || { skip "defcon $1 (DEFCON $2): sent for real, check Discord/ntfy"; return; }
  for _ in $(seq 30); do
    ct logmon sh -c "journalctl -u defcon --since @$T0 -o cat --no-pager | grep -q 'DEFCON $2 $1'" && { ok "defcon raised $1 (DEFCON $2)"; return; }
    sleep 2
  done
  bad "defcon didn't raise $1 (DEFCON $2) within 60 s"
}
klog() { journalctl -k --since "@$T0" --no-pager -o cat 2>/dev/null | grep -q -- "$1"; }

# T1: the honeypot connects out
if on honey; then
  # a "can't reach" check only counts if the container runs commands at all
  if ! runs honey; then bad "T1: honey doesn't answer a command"
  elif ct honey timeout 4 bash -c '</dev/tcp/1.1.1.1/443' 2>/dev/null; then bad "T1: honey reached the internet"
  else ok "T1: honey can't reach the internet"; fi
  klog "HONEY-OUT: .*DST=1.1.1.1" && ok "T1: logged HONEY-OUT" || bad "T1: no HONEY-OUT line"
  alert honeypot-egress 2
else skip "T1: honey not enabled"; fi

# T2: a new account in a container
c=$(senders | head -n 1)
ct "$c" useradd --no-create-home --shell /usr/sbin/nologin "$TAG" >/dev/null 2>&1 && ok "T2: useradd in $c" || bad "T2: useradd failed"
alert user-added 2
ct "$c" userdel "$TAG" >/dev/null 2>&1 || true

# F1: the honeypot forges a log line for another host and program
if on honey; then
  F1TAG="${TAG}forged"
  ct honey bash -c "printf '<38>Dec  1 12:00:00 www sshd[1]: $F1TAG\n' > /dev/tcp/$VH_ROLES_LOGMON_BACKNET_IP/$VH_LOGGING_PORT" 2>/dev/null || true
  sleep 3
  ct logmon grep -q "$F1TAG" "$R/honey/untrusted.log" 2>/dev/null && ok "F1: the forged line is quarantined in honey/untrusted.log" || bad "F1: not quarantined"
  if ! ct logmon test -d "$R/www"; then bad "F1: logmon has no $R/www to look in"
  elif ct logmon sh -c "grep -rl '$F1TAG' $R/www 2>/dev/null" | grep -q .; then bad "F1: it reached www's logs"
  else ok "F1: it never reached www's logs"; fi
else skip "F1: honey not enabled"; fi

# F2: lateral movement on the backnet (www -> znc)
if on www && on znc; then
  if ! runs www; then bad "F2: www doesn't answer a command"
  elif ct www timeout 3 bash -c "</dev/tcp/$VH_ROLES_ZNC_BACKNET_IP/$VH_ROLES_ZNC_PORT" 2>/dev/null; then bad "F2: www reached znc"
  else ok "F2: www can't reach znc"; fi
  sleep 2
  klog "FWD-DROP: .*SRC=$VH_ROLES_WWW_BACKNET_IP DST=$VH_ROLES_ZNC_BACKNET_IP" && ok "F2: logged FWD-DROP" || bad "F2: no FWD-DROP line"
  alert internal-blocked 2
else skip "F2: needs www and znc"; fi

# C1: something inside touches the canary
c=$(senders | grep -vx canary | head -n 1)
body="username=$TAG&password=x"
ct "$c" timeout 6 bash -c "exec 3<>/dev/tcp/$VH_ROLES_CANARY_BACKNET_IP/$VH_CANARY_SERVICES_HTTP_PORT; printf 'POST /index.html HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${#body}\r\n\r\n$body' >&3; head -c 20 <&3" >/dev/null 2>&1 || true
sleep 3
ct logmon grep -q "$TAG" "$R/canary/opencanary.log" 2>/dev/null && ok "C1: the canary hit from $c reached logmon" || bad "C1: canary hit not logged"
alert canary-hit 1

# D1: dnscheck reports a stale secondary. DEFCON 3 goes into the 15-minute summary, not a
# page, so: the line must reach logmon, and defcon --replay of that exact line must give
# dns-secondary-stale at DEFCON 3.
if on ns; then
  logger -p local6.info -t dnscheck "STALE zone=$VH_SITE_DOMAIN server=$TAG.invalid serial=1 primary=2 behind_min=99"
  got=""
  for _ in $(seq 10); do
    got=$(ct logmon sh -c "grep -h '$TAG.invalid' $R/$VH_HOST_HOSTNAME/dnscheck.log 2>/dev/null | tail -n 1")
    [[ -n $got ]] && break
    sleep 2
  done
  [[ -n $got ]] && ok "D1: the dnscheck line reached logmon" || bad "D1: the dnscheck line didn't reach logmon"
  if [[ -n $got ]]; then
    ct logmon sh -c "grep -h '$TAG.invalid' $R/$VH_HOST_HOSTNAME/dnscheck.log | tail -n 1 > /tmp/selftest-d1.log
      runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/selftest-d1.log; rm -f /tmp/selftest-d1.log" |
      grep -q '^DEFCON 3 dns-secondary-stale' && ok "D1: defcon reads it as dns-secondary-stale (DEFCON 3, in the next summary)" ||
      bad "D1: defcon doesn't read it as dns-secondary-stale"
  fi
else skip "D1: ns not enabled"; fi
done_
