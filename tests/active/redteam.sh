#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015,SC2016  # "A && ok || bad": ok always succeeds; single quotes expand in awk or the container
# redteam: the 2026-11-29 red-team round, automated. Every case does what an attacker (or a
# mistake) would, then checks the system reacted: the firewall dropped and logged it, logmon
# quarantined it, defcon raised the expected rule. ALERTS ARE REAL: run by
# `phases/10-selftest.sh redteam`, which refuses unless defcon runs with --dry-run (the lab)
# or VH_SELFTEST_PAGES_OK=1. In dry-run the alerts are read from defcon's journal; otherwise
# they went to Discord/ntfy and this test can't see them (acknowledge them). A case whose
# rule and key already have an open or suppressed incident isn't paged again: defcon counts
# it ("counted" line), and that count going up is the proof (see alert below).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
R=$VH_LOGGING_REMOTE_DIR
TAG="selftest$$"
DRY=0
[[ $(ct logmon systemctl show -p ExecStart --value defcon) == *--dry-run* ]] && DRY=1
if [[ $DRY -eq 1 ]]; then
  # defcon writes a counted repeat at most once a minute per key, so a total from before this
  # round may still be pending; it would land after T0 and look like a detection made in this
  # round (lab, 2026-12-03: two rounds 51 s apart). Start once it has been written.
  last=$(ct logmon sh -c 'i=$(systemctl show -p InvocationID --value defcon) && [ -n "$i" ] &&
           journalctl _SYSTEMD_INVOCATION_ID="$i" -o short-unix --no-pager | grep "defcon: counted " | tail -n 1 | cut -d. -f1' 2>/dev/null) || true
  if [[ $last =~ ^[0-9]+$ ]] && (( $(date +%s) - last < 63 )); then
    sleep $(( 63 - ($(date +%s) - last) ))
  fi
fi
T0=$(date +%s)
sleep 1
# alert RULE LEVEL: defcon detected RULE at LEVEL during this round (dry-run: from its journal,
# within 90 s). Proof is a count above what defcon had shown for that rule and key before the
# round, in the journal of the defcon process now running: a page's "seen N×" (a first alert
# is x1) or a "counted" line (a repeat folded into an open incident or a suppressed key:
# defcon 0.4.3, docs/runbook.md#counted). A reminder with no new event doesn't raise the
# count; a detection neither paged nor counted is a FAIL. So a second round within
# suppress_hours passes on a counted repeat, without changing defcon's suppression.
DETECT_AWK='
$0 == "VH-END=0" { ended = 1; next }
{ ts = $1 + 0 }
/\*\*DEFCON [0-9]\*\*/ { l = $0; sub(/.*\*\*DEFCON /, "", l); cur = substr(l, 1, 1); next }
{
  n = -1
  if (index($0, "counted DEFCON " lvl " " rule " key ")) {
    k = $0; sub(/.* key /, "", k); sub(/ .*/, "", k)
    c = $0; sub(/^[^(]*\(x/, "", c); sub(/[^0-9].*/, "", c); n = c + 0; what = "counted repeat"
  } else if (cur == lvl && index($0, "rule `" rule "` ") && $0 ~ /seen [0-9]+/) {
    k = $0; sub(/.*key `/, "", k); sub(/`.*/, "", k)
    c = $0; sub(/.*seen /, "", c); sub(/[^0-9].*/, "", c); n = c + 0; what = "alert"; cur = ""
  }
  if (n < 0) next
  if (want != "" && k != want) next
  if (ts < t0) { if (n > before[k] + 0) before[k] = n }
  else if (found == "" && n > before[k] + 0) found = what ", x" n (before[k] + 0 ? " (was x" before[k] ")" : "") ", key " k
}
END { if (!ended) print "NOEND"; else if (found != "") print found }'
alert() { # RULE LEVEL [KEY]: KEY (an address) also binds the alert to that source, so an
           # earlier case's alert of the same rule can't satisfy it
  [[ $DRY -eq 1 ]] || { skip "defcon $1 (DEFCON $2): sent for real, check Discord/ntfy"; return; }
  local r=""
  for _ in $(seq 45); do
    r=$(ct logmon sh -c 'i=$(systemctl show -p InvocationID --value defcon) && [ -n "$i" ] &&
          journalctl _SYSTEMD_INVOCATION_ID="$i" -o short-unix --no-pager && echo VH-END=0' 2>/dev/null |
        awk -v t0="$T0" -v rule="$1" -v lvl="$2" -v want="${3:-}" "$DETECT_AWK") || true
    [[ -n $r && $r != NOEND ]] && { ok "defcon detected $1 (DEFCON $2)${3:+ for $3}: $r"; return; }
    sleep 2
  done
  [[ $r == NOEND ]] && bad "defcon $1: couldn't read defcon's journal" ||
    bad "defcon neither raised nor counted $1 (DEFCON $2)${3:+ for $3} within 90 s"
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
  alert log-forgery 2   # defcon >= 0.8.2: a quarantined line is a forgery, named after honey
else skip "F1: honey not enabled"; fi

# F1b (Decision 55, 2026-12-12): every enabled container that can reach logmon proves
# source-IP naming (srchost.json) holds under a forged syslog hostname header:
#   1) positive control: a genuine heartbeat line from <c> arrives under /var/log/remote/<c>/
#   2) forged hostname: a raw TCP:514 line from <c> claiming another container's hostname
#      arrives under /var/log/remote/<c>/ (strictly by sender IP)
#   3) remote_absent: the forged line NEVER appears anywhere under /var/log/remote/<claimed>/
mark
f1b_senders=()
while read -r s; do [[ -n $s ]] && f1b_senders+=("$s"); done < <(senders)
for c in "${f1b_senders[@]}"; do
  target=""
  for cand in www ns canary znc honey; do
    if [[ $cand != "$c" ]] && on "$cand"; then target=$cand; break; fi
  done
  [[ -n $target ]] || { bad "F1b: no peer role to forge against for $c"; continue; }
  ctag="${TAG}f1bctrl_${c}"
  ftag="${TAG}f1bforge_${c}"
  # 1. Positive control: genuine line from $c arrives under $c
  ct "$c" logger -p local6.info -t heartbeat "$ctag" 2>/dev/null || true
  hit=0
  for _ in $(seq 10); do
    ct logmon grep -q "$ctag" "$R/$c/heartbeat.log" 2>/dev/null && { hit=1; break; }
    sleep 1
  done
  [[ $hit -eq 1 ]] && ok "F1b: $c positive control arrived under $R/$c/heartbeat.log" ||
    bad "F1b: $c positive control never reached $R/$c/heartbeat.log"
  # 2. Forged syslog hostname claiming $target sent over raw TCP:514 from $c
  ct "$c" bash -c "printf '<182>Dec  1 12:00:00 %s heartbeat[1]: %s\n' '$target' '$ftag' > /dev/tcp/$VH_ROLES_LOGMON_BACKNET_IP/$VH_LOGGING_PORT" 2>/dev/null || true
  hit=0
  for _ in $(seq 10); do
    ct logmon grep -q "$ftag" "$R/$c/heartbeat.log" 2>/dev/null && { hit=1; break; }
    sleep 1
  done
  [[ $hit -eq 1 ]] && ok "F1b: $c forged-hostname (claiming $target) filed under sender $R/$c/heartbeat.log" ||
    bad "F1b: $c forged-hostname line never reached $R/$c/heartbeat.log"
  # 3. remote_absent: target directory exists and does NOT contain the forged marker
  if ! ct logmon test -d "$R/$target"; then
    bad "F1b: logmon has no $R/$target directory to verify absence"
  elif ct logmon sh -c "grep -rl '$ftag' '$R/$target' 2>/dev/null" | grep -q .; then
    bad "F1b: $c forged-hostname line leaked into $R/$target"
  else
    ok "F1b: $c forged-hostname line absent from $R/$target"
  fi
done
expect "$(( 3 * ${#f1b_senders[@]} ))" "F1b: per-container syslog hostname-forgery checks (${#f1b_senders[@]} senders)"

# F3 (defcon 0.8.1): a container logs under trusted program names (named, opencanary). logmon
# files them under the sender's name; defcon must raise neither dns-axfr-denied nor
# honey-internal from them, only log-forgery (DEFCON 2, defcon >= 0.8.2). Checked by replaying
# exactly those lines through the live binary and config (a forwarded facility: local6).
for c in www znc; do
  on "$c" || { skip "F3: $c not enabled"; continue; }
  ip=$(ct "$c" hostname -I 2>/dev/null | awk '{print $1}')
  ct "$c" logger -p local6.info -t named "client @0x1 $ip#4000 (${TAG}f3.example): zone transfer '${TAG}f3.example/AXFR/IN' denied" || true
  ct "$c" logger -p local6.info -t opencanary "{\"dst_port\":21,\"logtype\":2000,\"src_host\":\"$ip\",\"logdata\":{\"USERNAME\":\"${TAG}f3\"}}" || true
  got=""
  for _ in $(seq 15); do
    got=$(ct logmon sh -c "cat $R/$c/named.log $R/$c/opencanary.log 2>/dev/null | grep -- '${TAG}f3'") && [[ $(grep -c . <<<"$got") -ge 2 ]] && break
    sleep 2
  done
  [[ $(grep -c . <<<"$got") -ge 2 ]] && ok "F3: $c's forged named and opencanary lines reached logmon under $c" || { bad "F3: $c's forged lines never reached logmon ($R/$c/named.log, opencanary.log)"; continue; }
  rep=$(ct logmon sh -c "cat $R/$c/named.log $R/$c/opencanary.log | grep -- '${TAG}f3' > /tmp/f3.log; runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/f3.log; rm -f /tmp/f3.log" 2>&1) || true
  if [[ $rep != *"level  rule"* ]]; then bad "F3: the replay printed no table: ${rep: -200}"
  elif grep -qE 'dns-axfr-denied|honey-internal|honeypot-login' <<<"$rep"; then bad "F3: a forged line from $c raised a trusted rule: $(grep -E 'dns-axfr|honey' <<<"$rep" | head -2 | tr '\n' ' ')"
  elif ! grep -qE '^\s*2\s+log-forgery\s+2$' <<<"$rep"; then bad "F3: the replay of $c's two forged lines didn't give 2x log-forgery: $(sed -n '/level  rule/,$p' <<<"$rep" | tr '\n' ' ')"
  else ok "F3: $c's forged named/opencanary lines: no dns-axfr-denied, no honey-internal; 2x log-forgery"; fi
done
# (no live alert check: DEFCON 3 is batched; the replay above is the proof)
# F3's own lines only (50-defcon flags a trusted name from the wrong sender): a file left empty goes
for c in www znc; do
  ct logmon sh -c "for f in $R/$c/named.log $R/$c/opencanary.log; do [ -f \$f ] || continue; sed -i '/${TAG}f3/d' \$f; [ -s \$f ] || rm -f \$f; done" 2>/dev/null || true
done

# F2: lateral movement on the backnet (www -> znc)
if on www && on znc; then
  if ! runs www; then bad "F2: www doesn't answer a command"
  elif ct www timeout 3 bash -c "</dev/tcp/$VH_ROLES_ZNC_BACKNET_IP/$VH_ROLES_ZNC_PORT" 2>/dev/null; then bad "F2: www reached znc"
  else ok "F2: www can't reach znc"; fi
  sleep 2
  klog "FWD-DROP: .*SRC=$VH_ROLES_WWW_BACKNET_IP DST=$VH_ROLES_ZNC_BACKNET_IP" && ok "F2: logged FWD-DROP" || bad "F2: no FWD-DROP line"
  alert internal-blocked 2
else skip "F2: needs www and znc"; fi

# F4 (2026-12-16, neon's review finding 3): the honeynet is default deny between containers.
# honey and the tarpit are both internet-facing decoys: neither may reach the other (TCP, UDP
# and ICMP, both ways), every attempt dropped and logged FWD-DROP (defcon internal-blocked,
# DEFCON 2). Positive controls first: both answer on their port from the host, so a "can't
# reach" below is the bridge, not a dead service. docs/security.md#bridge-isolation
if on honey && [[ ${VH_ROLES_TARPIT_ENABLED:-0} == 1 ]]; then
  mark
  HN=$VH_ROLES_HONEY_HONEYNET_IP TN=$VH_ROLES_TARPIT_HONEYNET_IP HP=${VH_HONEY_SERVICES_SSH_PORT:-22}
  timeout 4 bash -c "</dev/tcp/$HN/$HP" 2>/dev/null && ok "F4: control: honey answers on $HN:$HP (from the host)" || bad "F4: control: honey doesn't answer on $HN:$HP"
  timeout 4 bash -c "</dev/tcp/$TN/22" 2>/dev/null && ok "F4: control: the tarpit answers on $TN:22 (from the host)" || bad "F4: control: the tarpit doesn't answer on $TN:22"
  for pair in "$(ctname honey) $HN tarpit $TN 22" "tarpit $TN $(ctname honey) $HN $HP"; do
    read -r a asrc b bdst port <<<"$pair"
    if ! incus exec "$a" -- true </dev/null >/dev/null 2>&1; then bad "F4: $a doesn't answer a command"; bad "F4: $a: skipped UDP"; bad "F4: $a: skipped ICMP"; bad "F4: $a: no logs"; bad "F4: $a: no logs"; bad "F4: $a: no logs"; bad "F4: $a: no alert"; continue; fi
    incus exec "$a" -- timeout 3 bash -c "</dev/tcp/$bdst/$port" </dev/null 2>/dev/null && bad "F4: $a reached $b on TCP/$port" || ok "F4: $a can't reach $b on TCP/$port"
    incus exec "$a" -- bash -c "echo $TAG > /dev/udp/$bdst/9" </dev/null 2>/dev/null; ok "F4: $a sent UDP/9 to $b (no answer expected; the log below is the proof)"
    # ICMP: ping if the image has it, else a raw socket from python3; neither is a FAIL
    if incus exec "$a" -- sh -c 'command -v ping' </dev/null >/dev/null 2>&1; then
      incus exec "$a" -- ping -c 1 -W 2 "$bdst" </dev/null >/dev/null 2>&1 && bad "F4: $a got a ping reply from $b" || ok "F4: $a: no ping reply from $b"
    elif incus exec "$a" -- sh -c 'command -v python3' </dev/null >/dev/null 2>&1; then
      incus exec "$a" -- python3 -c 'import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP); s.settimeout(2); s.sendto(bytes.fromhex("0800f7ff00000000"),(sys.argv[1],0))
try: s.recv(64); sys.exit(1)
except socket.timeout: sys.exit(0)' "$bdst" </dev/null 2>/dev/null && ok "F4: $a: no ICMP echo reply from $b (raw socket)" || bad "F4: $a got an ICMP reply from $b (or couldn't send)"
    else bad "F4: $a has neither ping nor python3: ICMP not tested"; fi
    sleep 2
    for pr in TCP UDP ICMP; do
      klog "FWD-DROP: .*SRC=$asrc DST=$bdst .*PROTO=$pr" && ok "F4: logged FWD-DROP $a -> $b $pr" || bad "F4: no FWD-DROP line for $a -> $b $pr"
    done
    # keyed to this direction's source: another case's internal-blocked can't stand in for it
    alert internal-blocked 2 "$asrc"
  done
  expect 16 "F4: honeynet isolation checks (2 controls, 7 per direction incl. its keyed alert)"
else skip "F4: needs honey and the tarpit on the honeynet"; fi

# C1: something inside touches the canary
c=$(senders | grep -vx canary | head -n 1)
body="username=$TAG&password=x"
ct "$c" timeout 6 bash -c "exec 3<>/dev/tcp/$VH_ROLES_CANARY_BACKNET_IP/$VH_CANARY_SERVICES_HTTP_PORT; printf 'POST /index.html HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${#body}\r\n\r\n$body' >&3; head -c 20 <&3" >/dev/null 2>&1 || true
# up to 20 s (a log rotation at the hour can hold the write back a few seconds); the current
# file or the one rotated just now
hit=0
for _ in $(seq 10); do
  ct logmon sh -c "cat $R/canary/opencanary.log $R/canary/opencanary.log.1 2>/dev/null | grep -q '$TAG'" && { hit=1; break; }
  sleep 2
done
[[ $hit -eq 1 ]] && ok "C1: the canary hit from $c reached logmon" || bad "C1: canary hit not logged within 20 s"
alert canary-hit 1

# S1, S2: REAL SSH sessions, no forged lines (OpenSSH 10 on Debian 13 logs them as
# sshd-session: defcon < 0.4.5 missed every one). A throwaway key is added to a forced-command
# user for the case only; the key file is put back byte for byte afterwards, even on failure.
SSHTMP=$(mktemp -d)
SAVED=()
restore_keys() { local f; for f in "${SAVED[@]}"; do cp -p "$SSHTMP/saved.${f//\//_}" "$f"; done; SAVED=(); }
trap 'rc=$?; restore_keys; rm -rf "$SSHTMP"; (exit $rc); _lib_exit' EXIT
add_temp_key() { # FILE OPTIONS: the throwaway key, with OPTIONS, appended to FILE
  cp -p "$1" "$SSHTMP/saved.${1//\//_}" && SAVED+=("$1")
  printf '%s %s selftest\n' "$2" "$(cut -d' ' -f1,2 "$SSHTMP/k.pub")" >> "$1"
}
ssh-keygen -q -t ed25519 -N '' -f "$SSHTMP/k" -C selftest
SSHO=(-i "$SSHTMP/k" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

# S1: a real login from an address defcon doesn't trust: the host's own public address
# (loopback path), as the admin user with a throwaway key forced to /bin/true (the viewer
# user is admitted only from the WireGuard network: SR-21)
AAK=$(getent passwd "$VH_HOST_ADMIN_USER" | cut -d: -f6)/.ssh/authorized_keys
if [[ -f $AAK ]]; then
  add_temp_key "$AAK" 'restrict,command="/bin/true"'
  ssh "${SSHO[@]}" -b "$VH_UPLINK_HOST_IP" "$VH_HOST_ADMIN_USER@$VH_UPLINK_HOST_IP" true >/dev/null 2>&1 &&
    ok "S1: a real SSH login as $VH_HOST_ADMIN_USER from $VH_UPLINK_HOST_IP (untrusted)" || bad "S1: the login failed: nothing to detect"
  restore_keys
  alert ssh-login-untrusted 1
else skip "S1: no authorized_keys for $VH_HOST_ADMIN_USER"; fi

# S2: a real backup pull by the pull user (vh-backup-serve: rrsync -ro, as its own keys are forced)
BAK=/var/lib/${VH_BACKUP_PULL_USER:-vhbackup}/.ssh/authorized_keys
if [[ ${VH_BACKUP_ENABLED:-0} == 1 && -f $BAK ]]; then
  add_temp_key "$BAK" "restrict,command=\"/usr/local/sbin/vh-backup-serve ${VH_BACKUP_OUTBOX_DIR:-/var/backups/vanityhost}\""
  wgip=${VH_WIREGUARD_ADDRESS%/*}
  rsync -e "ssh ${SSHO[*]}" --list-only "${VH_BACKUP_PULL_USER:-vhbackup}@$wgip:./" >/dev/null 2>&1 &&
    ok "S2: a real pull by ${VH_BACKUP_PULL_USER:-vhbackup} (rrsync --list-only)" || bad "S2: the pull failed: nothing to detect"
  restore_keys
  if [[ $DRY -eq 1 ]]; then
    got=""
    for _ in $(seq 30); do
      got=$(ct logmon sh -c "journalctl -u defcon --since @$T0 -o cat --no-pager | grep -m1 'defcon: backup pull seen'" 2>/dev/null) || true
      [[ -n $got ]] && break
      sleep 2
    done
    [[ -n $got ]] && ok "S2: defcon saw the pull (backup-pull): ${got#defcon: }" || bad "S2: defcon didn't see the pull within 60 s"
  else skip "S2: defcon not in dry-run: check its journal for 'backup pull seen'"; fi
else skip "S2: the backup is off (or 11-backup hasn't run)"; fi

# D1 (SR-13): a stale secondary used to be a forged `logger -t dnscheck "STALE ..."` line here.
# It is now a real event: the coverage harness's row 19b-stale runs the real `dnscheck
# --syslog` against a really stale secondary (lab only: it redirects an NS name on the host).
skip "D1: a stale secondary is the coverage harness's row 19b-stale (a real dnscheck run; lab only, SR-13)"
done_
