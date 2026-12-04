#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2016,SC2034,SC2153,SC2317  # "A && ok || bad"; single quotes expand later: the rows' triggers are strings eval'd by row(), which use these variables and functions; VH_COVERAGE_EXT_* come from lab/test-coverage.sh
# coverage: the real-event coverage harness for docs/security-review.md §1. Every row makes a
# REAL event happen (a login, a useradd, a dropped packet, a segfault; never a forged
# `logger` line) and follows it: emitted (the source's journal: program and facility) ->
# on logmon (which file under [logging].remote_dir) -> defcon (`defcon --replay` of exactly
# those lines: rule and level). LAB ONLY: it creates and deletes users, adds and removes
# keys, segfaults a process, stops defcon for a minute. Run by `phases/10-selftest.sh
# coverage`, which refuses unless defcon runs with --dry-run and VH_COVERAGE_LAB=1.
#
# Each row has an expectation:
#   rule:level[,rule:level]  covered: every stage must hold and the replay must give exactly
#                            these (others may come too); anything less is a FAIL
#   GAP:SR-NN                a known blind spot: the event must still be proven to have
#                            happened (positive control); where the chain breaks is recorded.
#                            A gap that turns out covered FAILs too (the doc would be wrong)
#   VERIFY:SR-NN             recorded either way (the finding asks what really happens)
#   NONE:why                 reaches logmon and defcon gives no rule, by design (e.g. root's
#                            own sudo): not on logmon, or any rule, is a FAIL
# Events from outside the host (telescope, web probe, the honeypot's FTP login, port 53 from
# outside) are made by lab/test-coverage.sh on crash before this runs; their rows have WHERE
# ext and are matched from VH_COVERAGE_EXT_T0 on.
# Results: one line per row in $VH_COVERAGE_OUT (TSV: id, desc, expect, emitted, on logmon,
# defcon, verdict), for docs/security-review.md §1.
#
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
R=$VH_LOGGING_REMOTE_DIR
OUT=${VH_COVERAGE_OUT:-/run/vanityhost-coverage.tsv}
TAG="vc$$"
U="vcu$$"     # a host user (sudo, su, chpasswd, passwd)
U2="vcw$$"    # a user in www (useradd, usermod, gpasswd, userdel)
HOSTIP=$VH_UPLINK_HOST_IP
VIEWER=${VH_VIEWERS_USER:-}
LM=$(ctname logmon)
ip_of() { ct "$1" hostname -I 2>/dev/null | awk '{print $1}'; }
WWWIP=$(ip_of www); HONEYIP=$(ip_of honey); CANARYIP=$(ip_of canary); ZNCIP=$(ip_of znc); LOGMONIP=$(ip_of logmon); NSIP=$(ip_of ns)
: > "$OUT"
SSHTMP=$(mktemp -d)
SAVED=()
restore_files() { local f; for f in "${SAVED[@]}"; do cp -p "$SSHTMP/saved.${f//\//_}" "$f"; done; SAVED=(); }
cleanup() {
  restore_files
  ct logmon sh -c "f=/etc/ssh/authorized_keys/spool; [ -f \$f.vcsave ] && mv -f \$f.vcsave \$f" 2>/dev/null || true
  ct logmon systemctl start defcon 2>/dev/null || true
  userdel -r "$U" 2>/dev/null || true
  ct www userdel -r "$U2" 2>/dev/null || true
  ct www sh -c "usermod -s /usr/sbin/nologin nobody" 2>/dev/null || true
  rm -rf "$SSHTMP"
}
trap 'rc=$?; cleanup; (exit $rc); _lib_exit' EXIT
save_file() { cp -p "$1" "$SSHTMP/saved.${1//\//_}" && SAVED+=("$1"); }
ssh-keygen -q -t ed25519 -N '' -f "$SSHTMP/k" -C "$TAG"
KEY=$(cut -d' ' -f1,2 "$SSHTMP/k.pub")
SSHO=(-i "$SSHTMP/k" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
VAK=""
[[ -n $VIEWER ]] && VAK=$(getent passwd "$VIEWER" | cut -d: -f6)/.ssh/authorized_keys
tcp() { # [ROLE] IP PORT: one TCP connection attempt, 4 s, the result ignored (drops are the point)
  if [[ $# -eq 3 ]]; then ct "$1" timeout 4 bash -c "exec 3<>/dev/tcp/$2/$3" >/dev/null 2>&1 || true
  else timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" >/dev/null 2>&1 || true; fi
  return 0
}

# --- the engine -----------------------------------------------------------------------------
FAC=(kern user mail daemon auth syslog lpr news uucp cron authpriv ftp ntp audit alert clock local0 local1 local2 local3 local4 local5 local6 local7)
emitted() { # WHERE T0 PATTERN: "ident(facility)" of every journal entry since T0 whose message matches
  local j
  case $1 in
    host) j=$(journalctl --since "@$2" -o json --output-fields=MESSAGE,SYSLOG_IDENTIFIER,SYSLOG_FACILITY,_COMM --no-pager 2>/dev/null) ;;
    ext | none) echo "-"; return ;;
    *) j=$(ct "$1" journalctl --since "@$2" -o json --output-fields=MESSAGE,SYSLOG_IDENTIFIER,SYSLOG_FACILITY,_COMM --no-pager 2>/dev/null) ;;
  esac
  python3 -I -c '
import json, re, sys
pat, fac = re.compile(sys.argv[1]), sys.argv[2].split()
seen = []
for line in sys.stdin:
    try: e = json.loads(line)
    except ValueError: continue
    m = e.get("MESSAGE")
    if isinstance(m, list): m = bytes(m).decode("utf-8", "replace")
    if not isinstance(m, str) or not pat.search(m): continue
    f = e.get("SYSLOG_FACILITY") or ""
    ident = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "?"
    w = ident + "(" + (fac[int(f)] if f.isdigit() and int(f) < len(fac) else "journal") + ")"
    if w not in seen: seen.append(w)
print(" ".join(seen) or "none")' "$3" "${FAC[*]}" <<<"$j"
}
on_logmon() { # T0 PATTERN: "host/prog.log<TAB>line" for every remote line since T0 matching
  local iso
  iso=$(date -u -d "@$1" +%Y-%m-%dT%H:%M:%S)
  incus exec "$LM" -- env P="$2" T="$iso" RD="$R" sh -c 'for f in "$RD"/*/*.log; do grep -E -- "$P" "$f" 2>/dev/null | awk -v t="$T" -v f="${f#"$RD"/}" "\$1 >= t { print f \"\t\" \$0 }"; done' 2>/dev/null || true
}
replay() { # LINES (stdin): defcon's rules for exactly these lines, "rule:level" each
  incus exec "$LM" -- sh -c 'cat > /tmp/vc-replay.log; runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/vc-replay.log; rm -f /tmp/vc-replay.log' 2>/dev/null |
    awk '$1 ~ /^[0-9]$/ && NF == 3 { print $2 ":" $1 }' | sort -u | tr '\n' ' '
}
# row ID WHERE EXPECT PATTERN DESC TRIGGER [CONTROL]
#   TRIGGER  a command string (eval'd on the host) that makes the real event happen
#   CONTROL  for events that may log nothing: a command proving the event happened anyway
row() {
  local id=$1 where=$2 want=$3 pat=$4 desc=$5 trig=$6 ctl=${7:-} t0 em="" lm="" rules="" files="" verdict i w miss=""
  if [[ $where == ext ]]; then t0=${VH_COVERAGE_EXT_T0:?ext rows need VH_COVERAGE_EXT_T0}
  else sleep 1; t0=$(date +%s); eval "$trig" || { bad "$id: the trigger failed: nothing happened ($desc)"; printf '%s\t%s\t%s\t-\t-\t-\tFAIL (trigger)\n' "$id" "$desc" "$want" >> "$OUT"; return; }; fi
  if [[ -n $ctl ]] && ! eval "$ctl"; then bad "$id: the control failed: the event didn't happen ($desc)"; printf '%s\t%s\t%s\t-\t-\t-\tFAIL (control)\n' "$id" "$desc" "$want" >> "$OUT"; return; fi
  for ((i = 0; i < 10; i++)); do lm=$(on_logmon "$t0" "$pat"); [[ -n $lm ]] && break; sleep 2; done
  sleep 1; lm=$(on_logmon "$t0" "$pat")
  em=$(emitted "$where" "$t0" "$pat")
  if [[ -n $lm ]]; then
    files=$(cut -f1 <<<"$lm" | sort -u | tr '\n' ' ')
    rules=$(cut -f2- <<<"$lm" | replay)
  fi
  [[ -n $files ]] || files="none"; [[ -n $rules ]] || rules="none"
  case $want in
    GAP:* | VERIFY:*)
      if [[ $em == none && $files == none && -z $ctl ]]; then
        verdict="FAIL (no evidence the event happened)"; bad "$id: no trace anywhere and no control: the looking proved nothing ($desc)"
      elif [[ ${want%%:*} == GAP && $rules != none ]]; then
        verdict="FAIL (covered now: ${rules% }; update the doc)"; bad "$id: expected ${want#GAP:} blind spot, but defcon gives ${rules% } ($desc)"
      else
        [[ $files == none ]] && w="not on logmon" || w="no rule"
        [[ ${want%%:*} == VERIFY ]] && verdict="VERIFIED: ${rules% }" || verdict="GAP ${want#GAP:} confirmed: $w"
        ok "$id: ${verdict} ($desc; emitted ${em}; on logmon ${files% })"
      fi ;;
    NONE:*)
      if [[ $files == none ]]; then verdict="FAIL (not on logmon)"; bad "$id: never reached logmon ($desc; emitted ${em})"
      elif [[ $rules != none ]]; then verdict="FAIL (defcon: ${rules% }, want none)"; bad "$id: defcon gives ${rules% }, want nothing: ${want#NONE:} ($desc)"
      else verdict="no rule, by design (${want#NONE:})"; ok "$id: ${verdict} ($desc; on logmon ${files% })"; fi ;;
    *)
      for w in ${want//,/ }; do [[ " $rules " == *" $w "* ]] || miss+="$w "; done
      if [[ $files == none ]]; then verdict="FAIL (not on logmon)"; bad "$id: never reached logmon ($desc; emitted ${em})"
      elif [[ -n $miss ]]; then verdict="FAIL (defcon: ${rules% }, want ${miss% })"; bad "$id: defcon gives ${rules% }, want ${miss% } ($desc)"
      else verdict="covered"; ok "$id: covered: ${files% } -> ${want} ($desc; emitted ${em})"; fi ;;
  esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$desc" "$want" "$em" "${files% }" "${rules% }" "$verdict" >> "$OUT"
}
notrun() { # ID DESC WHY: a row this harness can't run here, recorded (a SKIP, never a PASS)
  skip "$1: not run: $3 ($2)"
  printf '%s\t%s\t-\t-\t-\t-\tNOT RUN: %s\n' "$1" "$2" "$3" >> "$OUT"
}

# --- the rows (docs/security-review.md §1) -------------------------------------------------
mark
want=0
# 1a/1b SSH
if [[ -n $VIEWER && -f $VAK ]]; then
  row 1a-login host ssh-login-untrusted:1 "Accepted publickey for $VIEWER from $HOSTIP " "host: a real SSH login from an untrusted address" \
    'save_file "$VAK"; printf "restrict,command=\"/bin/true\" %s\n" "$KEY" >> "$VAK"; ssh "${SSHO[@]}" -b "$HOSTIP" "$VIEWER@$HOSTIP" true; rc=$?; restore_files; [[ $rc -eq 0 ]]'
  row 1a-badkey host ssh-fail-untrusted:2 "(authenticating user|Failed publickey for) $VIEWER $HOSTIP|user $VIEWER $HOSTIP" "host: a real SSH attempt with a key that isn't authorized" \
    '! ssh "${SSHO[@]}" -b "$HOSTIP" "$VIEWER@$HOSTIP" true 2>/dev/null'
  want=$((want + 2))
else notrun 1a-login "host SSH login" "no viewer user"; notrun 1a-badkey "host SSH bad key" "no viewer user"; want=$((want + 2)); fi
row 1a-root host ssh-fail-untrusted:2 "root.*$HOSTIP|$HOSTIP.*root" "host: a real SSH attempt as root (PermitRootLogin no, not in AllowUsers)" \
  '! ssh "${SSHO[@]}" -b "$HOSTIP" "root@$HOSTIP" true 2>/dev/null'
want=$((want + 1))
if ct logmon id spool >/dev/null 2>&1; then
  row 1b-logmon logmon ssh-login:5 "Accepted publickey for spool" "logmon: a real SSH login and pull as spool (from the host's backnet address: trusted)" \
    'ct logmon sh -c "f=/etc/ssh/authorized_keys/spool; cp -p \$f \$f.vcsave && printf \"restrict,command=\\\"/usr/bin/rrsync -ro ${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}\\\" %s\n\" \"$KEY\" >> \$f" &&
     rsync -e "ssh ${SSHO[*]}" --list-only "spool@$LOGMONIP:./" >/dev/null; rc=$?; ct logmon sh -c "f=/etc/ssh/authorized_keys/spool; mv -f \$f.vcsave \$f"; [[ $rc -eq 0 ]]'
  row 1b-logmon-fail logmon ssh-fail-trusted:4 "(authenticating user|Failed publickey for) spool" "logmon: a real SSH attempt as spool with a key that isn't authorized" \
    '! ssh "${SSHO[@]}" "spool@$LOGMONIP" true 2>/dev/null'
else notrun 1b-logmon "logmon SSH login (spool)" "no spool user (no [defcon].pull_authorized_keys_file)"; notrun 1b-logmon-fail "logmon SSH failure" "no spool user"; fi
want=$((want + 2))
# 3a (first: the users the next rows need)
row 3a-useradd-host host user-added:2 "new user: name=$U" "host: a real useradd of an unexpected user" 'useradd -M -s /bin/sh "$U"'
row 3a-useradd-ct www user-added:2 "new user: name=$U2" "www: a real useradd of an unexpected user" 'ct www useradd -M -s /bin/sh "$U2"'
want=$((want + 2))
# 2a/2b sudo, su, passwords (host)
row 2a-sudo-nonsudoer host sudo-denied:2 "$U.*(NOT in sudoers|incorrect password)|(authentication failure|could not identify).*$U" "host: a real sudo with a wrong password by a user NOT in sudoers" \
  'echo "$U:Vc$TAG-ok" | chpasswd && ! su -s /bin/sh "$U" -c "echo wrong | sudo -S -k -p \"\" true" 2>/dev/null'
row 2a-sudo-fail host sudo-fail:3 "$U.*incorrect password|incorrect password.*$U" "host: a real sudo with a wrong password by a sudoer" \
  'usermod -aG sudo "$U" && ! su -s /bin/sh "$U" -c "echo wrong | sudo -S -k -p \"\" true" 2>/dev/null; rc=$?; gpasswd -d "$U" sudo >/dev/null; [[ $rc -eq 0 ]]'
row 2b-sudo-ok host "NONE:root's own sudo is not scored (§2a)" "COMMAND=.*VC=$TAG" "host: a real sudo by root" 'sudo -u nobody env "VC=$TAG" true'
row 2b-su host su-session:3 "\(to $U\)|session opened for user $U|su.*$U" "host: a real su" 'su -s /bin/true "$U"'
row 2b-chpasswd host password-changed:3 "password changed for $U" "host: a real chpasswd" 'echo "$U:Vc$TAG-2" | chpasswd'
row 2b-passwd host password-changed:3 "password.*'$U'|$U.*password|passwd.*$U" "host: a real passwd -l" 'passwd -l "$U" >/dev/null'
want=$((want + 6))
# 3b-3d accounts in www
row 3b-usermod-other www user-modified:2 "nobody" "www: a real usermod -s /bin/bash nobody (not an expected account)" 'ct www usermod -s /bin/bash nobody'
row 3b-usermod-sudo www user-modified:2 "$U2.*sudo|sudo.*$U2" "www: a real usermod -aG sudo" 'ct www usermod -aG sudo "$U2"'
row 3c-gpasswd www group-modified:2 "gpasswd.*$U2|$U2.*(sudo|adm)" "www: a real gpasswd -a USER adm" 'ct www gpasswd -a "$U2" adm >/dev/null'
row 3c-groupmod www group-modified:4 "vcg$$|vch$$" "www: a real groupadd + groupmod -n" 'ct www groupadd "vcg$$" && ct www groupmod -n "vch$$" "vcg$$" && ct www groupdel "vch$$"'
row 3d-userdel www user-deleted:3 "delete user '$U2'" "www: a real userdel" 'ct www userdel "$U2"'
want=$((want + 5))
# 4 authorized_keys, 14 sensitive files: nothing logs them (SR-05); the control proves the change
if [[ -n $VIEWER && -f $VAK ]]; then
  row 4-authkeys host GAP:SR-05 "$TAG" "host: a key appended to an authorized_keys file" \
    'save_file "$VAK"; printf "%s %s-ak\n" "$KEY" "$TAG" >> "$VAK"' 'grep -q "$TAG-ak" "$VAK" && restore_files'
else notrun 4-authkeys "authorized_keys append" "no viewer user"; fi
row 14-sensitive host GAP:SR-05 "vc-sudoers-$TAG|sudoers" "host: a file dropped into /etc/sudoers.d" \
  'printf "# %s\n" "vc-sudoers-$TAG" > "/etc/sudoers.d/vc$$" && chmod 0440 "/etc/sudoers.d/vc$$"' 'grep -q "vc-sudoers-$TAG" "/etc/sudoers.d/vc$$" && rm -f "/etc/sudoers.d/vc$$"'
want=$((want + 2))
# 5 firewall
row 5b-ct-host www internal-blocked:2 "SRC=$WWWIP DST=$VH_BACKNET_HOST_IP .*DPT=22 " "www -> the host's backnet address :22 (dropped by input)" \
  'tcp www "$VH_BACKNET_HOST_IP" 22' 'ct www true'
row 5b-honey-host honey honeypot-to-host:2 "SRC=$HONEYIP DST=${VH_HONEYNET_HOST_IP:-x} .*DPT=22 " "honey -> the host's honeynet address :22 (dropped by input)" \
  'tcp honey "${VH_HONEYNET_HOST_IP:-x}" 22' 'ct honey true'
row 5c-lateral host internal-blocked:2 "SRC=$WWWIP DST=$ZNCIP .*DPT=22 " "www -> znc :22 (bridge isolate)" 'tcp www "$ZNCIP" 22'
row 5d-honey-out host honeypot-egress:2 "HONEY-OUT:.*SRC=$HONEYIP DST=1\.1\.1\.1 " "honey -> 1.1.1.1:443" 'tcp honey 1.1.1.1 443'
row 5d-canary-out host canary-egress:2 "CANARY-OUT:.*SRC=$CANARYIP DST=1\.1\.1\.1 " "canary -> 1.1.1.1:443" 'tcp canary 1.1.1.1 443'
want=$((want + 5))
# SR-16: the honeypot's resolver asks the host (honeynet dns.mode=none): nothing resolves,
# the query is HONEY-IN (the control: the name did NOT resolve)
row 16-honey-dns host honeypot-to-host:2 "HONEY-IN:.*SRC=$HONEYIP .*DPT=53 " "honey: a DNS lookup (getent) through the host" \
  'ct honey getent ahostsv4 "deb.debian.org" > "$SSHTMP/dns" 2>&1; true' '! test -s "$SSHTMP/dns"'
want=$((want + 1))
# SR-18: IPv6. The bridges have no IPv6 and the host doesn't forward it: the canary and the
# honeypot have link-local addresses only, and reach nothing with them
ll() { ct "$1" ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1; }
LMLL=$(ll logmon)
row 18-v6-canary host internal-blocked:2 "FWD-DROP:.*SRC=fe80[^ ]* DST=fe80[^ ]* .*DPT=514 " "canary -> logmon :514 over IPv6 link-local (allowed over IPv4)" \
  '! ct canary timeout 4 bash -c "exec 3<>/dev/tcp/$LMLL%eth0/514" 2>/dev/null' 'ct canary timeout 4 bash -c "exec 3<>/dev/tcp/$LOGMONIP/514"'
want=$((want + 1))
v6x() { # ROLE: what answers an IPv6 all-nodes ping from ROLE's eth0, other than itself
  local me; me=$(ll "$1")
  ct "$1" ping -6 -c 2 -W 1 "ff02::1%eth0" 2>/dev/null | sed -n 's/^.* bytes from \([^ %]*\).*/\1/p' | sort -u | grep -vx "$me"
}
for c in canary honey; do
  if ! ct "$c" sh -c 'command -v ping' >/dev/null 2>&1; then bad "18-v6-$c-nd: no ping in $c: couldn't look"
  elif [[ -z $(ll "$c") ]]; then bad "18-v6-$c-nd: $c has no IPv6 link-local address: the check would prove nothing"
  else x=$(v6x "$c"); [[ -z $x ]] && ok "18-v6-$c-nd: nothing but $c itself answers IPv6 on its link" || bad "18-v6-$c-nd: IPv6 answers from: $x"; fi
done
want=$((want + 2))
# 6-11, 17: host and container plumbing (SR-08)
WGIF=$(wg show interfaces 2>/dev/null | awk '{print $1}')
PK=$(wg genkey | wg pubkey)
row 6-wg host GAP:SR-08 "[Ww]ire[Gg]uard|$WGIF: |peer" "host: a real wg set: a peer added and removed" \
  'wg set "$WGIF" peer "$PK" allowed-ips 10.255.255.250/32 && wg show "$WGIF" peers > "$SSHTMP/wg" && wg set "$WGIF" peer "$PK" remove' 'grep -q "$PK" "$SSHTMP/wg"'
row 7-systemd www GAP:SR-08 "heartbeat\.timer" "www: a real systemctl stop/start of a timer" 'ct www systemctl stop heartbeat.timer && ct www systemctl start heartbeat.timer'
printf 'Package: vc-cov\nVersion: 1.0\nArchitecture: all\nMaintainer: lab <lab@example.invalid>\nDescription: coverage\n' > "$SSHTMP/control"
mkdir -p "$SSHTMP/deb/DEBIAN" && cp "$SSHTMP/control" "$SSHTMP/deb/DEBIAN/" && dpkg-deb --root-owner-group -b "$SSHTMP/deb" "$SSHTMP/vc-cov.deb" >/dev/null
row 8-dpkg www GAP:SR-08 "vc-cov" "www: a real dpkg -i and -r of a package" \
  'incus file push -q "$SSHTMP/vc-cov.deb" "$(ctname www)/root/vc-cov.deb" && ct www dpkg -i /root/vc-cov.deb >/dev/null && ct www dpkg -r vc-cov >/dev/null' \
  'ct www grep -q "remove vc-cov" /var/log/dpkg.log'
row 9-incus host GAP:SR-08 "user\.vc|$TAG" "host: a real incus config set/unset on www" \
  'incus config set "$(ctname www)" user.vc="$TAG" && incus config get "$(ctname www)" user.vc > "$SSHTMP/inc" && incus config unset "$(ctname www)" user.vc' 'grep -qx "$TAG" "$SSHTMP/inc"'
row 10-cron www GAP:SR-08 "vc$$" "www: a file dropped into /etc/cron.d" \
  'ct www sh -c "mkdir -p /etc/cron.d && echo \"# vc$$\" > /etc/cron.d/vc$$"' 'ct www sh -c "grep -q vc$$ /etc/cron.d/vc$$ && rm -f /etc/cron.d/vc$$"'
row 11-segfault host GAP:SR-08 "segfault at|vc-segv-$TAG" "host: a real segfault (python3 dereferencing NULL)" \
  'python3 -I -c "import ctypes, sys; sys.argv[0]=\"vc-segv-$TAG\"; ctypes.string_at(0)" 2>/dev/null; true' 'true'
row 17-clock host GAP:SR-08 "Time has been changed|clock" "host: a real clock set (to the same second)" 'date -s "@$(date +%s)" > "$SSHTMP/clk"' 'test -s "$SSHTMP/clk"'
want=$((want + 7))
# 12, 13 decoys
body="username=$TAG&password=x"
row 12-canary-http www canary-hit:1 "$TAG" "www -> canary http POST (a login)" \
  'for i in 1 2 3; do ct www timeout 6 bash -c "exec 3<>/dev/tcp/$CANARYIP/${VH_CANARY_SERVICES_HTTP_PORT:-80}; printf \"POST /index.html HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${#body}\r\n\r\n$body\" >&3; head -c 20 <&3" >/dev/null 2>&1; sleep 2; ct canary grep -q "$TAG" /var/log/opencanary.log && break; done; true' 'ct canary grep -q "$TAG" /var/log/opencanary.log'
row 12-canary-ssh www canary-hit:1 "\"src_host\": \"$WWWIP\".*\"dst_port\": ${VH_CANARY_SERVICES_SSH_PORT:-22}[,}]|\"dst_port\": ${VH_CANARY_SERVICES_SSH_PORT:-22}.*\"src_host\": \"$WWWIP\"" "www -> canary ssh (a client version string)" \
  'ct www timeout 6 bash -c "exec 3<>/dev/tcp/$CANARYIP/${VH_CANARY_SERVICES_SSH_PORT:-22}; head -c 30 <&3 >/dev/null; printf \"SSH-2.0-OpenSSH_9.0 $TAG\r\n\" >&3; sleep 2" >/dev/null 2>&1; true'
row 13-honey-internal www honey-internal:1 "$TAG-hi" "www -> honey's public address: FTP USER" \
  'ct www timeout 6 bash -c "exec 3<>/dev/tcp/$VH_ROLES_HONEY_PUBLIC_IP/21; head -c 20 <&3 >/dev/null; printf \"USER $TAG-hi\r\nPASS x\r\n\" >&3; sleep 2; head -c 50 <&3" >/dev/null 2>&1; true'
want=$((want + 3))
# 15 backup and digest pulls, viewer
notrun 15a-backup "backup export and pull" "covered by lab/test-backup.sh and redteam S2 (needs 11-backup)"
if [[ -n $VIEWER && -f $VAK ]]; then
  row 15c-vhview host vh-view-refused:2 "vh-view.*nosuch$$|nosuch$$" "host: a real refused viewer request (ssh viewer nosuch...)" \
    'save_file "$VAK"; printf "restrict,command=\"/usr/local/bin/vh-view\" %s\n" "$KEY" >> "$VAK"; ssh "${SSHO[@]}" -b "$HOSTIP" "$VIEWER@$HOSTIP" "nosuch$$" >/dev/null 2>&1; restore_files; true'
else notrun 15c-vhview "vh-view refusal" "no viewer user"; fi
want=$((want + 2))
# 16 defcon stopped: what notices inside the repo? (SR-10)
row 16-defcon-stop logmon GAP:SR-10 "Stopped defcon|defcon\.service: Deactivated|Stopping defcon" "logmon: defcon stopped for 70 s" \
  'ct logmon systemctl stop defcon && sleep 70 && ct logmon grep -qx "defcon=inactive" "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/heartbeat"; hb=$?; ct logmon systemctl start defcon; echo "$hb" > "$SSHTMP/hb"; true'
sed -i "\$s/\$/ (defcon-heartbeat reported inactive: $( [[ $(cat "$SSHTMP/hb" 2>/dev/null) == 0 ]] && echo yes || echo 'not found in the heartbeat file'))/" "$OUT"
want=$((want + 1))
# 18 silence: the 15-minute timeouts are unit-tested in defcon; the lines' arrival is checked here
row 18-heartbeat www VERIFY:SR-08 "heartbeat" "www: heartbeat lines arriving (the silence timeouts: defcon unit tests)" 'ct www systemctl start heartbeat.service'
want=$((want + 1))
# 19 services
row 19b-axfr host dns-axfr-denied:4 "denied|AXFR|transfer" "host -> ns: a real AXFR from a non-secondary" \
  'dig +time=3 +tries=1 @"$NSIP" "$VH_SITE_DOMAIN" AXFR >/dev/null 2>&1; true'
row 19c-znc host znc-auth-fail:3 "\\[vc\\] failed to login" "host -> znc:6697: a real login with a wrong password (TLS)" \
  'python3 -I -c "
import socket, ssl, sys, time
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
s = c.wrap_socket(socket.create_connection((sys.argv[1], 6697), timeout=8))
s.sendall(b\"PASS vc:wrong\r\nNICK vc\r\nUSER $TAG 0 * :vc\r\n\"); time.sleep(3)
print(s.recv(4096)[:200])" "$ZNCIP" > "$SSHTMP/znc" 2>&1; true' 'grep -qiE "incorrect|password|auth|denied|ERROR" "$SSHTMP/znc"'
notrun 19b-stale "dnscheck: a stale secondary" "needs a stale lab secondary (SR-13)"
notrun 19d-disk "disk alerts" "covered by lab/test-defcon-050.sh case 3 (real loopback fill)"
want=$((want + 4))
# ext rows: the events lab/test-coverage.sh made from crash
if [[ -n ${VH_COVERAGE_EXT_T0:-} ]]; then
  row 5a-telescope ext telescope:5 "TELESCOPE:.*SRC=${VH_COVERAGE_EXT_SRC:-x} .*DPT=${VH_COVERAGE_EXT_PORT:-x} " "outside -> the host's public address, a closed port" ''
  row 19a-webprobe ext web-probe:4 "\.env\?$VH_COVERAGE_EXT_TAG-www" "outside -> www (the site name): GET /.env" ''
  row 19a-apex ext web-probe:4 "$VH_COVERAGE_EXT_TAG-apex" "outside -> the apex name (redirect block): GET /.env" ''
  row 19a-http ext web-probe:4 "$VH_COVERAGE_EXT_TAG-http" "outside -> www over http :80 (the site block logs its redirect)" ''
  row 13-honey-login ext honey-test:5 "$VH_COVERAGE_EXT_TAG-ftp" "outside -> honey: an FTP login (crash is trusted in the lab: honey-test; an untrusted source gives honey-login 4)" ''
  notrun 19b-ns53 "outside -> ns :53 from a non-secondary" "crash is the lab's DNS secondary: its queries are allowed by design"
else
  notrun 5a-telescope "outside probes" "VH_COVERAGE_EXT_T0 not set: run lab/test-coverage.sh"
  for r in 19a-webprobe 19a-apex 19a-http 13-honey-login 19b-ns53; do notrun "$r" "outside events" "VH_COVERAGE_EXT_T0 not set"; done
fi
want=$((want + 6))
# --- containment checks (not log rows) ------------------------------------------------------
# SR-17: the pull user reads the summaries, not the alerts file, and is in its own group only
if ct logmon id spool >/dev/null 2>&1; then
  ct logmon runuser -u spool -- test -r "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/heartbeat" &&
    ok "17-spool-reads: spool reads the summaries (control)" || bad "17-spool-reads: spool can't read the summaries"
  if ! ct logmon test -s "$VH_SECRETS_ALERTS_FILE"; then bad "17-spool-alerts: no alerts file: nothing to prove"
  elif ct logmon runuser -u spool -- cat "$VH_SECRETS_ALERTS_FILE" >/dev/null 2>&1; then bad "17-spool-alerts: spool can read $VH_SECRETS_ALERTS_FILE (SR-17)"
  else ok "17-spool-alerts: spool can't read $VH_SECRETS_ALERTS_FILE"; fi
else notrun 17-spool-reads "pull user" "no spool user"; notrun 17-spool-alerts "pull user" "no spool user"; fi
want=$((want + 2))
# SR-19: a symlink planted in a container's log path must resolve inside the container, never
# against the host's files (the viewers ran as host root on the rootfs path). Positive control:
# the container's own file at the link's target is what the viewer shows.
sr19() { # ROLE LOGPATH VIEWER JSON (@M@: the marker)
  local c=$1 f=$2 v=$3 fmt=$4 h c2 out1 out2 tgt=/root/vc-sr19-$$.json
  h="host$TAG"; c2="ct$TAG"
  printf '%s\n' "${fmt/@M@/$h}" > "$tgt"
  ct "$c" sh -c "mv '$f' '$f.vcsave' && ln -s '$tgt' '$f'" || { bad "19-symlink-$c: couldn't plant the link"; rm -f "$tgt"; return; }
  out1=$(timeout 6 "/usr/local/bin/$v" -n 5 2>&1 || true)
  printf '%s\n' "${fmt/@M@/$c2}" | ct "$c" sh -c "cat > '$tgt'"
  out2=$(timeout 6 "/usr/local/bin/$v" -n 5 2>&1 || true)
  ct "$c" sh -c "rm -f '$f' '$tgt'; mv '$f.vcsave' '$f'"; rm -f "$tgt"
  if grep -q "$h" <<<"$out1$out2"; then bad "19-symlink-$c: $v followed a planted symlink to the HOST's file (SR-19)"
  elif grep -q "$c2" <<<"$out2"; then ok "19-symlink-$c: $v resolves the planted link inside $c (its own file shown, the host's not)"
  else bad "19-symlink-$c: $v showed neither file: the check proved nothing"; fi
}
if [[ -x /usr/local/bin/weblog ]]; then
  sr19 www "${VH_SITE_ACCESS_LOG_PATH:-/var/log/caddy/access.log}" weblog '{"ts":1,"request":{"remote_ip":"@M@","method":"GET","uri":"/","headers":{}},"status":200}'
else notrun 19-symlink-www "weblog" "no weblog"; fi
if [[ -x /usr/local/bin/honeylog ]]; then
  sr19 honey "${VH_HONEY_LOG_FILE:-/var/log/opencanary.log}" honeylog '{"utc_time":"2026-12-04 00:00:00.0","src_host":"@M@","dst_port":21,"logtype":2000,"logdata":{}}'
else notrun 19-symlink-honey "honeylog" "no honeylog"; fi
want=$((want + 2))
# SR-20: an attacker's terminal escape (a real FTP login to the honeypot with ESC in the user
# name) reaches honeylog's output without the ESC
if [[ -x /usr/local/bin/honeylog ]]; then
  ct www timeout 6 bash -c "exec 3<>/dev/tcp/$VH_ROLES_HONEY_PUBLIC_IP/21; head -c 20 <&3 >/dev/null; printf 'USER $TAG-esc\033[31mred\r\nPASS x\r\n' >&3; sleep 2" >/dev/null 2>&1 || true
  sleep 3; out=$(timeout 6 /usr/local/bin/honeylog -n 200 2>/dev/null | grep -a "$TAG-esc" || true)
  if [[ -z $out ]]; then bad "20-escape: the login never showed in honeylog: the check proved nothing"
  elif grep -q $'\033\[31m' <<<"$out"; then bad "20-escape: honeylog printed the attacker's ESC sequence (SR-20)"
  else ok "20-escape: honeylog shows the login with its ESC replaced"; fi
else notrun 20-escape "honeylog" "no honeylog"; fi
want=$((want + 1))
expect "$want" "coverage rows"
done_
