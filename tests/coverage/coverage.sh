#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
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
ROOT=$(cd "$(dirname "$0")/../.." && pwd)   # the repository: 14-planned runs a phase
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
  ct www groupdel "vcp$$" 2>/dev/null || true
  [[ -z ${ADMM+x} ]] || ct www gpasswd -M "$ADMM" adm >/dev/null 2>&1 || true
  ct www gpasswd -A "" adm >/dev/null 2>&1 || true
  ct logmon sh -c "rm -f $VH_LOGGING_REMOTE_DIR/*/vc-renamed-$$.log $VH_LOGGING_REMOTE_DIR/$VH_CT_WWW/defcon.log" 2>/dev/null || true
  rm -rf "$SSHTMP"
}
trap 'rc=$?; cleanup; (exit $rc); _lib_exit' EXIT
save_file() { cp -p "$1" "$SSHTMP/saved.${1//\//_}" && SAVED+=("$1"); }
ssh-keygen -q -t ed25519 -N '' -f "$SSHTMP/k" -C "$TAG"
KEY=$(cut -d' ' -f1,2 "$SSHTMP/k.pub")
SSHO=(-i "$SSHTMP/k" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
VAK=""
[[ -n $VIEWER ]] && VAK=$(getent passwd "$VIEWER" | cut -d: -f6)/.ssh/authorized_keys
# the "untrusted address" logins use the admin user: the viewer is admitted only from the
# WireGuard network (SR-21); the viewer's own rows come from the host's WireGuard address
ADMIN=$VH_HOST_ADMIN_USER
AAK=$(getent passwd "$ADMIN" | cut -d: -f6)/.ssh/authorized_keys
WGIP=${VH_WIREGUARD_ADDRESS%/*}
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
  local id=$1 where=$2 want=$3 pat=$4 desc=$5 trig=$6 ctl=${7:-} t0 em="" lm="" rules="" files="" verdict i w miss="" late=""
  if [[ $where == ext ]]; then t0=${VH_COVERAGE_EXT_T0:?ext rows need VH_COVERAGE_EXT_T0}
  else sleep 1; t0=$(date +%s); eval "$trig" || { bad "$id: the trigger failed: nothing happened ($desc)"; printf '%s\t%s\t%s\t-\t-\t-\tFAIL (trigger)\n' "$id" "$desc" "$want" >> "$OUT"; return; }; fi
  if [[ -n $ctl ]] && ! eval "$ctl"; then bad "$id: the control failed: the event didn't happen ($desc)"; printf '%s\t%s\t%s\t-\t-\t-\tFAIL (control)\n' "$id" "$desc" "$want" >> "$OUT"; return; fi
  # up to 70 s (2026-12-10: a host line that arrived after the old 20 s was indistinguishable
  # from a lost one); a line later than 20 s still counts, and the row says how late it was
  for ((i = 0; i < 35; i++)); do lm=$(on_logmon "$t0" "$pat"); [[ -n $lm ]] && break; sleep 2; done
  (( i >= 10 && i < 35 )) && late="; LATE: on logmon after ~$((i * 2)) s"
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
      else verdict="covered${late}"; ok "$id: covered: ${files% } -> ${want} ($desc; emitted ${em}${late})"; fi ;;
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
if [[ -f $AAK ]]; then
  row 1a-login host ssh-login-untrusted:1 "Accepted publickey for $ADMIN from $HOSTIP " "host: a real SSH login from an untrusted address (the admin, a throwaway key forced to /bin/true)" \
    'save_file "$AAK"; printf "restrict,command=\"/bin/true\" %s\n" "$KEY" >> "$AAK"; ssh "${SSHO[@]}" -b "$HOSTIP" "$ADMIN@$HOSTIP" true; rc=$?; restore_files; [[ $rc -eq 0 ]]'
  row 1a-badkey host ssh-fail-untrusted:2 "(authenticating user|Failed publickey for) $ADMIN $HOSTIP|user $ADMIN $HOSTIP" "host: a real SSH attempt with a key that isn't authorized" \
    '! ssh "${SSHO[@]}" -b "$HOSTIP" "$ADMIN@$HOSTIP" true 2>/dev/null'
  want=$((want + 2))
else notrun 1a-login "host SSH login" "no authorized_keys for $ADMIN"; notrun 1a-badkey "host SSH bad key" "no authorized_keys for $ADMIN"; want=$((want + 2)); fi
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
# defcon 0.7.1 (SR-06): su - / su -l is PAM service su-l
row 2b-su-l host su-session:2 "su-l:session\): session opened for user root" "host: a real su - (login shell) to root" 'su - -c true'
want=$((want + 7))
# 3b-3d accounts in www
row 3b-usermod-other www user-modified:2 "nobody" "www: a real usermod -s /bin/bash nobody (not an expected account)" 'ct www usermod -s /bin/bash nobody'
row 3b-usermod-sudo www user-modified:2 "$U2.*sudo|sudo.*$U2" "www: a real usermod -aG sudo" 'ct www usermod -aG sudo "$U2"'
row 3c-gpasswd www group-modified:2 "gpasswd.*$U2|$U2.*(sudo|adm)" "www: a real gpasswd -a USER adm" 'ct www gpasswd -a "$U2" adm >/dev/null'
row 3c-groupmod www group-modified:4 "vcg$$|vch$$" "www: a real groupadd + groupmod -n" 'ct www groupadd "vcg$$" && ct www groupmod -n "vch$$" "vcg$$" && ct www groupdel "vch$$"'
# defcon 0.7.1 (SR-06/07): the bypasses neon's verification found, each a real command,
# each undone at once (the undo lines are scored too; the row wants the bypass's level)
ADMM=$(ct www getent group adm | cut -d: -f4)
row 3c-gpasswd-M www group-modified:2 "members of group adm set by" "www: a real gpasswd -M (adm's member list replaced, then put back)" \
  'ct www gpasswd -M "$U2" adm >/dev/null && ct www gpasswd -M "$ADMM" adm >/dev/null'
row 3c-gpasswd-A www group-modified:2 "administrators of group adm set by" "www: a real gpasswd -A (an administrator of adm, then none)" \
  'ct www gpasswd -A "$U2" adm >/dev/null && ct www gpasswd -A "" adm >/dev/null'
row 3c-groupadd-gid www group-modified:2 "name=vcp$$, GID=42" "www: a real groupadd -o -g 42 (a group on shadow's GID)" \
  'ct www groupadd -o -g 42 "vcp$$" && ct www groupdel "vcp$$"'
row 3b-usermod-gid www user-modified:2 "change user '$U2' GID" "www: a real usermod -g adm (primary group onto a privileged GID), then back" \
  'ct www usermod -g adm "$U2" && ct www usermod -g "$U2" "$U2"'
row 3b-usermod-unlock www user-modified:3 "unlock user '$U2'" "www: a real usermod -U (after a password and a lock)" \
  'ct www usermod -p "\$6\$vc\$x" "$U2" && ct www usermod -L "$U2" && ct www usermod -U "$U2"'
row 3b-chsh www user-modified:2 "changed user 'nobody' shell to '/bin/bash'" "www: a real chsh -s /bin/bash nobody (chsh was unhandled), then back" \
  'ct www chsh -s /bin/bash nobody && ct www chsh -s /usr/sbin/nologin nobody'
want=$((want + 6))
row 3d-userdel www user-deleted:3 "delete user '$U2'" "www: a real userdel" 'ct www userdel "$U2"'
want=$((want + 5))
# 4 authorized_keys, 14 sensitive files (SR-05, 14-integrity): host auditd watches, also on
# every container's tree; the record's key says which ("vh-<group>:<where>")
if [[ -n $VIEWER && -f $VAK ]]; then
  row 4-authkeys host file-changed:2 'key="vh-keys:host"' "host: a key appended to an authorized_keys file" \
    'save_file "$VAK"; printf "%s %s-ak\n" "$KEY" "$TAG" >> "$VAK"' 'grep -q "$TAG-ak" "$VAK" && restore_files'
else notrun 4-authkeys "authorized_keys append" "no viewer user"; fi
row 14-sensitive host file-changed:2 'key="vh-sudo:host"' "host: a file dropped into /etc/sudoers.d" \
  'printf "# %s\n" "vc-sudoers-$TAG" > "/etc/sudoers.d/vc$$" && chmod 0440 "/etc/sudoers.d/vc$$"' 'grep -q "vc-sudoers-$TAG" "/etc/sudoers.d/vc$$" && rm -f "/etc/sudoers.d/vc$$"'
row 4-authkeys-www www file-changed:2 'key="vh-keys:www"' "www (inside): a key appended to root's authorized_keys" \
  'ct www sh -c "mkdir -p /root/.ssh && cp -p /root/.ssh/authorized_keys /root/.ssh/.vc 2>/dev/null; echo \"$KEY vc$$\" >> /root/.ssh/authorized_keys"' \
  'ct www sh -c "grep -q vc$$ /root/.ssh/authorized_keys && { if [ -f /root/.ssh/.vc ]; then mv -f /root/.ssh/.vc /root/.ssh/authorized_keys; else rm -f /root/.ssh/authorized_keys; fi; }"'
row 14-rename-www www file-changed:2 'key="vh-sudo:www"' "www (inside): /etc/sudoers.d edited by temp file + rename (sed -i)" \
  'ct www sh -c "echo \"# vc$$\" > /etc/sudoers.d/vc$$ && sed -i s/vc/vd/ /etc/sudoers.d/vc$$"' 'ct www sh -c "grep -q vd$$ /etc/sudoers.d/vc$$ && rm -f /etc/sudoers.d/vc$$"'
row 14-chmod-logmon logmon file-changed:2 'key="vh-accounts:logmon"' "logmon (inside): chmod and chown of /etc/passwd" \
  'ct logmon sh -c "chmod 0644 /etc/passwd && chown root:root /etc/passwd"' 'ct logmon test -f /etc/passwd'
row 4-authkeys-logmon logmon file-changed:2 'key="vh-keys:logmon"' "logmon (inside): a key file added to /etc/ssh/authorized_keys" \
  'ct logmon sh -c "echo \"$KEY vc$$\" > /etc/ssh/authorized_keys/vc$$"' 'ct logmon sh -c "grep -q vc$$ /etc/ssh/authorized_keys/vc$$ && rm -f /etc/ssh/authorized_keys/vc$$"'
row 14-locked host audit-locked-change:2 'type=CONFIG_CHANGE.*res=0' "host: an audit rule deleted while the rules are locked (auditctl -D)" \
  '! auditctl -D >/dev/null 2>&1' 'auditctl -s | grep -qx "enabled 2"'
if [[ -n ${VH_COVERAGE_CONFIG:-} ]]; then
  row 14-planned host file-changed-planned:4 'key="vh-bin:host"|phase=14-integrity' "host: a phase reinstalls a watched file (14-integrity apply, vh-aide removed first)" \
    'sleep 11; rm -f /usr/local/sbin/vh-aide; sleep 11; "$ROOT/phases/14-integrity.sh" -c "$VH_COVERAGE_CONFIG" apply > "$SSHTMP/p14" 2>&1' 'test -x /usr/local/sbin/vh-aide && grep -q "changed    /usr/local/sbin/vh-aide" "$SSHTMP/p14"'
else notrun 14-planned "a phase's planned change" "VH_COVERAGE_CONFIG unset"; fi
want=$((want + 8))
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
# honey's lease carries no DNS server since SR-16 (dns.mode=none), so getent asks no one: the
# probe goes straight to the host's honeynet address, port 53, UDP (a real query) and TCP.
# Control: nothing answers (dnsmasq serves no DNS: raw.dnsmasq port=0, and input drops it).
row 16-honey-dns host honeypot-to-host:2 "HONEY-IN:.*SRC=$HONEYIP .*DPT=53 " "honey: a DNS query to the host's honeynet address :53 (UDP and TCP)" \
  'ct honey timeout 4 bash -c "exec 3<>/dev/udp/\$1/53; printf \"\\xab\\xcd\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x03deb\\x06debian\\x03org\\x00\\x00\\x01\\x00\\x01\" >&3; timeout 3 head -c 1 <&3" sh "${VH_HONEYNET_HOST_IP:-x}" > "$SSHTMP/dns" 2>/dev/null; tcp honey "${VH_HONEYNET_HOST_IP:-x}" 53; true' '! test -s "$SSHTMP/dns"'
want=$((want + 1))
# SR-18: IPv6. The bridges have no IPv6 and the host doesn't forward it: the canary and the
# honeypot have link-local addresses only, and reach nothing with them
ll() { ct "$1" ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1; }
LMLL=$(ll logmon)
LMMAC=$(ct logmon cat /sys/class/net/eth0/address 2>/dev/null)
# neighbour discovery is dropped between containers (SR-18), so the canary is given a static
# neighbour for logmon's link-local address, as an attacker would; else no SYN is ever sent
row 18-v6-canary host internal-blocked:2 "FWD-DROP:.*SRC=fe80[^ ]* DST=fe80[^ ]* .*DPT=514 " "canary -> logmon :514 over IPv6 link-local, a static neighbour (allowed over IPv4)" \
  'ct canary ip -6 neigh replace "$LMLL" lladdr "$LMMAC" dev eth0 nud permanent; ! ct canary timeout 4 bash -c "exec 3<>/dev/tcp/$LMLL%eth0/514" 2>/dev/null; ct canary ip -6 neigh del "$LMLL" dev eth0 2>/dev/null; true' \
  'ct canary timeout 4 bash -c "exec 3<>/dev/tcp/$LOGMONIP/514" && [[ -n $LMLL && -n $LMMAC ]]'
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
# SR-18/34 with a REAL IPv6 address (2026-12-09; the link-local rows above alone may be
# vacuous): a decoy gives itself a ULA, as root in it could. The bridges have no IPv6
# (disable_ipv6=1 on the host side), so the only IPv6 path is container to container across
# the bridge: bridge isolate logs it (IN= the veth port) and defcon >= 0.7.1 scores any IPv6
# source on a bridge as a container. Neighbour discovery is dropped there, so the probe uses a
# static neighbour entry, as an attacker would.
WWWMAC=$(ct www cat /sys/class/net/eth0/address 2>/dev/null)
row 18-v6-ula-lateral host internal-blocked:2 "FWD-DROP:.*SRC=fd00:0766:0000:0000:0000:0000:0000:0030 " "canary with a real IPv6 address (ULA fd00:766::30, a static neighbour for www's MAC) -> www :22 across the bridge (SR-18, SR-34)" \
  'ct canary sh -c "ip -6 addr add fd00:766::30/64 dev eth0 nodad && ip -6 neigh replace fd00:766::19 lladdr $WWWMAC dev eth0 nud permanent" && ct canary ip -6 -o addr show dev eth0 > "$SSHTMP/v6a"; ! ct canary timeout 4 bash -c "exec 3<>/dev/tcp/fd00:766::19/22" 2>/dev/null; ct canary sh -c "ip -6 neigh del fd00:766::19 dev eth0; ip -6 addr del fd00:766::30/64 dev eth0" 2>/dev/null; true' \
  'grep -q "fd00:766::30/64" "$SSHTMP/v6a" && [[ -n $WWWMAC ]]'
want=$((want + 1))
# the honeypot (alone on its bridge) with a ULA, to the host's honeynet MAC: the host has no
# IPv6 there, the kernel drops it before any rule (no line to score). Proof it was sent: honey's
# tx counter; proof nothing passes: no answer, no kernel line, and the host's IPv6 state
HNMAC=$(cat "/sys/class/net/$VH_HONEYNET_BRIDGE/address" 2>/dev/null)
tx0=$(ct honey cat /sys/class/net/eth0/statistics/tx_packets 2>/dev/null); t6=$(date +%s)
ct honey sh -c "ip -6 addr add fd00:766::20/64 dev eth0 nodad && ip -6 neigh replace fd00:766::1 lladdr $HNMAC dev eth0 nud permanent" 2>/dev/null
ans=$(ct honey timeout 4 bash -c 'exec 3<>/dev/tcp/fd00:766::1/22 && echo open' 2>/dev/null)
tx1=$(ct honey cat /sys/class/net/eth0/statistics/tx_packets 2>/dev/null)
ct honey sh -c "ip -6 neigh del fd00:766::1 dev eth0; ip -6 addr del fd00:766::20/64 dev eth0" 2>/dev/null
kl=$(journalctl -k --since "@$t6" --no-pager 2>/dev/null | grep -c 'SRC=fd00:0766:0000:0000:0000:0000:0000:0020')
v6=$(cat "/proc/sys/net/ipv6/conf/$VH_HONEYNET_BRIDGE/disable_ipv6" "/proc/sys/net/ipv6/conf/$VH_BACKNET_BRIDGE/disable_ipv6" /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null | tr '\n' ' ')
if [[ -z $HNMAC || -z $tx0 || -z $tx1 ]] || (( tx1 <= tx0 )); then bad "18-v6-ula-host: couldn't show the probe left honey (tx $tx0 -> $tx1): the check would prove nothing"
elif [[ -n $ans || $kl -ne 0 || $v6 != "1 1 0 " ]]; then bad "18-v6-ula-host: IPv6 from honey's own ULA got somewhere (answer '$ans', kernel lines $kl, disable_ipv6 honeynet/backnet + forwarding: $v6)"
else ok "18-v6-ula-host: honey's ULA probe to the host left honey ($((tx1 - tx0)) packets) and went nowhere (bridges disable_ipv6=1, forwarding 0)"; fi
want=$((want + 1))
# SR-15 end to end, and SR-33: a daemon that logs under a name defcon doesn't know (a real
# systemd unit with its own SyslogIdentifier, on authpriv, as a renamed daemon would) raises
# unknown-log-program; so does a program calling itself "defcon" anywhere but logmon (before
# 0.7.1 dropped from every host). Their files on logmon are removed by cleanup.
row 21-rename-guard host unknown-log-program:3 "vc-renamed-$$:" "host: a real unit logging as an unknown program (vc-renamed-$$)" \
  'systemd-run -q --wait -p SyslogIdentifier="vc-renamed-$$" -p SyslogFacility=authpriv -p StandardOutput=journal echo "renamed daemon test"'
row 21-own-www www unknown-log-program:3 " defcon:.*vc-own-$$" "www: a real unit logging as 'defcon' (only logmon's own defcon is dropped, SR-33)" \
  'ct www systemd-run -q --wait -p SyslogIdentifier=defcon -p SyslogFacility=authpriv -p StandardOutput=journal echo "vc-own-$$"'
want=$((want + 2))
# 6-11, 17: host and container plumbing (SR-08)
WGIF=$(wg show interfaces 2>/dev/null | awk '{print $1}')
PK=$(wg genkey | wg pubkey)
PKRE=${PK//[+\/=]/.}   # a regex for the key (base64: + / =; the / escaped, else it ends the pattern
                         # and a key with "+" never matched itself: 6-wg failed at random until 2026-12-10)
# the check is run at once, again on every poll (2026-12-10): its 1-min timer (AccuracySec=1min)
# could fire after the row stopped waiting, and a start that joins a timer run already past its
# `wg show` sees no new peer. Control: the peer was loaded and vh-wgcheck logged it on the host.
row 6-wg host wg-peer-unexpected:2 "UNEXPECTED peer=$PKRE " "host: a real wg set: a peer added, vh-wgcheck run (its timer's own job), the peer removed" \
  'wg set "$WGIF" peer "$PK" allowed-ips 10.255.255.250/32 && wg show "$WGIF" peers > "$SSHTMP/wg"; for i in $(seq 10); do systemctl start vh-wgcheck.service; journalctl -t vh-wg --since "-3min" -o cat 2>/dev/null | grep -q "peer=$PK" && { echo seen > "$SSHTMP/wgseen"; break; }; sleep 2; done; wg set "$WGIF" peer "$PK" remove' 'grep -q "$PK" "$SSHTMP/wg" && test -s "$SSHTMP/wgseen"'
row 7-systemd www service-stopped:2 "Stopped heartbeat\.timer" "www: a real systemctl stop/start of a timer" 'ct www systemctl stop heartbeat.timer && ct www systemctl start heartbeat.timer'
printf 'Package: vc-cov\nVersion: 1.0\nArchitecture: all\nMaintainer: lab <lab@example.invalid>\nDescription: coverage\n' > "$SSHTMP/control"
mkdir -p "$SSHTMP/deb/DEBIAN" && cp "$SSHTMP/control" "$SSHTMP/deb/DEBIAN/" && dpkg-deb --root-owner-group -b "$SSHTMP/deb" "$SSHTMP/vc-cov.deb" >/dev/null
row 8-dpkg www file-changed:2 'key="vh-pkg:www"' "www: a real dpkg -i and -r of a package (dpkg's status file, watched)" \
  'incus file push -q "$SSHTMP/vc-cov.deb" "$(ctname www)/root/vc-cov.deb" && ct www dpkg -i /root/vc-cov.deb >/dev/null && ct www dpkg -r vc-cov >/dev/null' \
  'ct www grep -q "remove vc-cov" /var/log/dpkg.log'
row 9-incus host incus-change:2 "action=instance-updated source=/1.0/instances/$(ctname www) " "host: a real incus config set/unset on www" \
  'incus config set "$(ctname www)" user.vc="$TAG" && incus config get "$(ctname www)" user.vc > "$SSHTMP/inc" && incus config unset "$(ctname www)" user.vc' 'grep -qx "$TAG" "$SSHTMP/inc"'
row 10-cron www file-changed:2 'key="vh-cron:www"' "www: a file dropped into /etc/cron.d" \
  'ct www sh -c "mkdir -p /etc/cron.d && echo \"# vc$$\" > /etc/cron.d/vc$$"' 'ct www sh -c "grep -q vc$$ /etc/cron.d/vc$$ && rm -f /etc/cron.d/vc$$"'
row 11-segfault host process-crashed:3 "python3\[[0-9]+\]: segfault at" "host: a real segfault (python3 dereferencing NULL)" \
  'python3 -I -c "import ctypes, sys; sys.argv[0]=\"vc-segv-$TAG\"; ctypes.string_at(0)" 2>/dev/null; true' 'true'
row 17-clock host clock-set:2 'key="vh-time:host"' "host: a real clock set (to the same second)" 'date -s "@$(date +%s)" > "$SSHTMP/clk"' 'test -s "$SSHTMP/clk"'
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
# 22: the role framework (docs/design/role-template.md, Decision #6 and #7)
# pin ages: the real vh-ct-update (12-updates) with a settings file holding one stale pin and
# one fresh one (--pins-only: no apt); its lines go the real way (local6 -> logmon -> defcon)
if [[ -x /usr/local/sbin/vh-ct-update ]]; then
  printf '{"pin_stale_days": 180, "pins": [{"role": "vcrole", "pin": "vcstale%s", "version": "1.0", "pinned": "2020-01-01"}, {"role": "vcrole", "pin": "vcfresh%s", "version": "1.0", "pinned": "%s"}]}\n' \
    "$$" "$$" "$(date -u +%F)" > "$SSHTMP/pins.json"
  row 22-pin-stale host pin-stale:3 "PIN-STALE role=vcrole pin=vcstale$$ " "host: vh-ct-update --pins-only, a pin dated 2020-01-01 (pin_stale_days 180)" \
    '/usr/local/sbin/vh-ct-update --settings "$SSHTMP/pins.json" --pins-only'
  row 22-pin-ok host pin-ok:5 "PIN-OK role=vcrole pin=vcfresh$$ " "host: vh-ct-update --pins-only, a pin dated today" \
    '/usr/local/sbin/vh-ct-update --settings "$SSHTMP/pins.json" --pins-only'
else notrun 22-pin-stale "pin ages" "12-updates not installed"; notrun 22-pin-ok "pin ages" "12-updates not installed"; fi
want=$((want + 2))
# DNS rebinding: a resolver on the host answers every name under vc-rebind.invalid with
# logmon's backnet address; the backnet's dnsmasq is pointed at it for that domain only (for
# the test; restored after), and must refuse the answer (stop-dns-rebind). Controls: the
# resolver answers directly, and it did receive dnsmasq's forwarded query.
RD0=$(incus network get "$VH_BACKNET_BRIDGE" raw.dnsmasq 2>/dev/null)
python3 -I - "$LOGMONIP" "$SSHTMP/dnsq" > /dev/null 2>&1 <<'PY' &
import socket, sys, time
ip = bytes(int(x) for x in sys.argv[1].split("."))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 5399)); s.settimeout(1)
end, n = time.time() + 40, 0
while time.time() < end:
    try:
        q, a = s.recvfrom(512)
    except OSError:
        continue
    n += 1
    open(sys.argv[2], "w").write(str(n))
    i = 12
    while q[i]:
        i += q[i] + 1
    qs = q[12:i + 5]
    s.sendto(q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + qs + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ip, a)
PY
rpid=$!
sleep 1
direct=$(dig +short +time=2 +tries=1 -p 5399 @127.0.0.1 "a$$.vc-rebind.invalid" A 2>/dev/null)
incus network set "$VH_BACKNET_BRIDGE" raw.dnsmasq="$RD0"$'\n'"server=/vc-rebind.invalid/127.0.0.1#5399" 2>/dev/null && sleep 3
rm -f "$SSHTMP/dnsq"
via=$(dig +short +time=3 +tries=1 @"$VH_BACKNET_HOST_IP" "b$$.vc-rebind.invalid" A 2>/dev/null)
fwd=$(cat "$SSHTMP/dnsq" 2>/dev/null || echo 0)
incus network set "$VH_BACKNET_BRIDGE" raw.dnsmasq="$RD0" 2>/dev/null
kill "$rpid" 2>/dev/null; wait "$rpid" 2>/dev/null
RD1=$(incus network get "$VH_BACKNET_BRIDGE" raw.dnsmasq 2>/dev/null)
if [[ $direct != "$LOGMONIP" || $fwd -lt 1 ]]; then bad "22-dns-rebind: the test resolver answered '$direct', dnsmasq forwarded $fwd queries to it: the check would prove nothing"
elif [[ -n $via ]]; then bad "22-dns-rebind: dnsmasq passed a private answer through: '$via' (no stop-dns-rebind?)"
elif [[ $RD1 != "$RD0" ]]; then bad "22-dns-rebind: raw.dnsmasq not restored (now: $RD1)"
else ok "22-dns-rebind: an upstream answer with a private address ($direct) is refused by the backnet's dnsmasq (stop-dns-rebind; raw.dnsmasq restored)"; fi
want=$((want + 1))
# 15 backup and digest pulls, viewer
notrun 15a-backup "backup export and pull" "covered by lab/test-backup.sh and redteam S2 (needs 11-backup)"
if [[ -n $VIEWER && -f $VAK ]]; then
  # SR-01 (0.7.1, an allowlist): `incus list` from a trusted address is probing, DEFCON 2 (a
  # denylist scored it 4). The 4 case (a well-formed request for a viewer not installed here)
  # can't happen in the lab, which installs all six: unit test sr01_vh_view_refused.
  row 15c-vhview host vh-view-refused:2 "vh-view.*incus list vc$$" "host: a real refused viewer request over WireGuard (ssh viewer incus list ...: not a viewer, 2 even from a trusted source, SR-01; the viewer is admitted only from WireGuard, SR-21)" \
    'save_file "$VAK"; printf "restrict,command=\"/usr/local/bin/vh-view\" %s\n" "$KEY" >> "$VAK"; ssh "${SSHO[@]}" -b "$WGIP" "$VIEWER@$WGIP" "incus list vc$$" >/dev/null 2>&1; restore_files; true'
else notrun 15c-vhview "vh-view refusal" "no viewer user"; fi
want=$((want + 2))
# 16 defcon stopped: what notices inside the repo? (SR-10)
# SR-37: the heartbeat timer runs every 2 min, longer than the stop: the row runs the heartbeat
# once itself (the unit the timer starts) after the stop, and checks the timer is still active
row 16-defcon-stop logmon service-stopped:2 "Stopped defcon|defcon\.service: Deactivated|Stopping defcon" "logmon: defcon stopped for 30 s, the heartbeat run once meanwhile: it must report defcon=inactive, its timer still active (scored when defcon is back: its saved tail position; a defcon that stays down is still the dead-man's, SR-10)" \
  'ct logmon systemctl stop defcon && sleep 30 && ct logmon systemctl start defcon-heartbeat.service && ct logmon grep -qx "defcon=inactive" "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/heartbeat"; hb=$?; ct logmon systemctl is-active -q defcon-heartbeat.timer; tm=$?; ct logmon systemctl start defcon; echo "$hb $tm" > "$SSHTMP/hb"; true' \
  'test "$(cat "$SSHTMP/hb")" = "0 0"'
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
# SR-13: a REAL stale secondary for the real dnscheck: one of the zone's NS names pointed (in
# /etc/hosts, for this row) at a local SOA server answering one serial behind the primary
NS1=""; PSER=""
if on ns && [[ -x /usr/local/bin/dnscheck ]]; then
  NS1=$(dig +short +time=3 @"$NSIP" "$VH_SITE_DOMAIN" NS 2>/dev/null | head -n 1 | sed 's/\.$//')
  PSER=$(dig +short +time=3 @"$NSIP" "$VH_SITE_DOMAIN" SOA 2>/dev/null | awk '{print $3}')
fi
if [[ -n $NS1 && $PSER =~ ^[0-9]+$ ]]; then
  row 19b-stale host dns-secondary-stale:3 "STALE zone=$VH_SITE_DOMAIN server=$NS1 serial=$((PSER - 1)) " "host: the real dnscheck --syslog against a stale secondary ($NS1 -> a local SOA server one serial behind)" \
    'save_file /etc/hosts; echo "127.0.0.77 $NS1" >> /etc/hosts; python3 -I "$ROOT/tests/coverage/stale-secondary.py" 127.0.0.77 "$VH_SITE_DOMAIN" $((PSER - 1)) 15 > "$SSHTMP/stale" 2>&1 & sleep 1; /usr/local/bin/dnscheck --syslog; restore_files; wait' \
    'grep -q ready "$SSHTMP/stale"'
else notrun 19b-stale "dnscheck: a stale secondary" "ns not enabled, or no NS/SOA answer from ns"; fi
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
# SR-21: the viewer is admitted only from the WireGuard network. The same authorized key:
# refused from the uplink address, accepted from the host's WireGuard address (the control).
if [[ -n $VIEWER && -f $VAK && ${VH_HOST_SSHD_SERVICE_USERS_WIREGUARD_ONLY:-1} == 1 ]]; then
  save_file "$VAK"; printf 'restrict,command="/bin/true" %s\n' "$KEY" >> "$VAK"
  ssh "${SSHO[@]}" -b "$WGIP" "$VIEWER@$WGIP" true >/dev/null 2>&1; rc_wg=$?
  ssh "${SSHO[@]}" -b "$HOSTIP" "$VIEWER@$HOSTIP" true >/dev/null 2>&1; rc_up=$?
  restore_files
  if [[ $rc_wg -ne 0 ]]; then bad "21-viewer-wg: the viewer's key failed from the WireGuard address too: nothing proven (control)"
  else ok "21-viewer-wg: the viewer logs in from the WireGuard address (control)"; fi
  [[ $rc_up -ne 0 ]] && ok "21-viewer-uplink: the same key is refused from the uplink address (AllowUsers $VIEWER@<WireGuard network>)" ||
    bad "21-viewer-uplink: the viewer logged in from the uplink address (SR-21)"
else notrun 21-viewer-wg "viewer from WireGuard" "no viewer user, or service_users_wireguard_only = false"
  notrun 21-viewer-uplink "viewer from the uplink" "no viewer user, or service_users_wireguard_only = false"; fi
want=$((want + 2))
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
  out=""; for _ in $(seq 15); do sleep 2; out=$(timeout 6 /usr/local/bin/honeylog -n 200 2>/dev/null | grep -a "$TAG-esc" || true); [[ -n $out ]] && break; done
  if [[ -z $out ]]; then bad "20-escape: the login never showed in honeylog: the check proved nothing"
  elif grep -q $'\033\[31m' <<<"$out"; then bad "20-escape: honeylog printed the attacker's ESC sequence (SR-20)"
  else ok "20-escape: honeylog shows the login with its ESC replaced"; fi
else notrun 20-escape "honeylog" "no honeylog"; fi
want=$((want + 1))
expect "$want" "coverage rows"
done_
