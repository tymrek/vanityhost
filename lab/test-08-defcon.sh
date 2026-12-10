#!/usr/bin/env bash
# test-08-defcon.sh: the 08-defcon lab cases, each starting from snapshot 07-roles.
#
# usage: lab/test-08-defcon.sh [CASE...]      CASE = 1, 2 or 3 (default: all three)
#   1  normal run, then the DEFCON doctrine end to end (defcon runs with --dry-run in the
#      lab: alerts are read from its journal in logmon, nothing is sent):
#        - setup: defcon active, ExecStart has --dry-run, user defcon in adm, out_dir
#          0750, the secrets placeholder 0640 root:defcon (never printed), defcon.toml has
#          internal and containers, the heartbeat file is written
#        - the canary's login page answers GET / with 200 (not just a listening port)
#        - a canary hit from www (HTTP login)             -> DEFCON 1 canary-hit
#        - www -> ns tcp/22 (container unicast block)      -> DEFCON 2 internal-blocked
#        - the canary connecting out (to 1.1.1.1:443)      -> DEFCON 2 canary-egress
#        - useradd in the znc container                    -> DEFCON 2 user-added
#        - an sshd "Accepted ... from 203.0.113.9" line    -> DEFCON 1 ssh-login-untrusted
#          (logged on the host with the sshd tag: the real login path is the same rsyslog
#          forwarding, and no untrusted address can reach sshd in the lab)
#        - no multicast/broadcast reaches defcon as internal-blocked
#   2  idempotent second run: lab/idempotency-check.sh 08-defcon; defcon not restarted
#   3  a binary whose sha256 isn't [defcon].binary_sha256 is refused, nothing changes
#
# Needs the defcon 0.4.1 binary built on crash (lab/lab-defcon.sh puts it in the VM).
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP ADMIN CANARY WWW_IP NS_IP SECRETS OUT < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb")); r = c["roles"]
print(c["uplink"]["host_ip"], c["host"]["admin_user"], r["canary"]["backnet_ip"], r["www"]["backnet_ip"],
      r["ns"]["backnet_ip"], c["secrets"]["alerts_file"], c["defcon"]["out_dir"])')
read -r PU PKF < <(python3 -I -c '
import tomllib; d = tomllib.load(open("lab/lab.toml", "rb")).get("defcon", {})
print(d.get("pull_user", "spool"), d.get("pull_authorized_keys_file", ""))')
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")

# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 07-roles 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-secrets.sh" >/dev/null
  "$HERE/lab-defcon.sh" >/dev/null
}
apply() {
  local out rc
  out=$(run phases/08-defcon.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -v '  unchanged  ' | indent
  return $rc
}
# wait up to 60 s for a dry-run alert in defcon's journal (since T0) matching PATTERN
alert() { # T0 PATTERN
  local i
  for ((i = 0; i < 30; i++)); do
    run incus exec logmon -- sh -c "journalctl -u defcon --since @$1 -o cat --no-pager | grep -qE -- '$2'" 2>/dev/null && return 0
    sleep 2
  done
  return 1
}

case1() {
  hr "case 1: normal run, then the DEFCON doctrine end to end"
  fresh
  apply && ok "apply succeeded" || { bad "apply failed"; return; }
  local out
  out=$(run bash -c "incus exec logmon -- sh -c '
    echo unit: \$(systemctl is-active defcon) \$(systemctl show -p ExecStart --value defcon | grep -o -- --dry-run)
    echo groups: \$(id -nG defcon)
    echo out: \$(stat -c \"%U %G %a\" $OUT)
    echo secrets: \$(stat -c \"%U %G %a\" $SECRETS) placeholders=\$(grep -c REPLACE_ME $SECRETS)
    echo toml: \$(grep -cE \"^(internal|containers) +=\" /etc/defcon/defcon.toml)
    systemctl start defcon-heartbeat.service; echo heartbeat: \$(grep -c = $OUT/heartbeat)'" 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "^unit: active --dry-run" <<<"$out" && ok "defcon active, --dry-run (the lab sends nothing)" || bad "defcon not active in dry-run"
  grep -q "^groups: .*adm" <<<"$out" && ok "user defcon in adm" || bad "defcon not in adm"
  # SR-17: with pull access (pull_authorized_keys_file set) defcon:<pull_user> 2750, else defcon:defcon 0750
  if [[ -n $PKF ]]; then want_out="defcon $PU 2750"; else want_out="defcon defcon 750"; fi
  grep -q "^out: $want_out\$" <<<"$out" && ok "$OUT $want_out" || bad "out_dir perms: not '$want_out'"
  grep -q "^secrets: root defcon 640 placeholders=4" <<<"$out" && ok "secrets placeholder 0640 root:defcon (content not printed)" || bad "secrets file wrong"
  grep -q "^toml: 2" <<<"$out" && ok "defcon.toml has internal and containers" || bad "defcon.toml lacks internal/containers"
  grep -q "^heartbeat: [1-9]" <<<"$out" && ok "defcon-heartbeat writes $OUT/heartbeat" || bad "no heartbeat file"

  local t0 tag="vh$RANDOM"
  t0=$(run date +%s)
  sleep 1
  # canary hit from www (first wait until OpenCanary listens: right after a restore it may not yet)
  local up=0
  for _ in $(seq 60); do run incus exec www -- timeout 2 bash -c "</dev/tcp/$CANARY/80" >/dev/null 2>&1 && { up=1; break; }; sleep 2; done
  [[ $up -eq 1 ]] && ok "OpenCanary listens on $CANARY:80" || bad "OpenCanary never listened on $CANARY:80 in 2 min: the canary checks below prove nothing"
  # the page itself, not just the port (production, 2026-12-10: the basicLogin skin has no
  # redirect.html, so every GET / was a 500 while the port listened): GET / must be a 200
  local st
  st=$(run incus exec www -- timeout 6 bash -c "exec 3<>/dev/tcp/$CANARY/80; printf 'GET / HTTP/1.0\r\nHost: $CANARY\r\n\r\n' >&3; head -n 1 <&3" 2>/dev/null | tr -d '\r')
  [[ $st == "HTTP/1."?" 200"* ]] && ok "the canary's login page: GET / -> ${st#HTTP/1.? }" || bad "the canary's login page: GET / -> '${st:-no answer}', not 200"
  t0=$(run date -u +%s)
  # the body's real length (2026-12-10: a fixed 20 matched only a 5-digit $RANDOM; a shorter
  # body left the server waiting, no login was logged, and the check failed ~1 run in 3)
  local body="username=$tag&p=1"
  run incus exec www -- timeout 6 bash -c "exec 3<>/dev/tcp/$CANARY/80; printf 'POST /index.html HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${#body}\r\n\r\n$body' >&3; head -c 50 <&3" >/dev/null 2>&1 || true
  alert "$t0" "DEFCON 1.*" && alert "$t0" "canary-hit" && ok "canary hit from www -> DEFCON 1 canary-hit" || bad "no DEFCON 1 canary-hit"
  alert "$t0" "Runbook: docs/runbook.md#canary-hit" && ok "the page names its runbook entry (docs/runbook.md#canary-hit)" || bad "no runbook anchor in the page"
  # container unicast block
  run incus exec www -- timeout 3 bash -c "</dev/tcp/$NS_IP/22" >/dev/null 2>&1 || true
  alert "$t0" "DEFCON 2 .*internal-blocked|internal-blocked.*" && alert "$t0" "container $WWW_IP blocked going to $NS_IP" &&
    ok "www -> ns tcp/22 -> DEFCON 2 internal-blocked" || bad "no DEFCON 2 internal-blocked"
  # canary egress
  run incus exec canary -- timeout 4 bash -c "</dev/tcp/1.1.1.1/443" >/dev/null 2>&1 || true
  alert "$t0" "canary-egress" && ok "canary egress -> DEFCON 2 canary-egress" || bad "no canary-egress"
  # new account
  run incus exec znc -- useradd --no-create-home --shell /usr/sbin/nologin "vh$tag" >/dev/null 2>&1 || true
  alert "$t0" "user-added" && ok "useradd in znc -> DEFCON 2 user-added" || bad "no user-added"
  run incus exec znc -- userdel "vh$tag" >/dev/null 2>&1 || true
  # a REAL untrusted SSH login (2026-12-09: was a forged `logger -t sshd` line, and Debian 13
  # logs logins as sshd-session): the admin with a throwaway key forced to /bin/true, from the
  # host's own public address (not trusted; it arrives over lo), the key removed again
  run bash -c 'set -e; a=$(getent passwd "$1" | cut -d: -f6)/.ssh/authorized_keys; k=$(mktemp -d)
    ssh-keygen -q -t ed25519 -N "" -f "$k/k"; cp -p "$a" "$k/ak"
    printf "restrict,command=\"/bin/true\" %s\n" "$(cat "$k/k.pub")" >> "$a"
    ssh -i "$k/k" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -b "$2" "$1@$2" true && rc=0 || rc=$?
    cp -p "$k/ak" "$a"; rm -rf "$k"; exit $rc' _ "$ADMIN" "$IP" >/dev/null 2>&1 && ok "a real SSH login as $ADMIN from $IP (untrusted)" || bad "the real untrusted SSH login failed: the next check would prove nothing"
  alert "$t0" "ssh-login-untrusted" && ok "the real login from $IP -> DEFCON 1 ssh-login-untrusted" || bad "no ssh-login-untrusted"
  out=$(run incus exec logmon -- sh -c "journalctl -u defcon --since @$t0 -o cat --no-pager | grep -E '^\\[dry-run ntfy' " 2>&1) || true
  printf '%s\n' "$out" | cut -c1-150 | indent
  # the case raised several alerts above, so an empty journal read means the read failed
  if nonempty "defcon's dry-run alerts since the case began" "$out"; then
    ! grep -qE "internal-blocked.*(224\\.|255\\.255\\.255\\.255)" <<<"$out" && ok "no multicast/broadcast internal-blocked" || bad "multicast/broadcast reached defcon as internal-blocked"
  fi
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  apply | tail -n 1
  local before after
  before=$(run incus exec logmon -- systemctl show -p InvocationID --value defcon)
  if "$HERE/idempotency-check.sh" 08-defcon | indent; then ok "second run changed nothing on the host"; else bad "second run changed something"; fi
  after=$(run incus exec logmon -- systemctl show -p InvocationID --value defcon)
  [[ $before == "$after" ]] && ok "defcon not restarted" || bad "defcon restarted"
}

case3() {
  hr "case 3: a binary with another sha256 is refused"
  fresh
  apply | tail -n 1
  local before out rc
  before=$(run incus exec logmon -- sh -c 'sha256sum < /usr/local/bin/defcon')
  sed "s|^binary_sha256 = \".*\"|binary_sha256 = \"$(printf '0%.0s' {1..64})\"|" "$CFG" | "${SSH[@]}" 'cat > ~/vanityhost/lab/wrongsha.toml'
  out=$(run phases/08-defcon.sh -c lab/wrongsha.toml apply 2>&1) && rc=0 || rc=$?
  grep -E 'FAIL' <<<"$out" | indent
  [[ $rc -ne 0 ]] && grep -q "refusing" <<<"$out" && ok "refused (rc=$rc)" || bad "not refused"
  [[ $(run incus exec logmon -- sh -c 'sha256sum < /usr/local/bin/defcon') == "$before" ]] && ok "installed binary unchanged" || bad "binary changed"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3)
for CASE in "${CASES[@]}"; do
  case_begin
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
  case_end
done
hr "summary"
finish "all cases passed: ${CASES[*]}"
