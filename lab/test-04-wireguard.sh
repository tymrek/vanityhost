#!/usr/bin/env bash
# test-04-wireguard.sh: the 04-wireguard lab cases, each starting from snapshot 03-firewall.
#
# usage: lab/test-04-wireguard.sh [CASE...]      CASE = 1, 2 or 3 (default: all three)
#   1  normal run: apply; a confirm in the same SSH connection is refused; confirm from a
#      second login; checks the interface (address, port, peers, public key = host key),
#      /etc/wireguard/<if>.conf (0600, no PrivateKey), the key (0600), the unit (enabled,
#      active, no ExecReload, `systemctl reload` refused), the firewall tables still there;
#      still up after the confirm timeout (the rollback timer is really cancelled)
#   2  idempotent second run: apply + confirm, then lab/idempotency-check.sh 04-wireguard
#   3  rollback of a change: a confirmed tunnel, then a changed one (address .9, port
#      51821) applied and never confirmed; it must go back to the confirmed tunnel on its
#      own after [firewall].confirm_timeout_s.
# What the lab can't show yet: a handshake from a real peer (the VM has no endpoint address
# .222 on its NIC yet, and crash has no lab tunnel), so no lockout over the tunnel itself.
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP ADMIN TIMEOUT WGADDR WGPORT NPEERS < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["firewall"].get("confirm_timeout_s", 120),
      c["wireguard"]["address"], c["wireguard"]["listen_port"], len(c["wireguard"]["peers"]))')
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")
FAILED=()

hr() { printf '\n======== %s\n' "$*"; }
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("$CASE: $*"); }
tcp() { timeout "${3:-3}" bash -c "</dev/tcp/$1/$2" 2>/dev/null; }
run() { "${LAB[@]}" run "$@"; }
indent() { sed -e 's/public key: .*/public key: <shown>/' -e 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 03-firewall 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
}
wgnow() { run bash -c 'echo "addr=$(ip -o -4 addr show dev wg0 2>/dev/null | awk "{print \$4}") port=$(wg show wg0 listen-port 2>/dev/null) unit=$(systemctl is-active wg-quick@wg0)"'; }
apply_confirm() {
  run phases/04-wireguard.sh -c "$1" apply | indent
  run phases/04-wireguard.sh -c "$1" confirm | indent
}

case1() {
  hr "case 1: normal run, confirmed from a second login"
  fresh
  local out rc
  out=$(run bash -c "phases/04-wireguard.sh -c $CFG apply && phases/04-wireguard.sh -c $CFG confirm" 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -ne 0 ]] && grep -q "this is the SSH connection that applied" <<<"$out" &&
    ok "confirm in the applying SSH connection was refused" || bad "same-connection confirm not refused (rc=$rc)"
  out=$(run phases/04-wireguard.sh -c "$CFG" confirm 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -eq 0 ]] && grep -q "changed    confirmed" <<<"$out" && ok "confirmed from a second login" ||
    bad "confirm from a second login failed (rc=$rc)"
  out=$(run bash -c '
    echo "address: $(ip -o -4 addr show dev wg0 | awk "{print \$4}")"
    echo "port: $(wg show wg0 listen-port)"
    echo "peers: $(wg show wg0 peers | wc -l)"
    [ "$(wg show wg0 public-key)" = "$(wg pubkey < /etc/wireguard/host.key)" ] && echo "pubkey: matches host.key"
    echo "conf: $(stat -c "%a %U" /etc/wireguard/wg0.conf), PrivateKey lines: $(grep -c PrivateKey /etc/wireguard/wg0.conf)"
    echo "key: $(stat -c "%a %U" /etc/wireguard/host.key)"
    echo "unit: $(systemctl is-enabled wg-quick@wg0) $(systemctl is-active wg-quick@wg0), ExecReload=[$(systemctl show -p ExecReload --value wg-quick@wg0)]"
    systemctl reload wg-quick@wg0 >/dev/null 2>&1 && echo "reload: ALLOWED" || echo "reload: refused"
    echo "timer: $(systemctl is-active vanityhost-wg-rollback.timer)"
    echo "tables: $(nft list tables | wc -l)"' 2>&1)
  printf '%s\n' "$out" | indent
  grep -q "^address: $WGADDR" <<<"$out" && grep -q "^port: $WGPORT" <<<"$out" && grep -q "^peers: $NPEERS" <<<"$out" &&
    ok "wg0 $WGADDR, port $WGPORT, $NPEERS peer(s) as in lab.toml" || bad "wg0 address/port/peers wrong"
  grep -q "pubkey: matches host.key" <<<"$out" && ok "interface key = /etc/wireguard/host.key (loaded by PostUp)" || bad "interface key mismatch"
  grep -q "conf: 600 root, PrivateKey lines: 0" <<<"$out" && grep -q "key: 600 root" <<<"$out" &&
    ok "wg0.conf and host.key 0600 root; no PrivateKey in wg0.conf" || bad "file modes or PrivateKey wrong"
  grep -q "unit: enabled active, ExecReload=\[\]" <<<"$out" && grep -q "reload: refused" <<<"$out" &&
    ok "wg-quick@wg0 enabled + active; no ExecReload, systemctl reload refused" || bad "unit state wrong"
  grep -q "timer: inactive" <<<"$out" && ok "rollback timer gone" || bad "rollback timer still there"
  grep -q "tables: 3" <<<"$out" && ok "firewall tables untouched (3)" || bad "firewall tables changed"
  tcp "$IP" 22 && ok "new SSH connection from crash accepted" || bad "new SSH connection refused"
  echo "    waiting $((TIMEOUT + 15))s, past the confirm timeout ..."
  sleep $((TIMEOUT + 15))
  out=$(wgnow 2>&1) || true
  echo "    $out"
  grep -q "addr=$WGADDR port=$WGPORT unit=active" <<<"$out" && ok "after $((TIMEOUT + 15))s: wg0 unchanged (no rollback)" ||
    bad "wg0 changed after the confirm"
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  apply_confirm "$CFG"
  if "$HERE/idempotency-check.sh" 04-wireguard | indent; then ok "second run changed nothing"; else bad "second run changed something"; fi
}

case3() {
  hr "case 3: a changed tunnel, never confirmed, rolls back to the confirmed one"
  fresh
  apply_confirm "$CFG"
  local base
  base=$(wgnow)
  echo "    confirmed: $base"
  sed -e "s|^address     = \"$WGADDR\"|address     = \"${WGADDR%.*/*}.9/${WGADDR#*/}\"|" \
      -e "s|^listen_port = $WGPORT|listen_port = 51821|" "$CFG" | "${SSH[@]}" 'cat > ~/vanityhost/lab/wgchange.toml'
  run bash -c 'grep -E "^(address     |listen_port) =" lab/wgchange.toml' | indent
  local t0 out back=""
  t0=$(date +%s)
  run phases/04-wireguard.sh -c lab/wgchange.toml apply | indent
  out=$(wgnow)
  echo "    +$(( $(date +%s) - t0 ))s  $out"
  grep -q "addr=${WGADDR%.*/*}.9/${WGADDR#*/} port=51821" <<<"$out" && ok "changed tunnel is live (.9, 51821)" || bad "changed tunnel not live"
  while [[ $(( $(date +%s) - t0 )) -lt $((TIMEOUT + 90)) ]]; do
    sleep 10
    out=$(wgnow 2>&1) || true
    printf '    +%3ss  %s\n' "$(( $(date +%s) - t0 ))" "$out"
    if [[ $out == "$base" ]]; then back=$(( $(date +%s) - t0 )); break; fi
  done
  if [[ -z $back ]]; then
    bad "never went back to the confirmed tunnel"
    return
  fi
  ok "back to the confirmed tunnel on its own (seen from crash at +${back}s)"
  # The VM's own clock is the authority on when the rollback ran: timer armed -> log line.
  local armed done_ el
  read -r armed done_ < <(run bash -c '
    a=$(journalctl -o short-monotonic --no-pager -u vanityhost-wg-rollback.timer -g "^Started" | tail -n1 | sed -E "s/^\[ *([0-9]+)\..*/\1/")
    d=$(journalctl -o short-monotonic --no-pager -t vanityhost-wireguard | tail -n1 | sed -E "s/^\[ *([0-9]+)\..*/\1/")
    echo "$a $d"')
  el=$(( done_ - armed ))
  [[ $el -ge $TIMEOUT && $el -le $((TIMEOUT + 15)) ]] &&
    ok "VM journal (monotonic): rollback done ${el}s after the timer was armed (timeout ${TIMEOUT}s)" ||
    bad "VM journal: rollback done ${el}s after arming, expected ${TIMEOUT}-$((TIMEOUT + 15))s"
  out=$(run bash -c 'ls /var/lib/vanityhost/wireguard; journalctl -t vanityhost-wireguard -o cat --no-pager | tail -n 1
    echo "etc conf port: $(sed -n "s/^ListenPort *= *//p" /etc/wireguard/wg0.conf)"' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "rolled-back.env" <<<"$out" && ok "pending marked rolled back" || bad "no rolled-back marker"
  grep -q "previous wg0 restored" <<<"$out" && ok "rollback logged (auth.warning, tag vanityhost-wireguard)" || bad "no rollback log line"
  grep -q "etc conf port: $WGPORT" <<<"$out" && ok "/etc/wireguard/wg0.conf still the confirmed one" || bad "/etc/wireguard/wg0.conf changed"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
