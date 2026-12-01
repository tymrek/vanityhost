#!/usr/bin/env bash
# test-04-wireguard.sh: the 04-wireguard lab cases, each starting from snapshot 03-firewall.
#
# usage: lab/test-04-wireguard.sh [CASE...]      CASE = 1, 2, 3 or 4 (default: all four)
#   1  normal run: apply; a confirm in the same SSH connection is refused; confirm over the
#      tunnel (crash wg-lab -> 10.120.0.1, a second login from 10.120.0.2); the confirm
#      result is printed before the handover; checks the interface (address, port, peers,
#      public key = host key), /etc/wireguard/<if>.conf (0600, no PrivateKey), the key
#      (0600), the unit (enabled, active, no ExecReload, `systemctl reload` refused), the
#      firewall tables still there; still up after the confirm timeout (the rollback
#      timer is really cancelled)
#   2  idempotent second run: apply + confirm (over the tunnel), then
#      lab/idempotency-check.sh 04-wireguard
#   3  rollback of a change: a confirmed tunnel, then a changed one (address .9, port
#      51821) applied and never confirmed; it must go back to the confirmed tunnel on its
#      own: by the VM's monotonic journal the rollback unit starts within 125 s of the
#      apply (timer [firewall].confirm_timeout_s) and the rollback completes within 180 s.
#   4  plain SSH refused: no key carried over, so apply generates one (0600); a confirm
#      from a NEW SSH session to the public address (from crash's .217) is refused with
#      the tunnel message, and the timer, the pending interface and the state stay as they
#      were.
#
# The tunnel: crash's wg-lab (lab/wg-lab.sh, root to change) knows one VM public key, the
# one in snapshot 04-wireguard. Snapshot 03-firewall has no key, so cases 1-3 carry that
# private key into each fresh VM before the apply (the phase keeps an existing key). It
# is read once from 04-wireguard into this script's memory and passed over SSH stdin:
# never printed, never written on crash.
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP ADMIN TIMEOUT WGADDR WGPORT NPEERS MY_WG < <(python3 -I -c '
import ipaddress, tomllib
c = tomllib.load(open("lab/lab.toml", "rb"))
o = tomllib.load(open("lab/lab.override.toml", "rb"))
me = [p["address"] for p in o["wireguard"]["peers"] if p["name"] == "crash-lab"][0]
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["firewall"].get("confirm_timeout_s", 120),
      c["wireguard"]["address"], c["wireguard"]["listen_port"], len(c["wireguard"]["peers"]),
      ipaddress.ip_interface(me).ip)')
VM_WG=${WGADDR%/*}
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")
FAILED=()

hr() { printf '\n======== %s\n' "$*"; }
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("$CASE: $*"); }
tcp() { timeout "${3:-3}" bash -c "</dev/tcp/$1/$2" 2>/dev/null; }
run() { "${LAB[@]}" run "$@"; }
indent() { sed -e 's/public key: .*/public key: <shown>/' -e 's/^/    /'; }
WGKEY=""
carry_key() { # once: read the VM key from snapshot 04-wireguard (memory only)
  [[ -n $WGKEY ]] && return
  "${LAB[@]}" restore 04-wireguard 2>&1 | grep -v '%' || true
  WGKEY=$(run cat /etc/wireguard/host.key)
  [[ $WGKEY =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "no usable key in snapshot 04-wireguard" >&2; exit 1; }
  [[ $(wg pubkey <<<"$WGKEY") == "$(cat "$HERE/vbox/build/vm-wg0.pub")" ]] ||
    { echo "snapshot 04-wireguard's key is not the one crash's wg-lab knows (lab/vbox/build/vm-wg0.pub)" >&2; exit 1; }
}
fresh() { # [nokey]
  [[ ${1:-} == nokey ]] || carry_key
  "${LAB[@]}" restore 03-firewall 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
  if [[ ${1:-} != nokey ]]; then
    printf '%s\n' "$WGKEY" | "${SSH[@]}" 'umask 077; cat > ~/.vh-wgkey'
    run sh -c "install -d -m 0700 /etc/wireguard && install -m 0600 -o root -g root /home/$ADMIN/.vh-wgkey /etc/wireguard/host.key && rm -f /home/$ADMIN/.vh-wgkey"
    echo "    carried the lab VM key from snapshot 04-wireguard (not printed)"
  fi
}
trun() { VH_LAB_VIA=$VM_WG "${LAB[@]}" run "$@"; }   # over the tunnel: crash wg-lab -> VM wg0
tunnel_wait() { # crash -> VM tcp/22 over the tunnel, up to 60 s (handshake with the new interface)
  local t0=$SECONDS
  until tcp "$VM_WG" 22; do [[ $((SECONDS - t0)) -lt 60 ]] || return 1; sleep 2; done
}
wgnow() { run bash -c 'echo "addr=$(ip -o -4 addr show dev wg0 2>/dev/null | awk "{print \$4}") port=$(wg show wg0 listen-port 2>/dev/null) unit=$(systemctl is-active wg-quick@wg0)"'; }
apply_confirm() {
  run phases/04-wireguard.sh -c "$1" apply | indent
  tunnel_wait || echo "    (no tcp/22 over the tunnel within 60s)"
  trun phases/04-wireguard.sh -c "$1" confirm | indent
}

case1() {
  hr "case 1: normal run, confirmed over the tunnel"
  fresh
  local out rc
  out=$(run bash -c "phases/04-wireguard.sh -c $CFG apply && phases/04-wireguard.sh -c $CFG confirm" 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -ne 0 ]] && grep -q "this is the SSH connection that applied" <<<"$out" &&
    ok "confirm in the applying SSH connection was refused" || bad "same-connection confirm not refused (rc=$rc)"
  grep -q "existing key kept" <<<"$out" && ok "carried key kept by apply" || bad "apply didn't keep the carried key"
  if tunnel_wait; then ok "tcp/22 on $VM_WG over the tunnel (pending wg0)"; else bad "no tcp/22 over the tunnel"; fi
  out=$(trun phases/04-wireguard.sh -c "$CFG" confirm 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  grep -q "session: new SSH connection from $MY_WG " <<<"$out" && ok "confirm session comes from $MY_WG (crash wg-lab)" || bad "confirm session not from $MY_WG"
  grep -q "over the tunnel" <<<"$out" && ok "phase saw the session inside the tunnel net" || bad "no tunnel-source line"
  [[ $rc -eq 0 ]] && grep -q "changed    confirmed" <<<"$out" && ok "confirmed over the tunnel" ||
    bad "confirm over the tunnel failed (rc=$rc)"
  awk '/changed    confirmed/{c=NR} /handing wg0/{h=NR} /now run by/{r=NR} END{exit !(c && h && r && c < h && h < r)}' <<<"$out" &&
    ok "result printed before the handover (confirmed -> handing -> now run by the unit)" || bad "output order wrong"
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
  # The VM's own clock is the authority (monotonic journal): timer armed at apply ->
  # rollback unit started (systemd's timing) -> rollback done (the restore's log line).
  local armed started done_
  read -r armed started done_ < <(run bash -c '
    m() { sed -E "s/^\[ *([0-9]+)\..*/\1/"; }
    a=$(journalctl -o short-monotonic --no-pager -u vanityhost-wg-rollback.timer -g "^Started" | tail -n1 | m)
    s=$(journalctl -o short-monotonic --no-pager -u vanityhost-wg-rollback.service -g "^Start(ed|ing)" | tail -n1 | m)
    d=$(journalctl -o short-monotonic --no-pager -t vanityhost-wireguard | tail -n1 | m)
    echo "${a:-x} ${s:-x} ${d:-x}"')
  if [[ $armed =~ ^[0-9]+$ && $started =~ ^[0-9]+$ && $done_ =~ ^[0-9]+$ ]]; then
    [[ $((started - armed)) -ge $TIMEOUT && $((started - armed)) -le 125 ]] &&
      ok "VM journal (monotonic): rollback unit started $((started - armed))s after apply (timer ${TIMEOUT}s, limit 125s)" ||
      bad "VM journal: rollback unit started $((started - armed))s after apply, expected ${TIMEOUT}-125s"
    [[ $((done_ - armed)) -le 180 ]] &&
      ok "VM journal (monotonic): rollback complete $((done_ - armed))s after apply (limit 180s; the restore took $((done_ - started))s)" ||
      bad "VM journal: rollback complete $((done_ - armed))s after apply, limit 180s"
  else
    bad "VM journal: missing timestamps (armed=$armed started=$started done=$done_)"
  fi
  out=$(run bash -c 'ls /var/lib/vanityhost/wireguard; journalctl -t vanityhost-wireguard -o cat --no-pager | tail -n 1
    echo "etc conf port: $(sed -n "s/^ListenPort *= *//p" /etc/wireguard/wg0.conf)"' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "rolled-back.env" <<<"$out" && ok "pending marked rolled back" || bad "no rolled-back marker"
  grep -q "previous wg0 restored" <<<"$out" && ok "rollback logged (auth.warning, tag vanityhost-wireguard)" || bad "no rollback log line"
  grep -q "etc conf port: $WGPORT" <<<"$out" && ok "/etc/wireguard/wg0.conf still the confirmed one" || bad "/etc/wireguard/wg0.conf changed"
}

case4() {
  hr "case 4: confirm over plain SSH (not the tunnel) is refused"
  fresh nokey
  local out rc
  out=$(run phases/04-wireguard.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -eq 0 ]] && grep -q "host.key generated (0600)" <<<"$out" && ok "apply generated a key" || bad "apply failed or no key generated (rc=$rc)"
  out=$(run phases/04-wireguard.sh -c "$CFG" confirm 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  grep -q "session: new SSH connection from ${IP%.*}.217 " <<<"$out" && ok "a new SSH session from ${IP%.*}.217 to $IP" || bad "session not from .217"
  [[ $rc -ne 0 ]] && grep -q "confirm must come over the tunnel" <<<"$out" &&
    ok "confirm refused: not from the tunnel net (rc=$rc)" || bad "plain-SSH confirm not refused (rc=$rc)"
  out=$(run bash -c 'echo "timer: $(systemctl is-active vanityhost-wg-rollback.timer)"
    echo "unit: $(systemctl is-enabled wg-quick@wg0 2>/dev/null || true)"
    ls /var/lib/vanityhost/wireguard | tr "\n" " "; echo
    [ -e /etc/wireguard/wg0.conf ] && echo "etc conf: present" || echo "etc conf: absent"
    echo "wg0: $(ip -o -4 addr show dev wg0 | awk "{print \$4}")"
    grep -c "^04-wireguard" /var/lib/vanityhost/state || true' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "timer: active" <<<"$out" && ok "rollback timer still armed" || bad "timer not armed after the refusal"
  grep -q "pending.env" <<<"$out" && grep -q "pending.live" <<<"$out" && ! grep -q "confirmed" <<<"$out" &&
    ok "still pending, nothing confirmed" || bad "pending state changed"
  grep -q "etc conf: absent" <<<"$out" && ! grep -q "unit: enabled" <<<"$out" && ok "/etc/wireguard/wg0.conf not written, unit not enabled" ||
    bad "/etc or the unit changed"
  grep -q "wg0: $WGADDR" <<<"$out" && ok "pending wg0 still up ($WGADDR)" || bad "pending wg0 gone"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; 4) case4 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
