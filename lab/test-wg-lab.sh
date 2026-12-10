#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-wg-lab.sh: a real handshake through the lab tunnel (crash wg-lab <-> VM wg0).
#
# usage: lab/test-wg-lab.sh        (as you; run as root, it also reads wg-lab's handshake)
#
# Needs: `sudo lab/wg-lab.sh up` on crash, and 04-wireguard confirmed in the VM with the
# crash-lab peer (lab/lab.toml regenerated after wg-lab.pub exists).
# Checks:
#   - crash routes 10.120.0.1 via wg-lab, and lab/route-guard.sh accepts it
#   - tcp/22 on 10.120.0.1 opens within 60 s. Right after a confirm the VM's wg0 was
#     restarted, so crash's old session keys are void until WireGuard re-handshakes.
#   - SSH over the tunnel: the VM sees the session from crash's tunnel address
#   - the VM's wg0: a handshake with the crash-lab peer made after this test started (the
#     handshake time is wall-clock, and a restored VM's clock was stepped, so "recent"
#     is judged against the VM's own clock at the start; WireGuard rekeys an active
#     session every 120 s, so it waits up to 150 s), endpoint = crash on the lab network
#   - ping 10.120.0.1 gets no reply: the host's input chain admits only tcp/22 on wg0,
#     as in production (not a tunnel problem)
#   - crash: wg-lab's latest handshake (root only; otherwise its packet counters)
#
# Exit: 0 every check passed · 1 a check failed.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
cd "$ROOT"
read -r ADMIN VM_WG MY_WG < <(python3 -I -B -c '
import ipaddress, tomllib
c = tomllib.load(open("lab/lab.toml", "rb"))
o = tomllib.load(open("lab/lab.override.toml", "rb"))
me = [p["address"] for p in o["wireguard"]["peers"] if p["name"] == "crash-lab"][0]
print(c["host"]["admin_user"], ipaddress.ip_interface(c["wireguard"]["address"]).ip, ipaddress.ip_interface(me).ip)')
# shellcheck disable=SC2317  # used by testlib.sh (remote_absent)
run() { "$HERE/vbox-lab.sh" run "$@"; }
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"

dev=$(ip -4 route get "$VM_WG" | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ $dev == wg-lab ]] && ok "crash routes $VM_WG via wg-lab" || bad "crash routes $VM_WG via ${dev:-nothing}"
"$HERE/route-guard.sh" "$VM_WG" >/dev/null && ok "route guard accepts $VM_WG" || bad "route guard refused $VM_WG"

VM_T0=$("$HERE/vbox-lab.sh" run date +%s)
t0=$SECONDS
until timeout 3 bash -c "</dev/tcp/$VM_WG/22" 2>/dev/null; do
  [[ $((SECONDS - t0)) -lt 60 ]] || break
  sleep 2
done
if timeout 3 bash -c "</dev/tcp/$VM_WG/22" 2>/dev/null; then
  ok "tcp/22 on $VM_WG open over the tunnel (after $((SECONDS - t0))s)"
else
  bad "tcp/22 on $VM_WG not reachable over the tunnel within 60s"
fi

out=$(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" \
        -o StrictHostKeyChecking=accept-new "$ADMIN@$VM_WG" 'echo "conn=$SSH_CONNECTION"' 2>&1) || true
echo "    $out"
[[ $out == "conn=$MY_WG "* ]] && ok "SSH over the tunnel: the VM sees the session from $MY_WG" ||
  bad "SSH over the tunnel failed or came from elsewhere"

vmwg() { "$HERE/vbox-lab.sh" run bash -c 'h=$(wg show wg0 latest-handshakes | awk "{print \$2}" | sort -n | tail -n1)
  echo "hs=${h:-0} now=$(date +%s) peers=$(wg show wg0 peers | wc -l) endpoint=$(wg show wg0 endpoints | awk "{print \$2}")"
  wg show wg0 transfer | awk "{print \"transfer: rx \" \$2 \" B, tx \" \$3 \" B\"}"' 2>&1 || true; }
t1=$SECONDS
while :; do
  out=$(vmwg)
  hs=$(sed -n 's/^hs=\([0-9]*\).*/\1/p' <<<"$out")
  [[ -n $hs && $hs -ge $VM_T0 ]] && break
  [[ $((SECONDS - t1)) -lt 150 ]] || break
  timeout 3 bash -c "</dev/tcp/$VM_WG/22" 2>/dev/null || true   # keep the session active
  sleep 10
done
printf '%s\n' "$out" | sed 's/^/    VM wg0: /'
if [[ -n $hs && $hs -ge $VM_T0 ]]; then
  ok "VM wg0: handshake $(( $(sed -n 's/.*now=\([0-9]*\).*/\1/p' <<<"$out") - hs ))s ago, made during this test"
else
  bad "VM wg0: no handshake since the test started (waited $((SECONDS - t1))s)"
fi
grep -q "peers=1 endpoint=198.51.100.217:" <<<"$out" && ok "VM wg0: one peer, endpoint = crash on the lab host-only network" ||
  bad "VM wg0: unexpected peers/endpoint"

# a dropped ping only means something if tcp/22 on the same address answers right now
if ! timeout 3 bash -c "</dev/tcp/$VM_WG/22" 2>/dev/null; then
  bad "control: tcp/22 on $VM_WG doesn't answer now, so an unanswered ping proves nothing"
elif ping -c2 -W2 "$VM_WG" >/dev/null 2>&1; then
  bad "ping $VM_WG answered: the host input chain should admit only tcp/22 on wg0"
else
  ok "ping $VM_WG dropped by the host's input chain (only tcp/22 on wg0, as in production)"
fi

if hs=$(wg show wg-lab latest-handshakes 2>/dev/null | awk '{print $2}'); then
  [[ -n $hs && $hs -gt 0 ]] && ok "crash wg-lab: latest handshake $(( $(date +%s) - hs ))s ago" || bad "crash wg-lab: no handshake"
else
  echo "INFO  crash wg-lab handshake time needs root (sudo $ROOT/lab/wg-lab.sh status); counters: $(ip -s link show dev wg-lab | awk '/RX:/{getline; rx=$1} /TX:/{getline; tx=$1} END{print "rx " rx " B, tx " tx " B"}')"
fi

finish "all checks passed"
