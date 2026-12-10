#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# wg-lab.sh: the crash end of the LAB WireGuard tunnel, interface wg-lab (approved
# 2026-12-01). Never the production tunnel: that one isn't read, changed or restarted.
#
# usage: lab/wg-lab.sh [-c LAB_CONFIG] COMMAND
#   fetch    (as you) read the lab VM's wg0 public key into lab/vbox/build/vm-wg0.pub
#   show     (as you) print exactly what `up` writes, without the private key
#   up       (root)   /etc/wireguard/wg-lab.key: generated once (0600), never printed;
#                     /etc/wireguard/wg-lab.conf (0600); `wg-quick up wg-lab` (re-run after
#                     the VM's key changed: only wg-lab is restarted). Not enabled at boot.
#                     Writes the public key to lab/vbox/build/wg-lab.pub for lab/mkconfig.py
#   down     (root)   the undo: `wg-quick down wg-lab`, removes wg-lab.conf, wg-lab.key and
#                     lab/vbox/build/wg-lab.pub
#   status   (as you) interface, handshake, transfer, routes
#
# From lab/lab.toml: the VM's tunnel net ([wireguard].address), the lab backnet, the
# endpoint [wireguard].endpoint_ip:[wireguard].listen_port (the lab's .222, via vboxnet0).
# From lab/lab.override.toml: crash's own address = its [[wireguard.peers]] "crash-lab". AllowedIPs = the lab tunnel net
# and the lab backnet only: no default route, no production range.
#
# Guards (up): the name is wg-lab and isn't [admin].workstation_wg_interface; the lab
# ranges don't overlap production (private.toml); no route to them exists via another
# interface; the endpoint routes via the lab's host-only interface (lab/route-guard.sh).
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

set -euo pipefail
export LC_ALL=C
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
CFG=$HERE/lab.toml
IF=wg-lab
CONF=/etc/wireguard/$IF.conf
KEY=/etc/wireguard/$IF.key
BUILD=$HERE/vbox/build
PUB_OUT=$BUILD/wg-lab.pub
VM_PUB=$BUILD/vm-wg0.pub
PEER_NAME=crash-lab

die() { echo "wg-lab: $*" >&2; exit 1; }
say() { echo "wg-lab: $*"; }
usage() { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    -c) [[ $# -ge 2 ]] || usage; CFG=$2; shift 2 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) break ;;
  esac
done
[[ $# -eq 1 ]] || usage
CMD=$1

[[ -r $CFG ]] || { echo "wg-lab: $CFG not readable" >&2; exit 2; }
# crash's own address comes from the override (lab.toml only lists the peer once its key exists)
read -r WG_NET BACKNET ENDPOINT PORT MY_ADDR LAB_IF_IP < <(python3 -I -B - "$CFG" "$PEER_NAME" "$HERE/lab.override.toml" <<'PY'
import ipaddress, sys, tomllib
c = tomllib.load(open(sys.argv[1], "rb"))
o = tomllib.load(open(sys.argv[3], "rb"))
w = c["wireguard"]
# crash's address: the config's own crash-lab peer (a generated config draws it), else the override
mine = [p["address"] for p in w.get("peers", []) if p.get("name") == sys.argv[2]]
mine = mine or [p["address"] for p in o.get("wireguard", {}).get("peers", []) if p.get("name") == sys.argv[2]]
print(ipaddress.ip_interface(w["address"]).network, c["backnet"]["cidr"], w["endpoint_ip"],
      w["listen_port"], mine[0] if mine else "-", c["uplink"]["gateway"])
PY
)
[[ $MY_ADDR != - ]] || die "no [[wireguard.peers]] \"$PEER_NAME\" in $CFG or lab/lab.override.toml"
ALLOWED="$WG_NET, $BACKNET"

conf_text() { # $1 = the VM's public key
  cat <<EOF
# $CONF: the crash end of the vanityhost LAB tunnel (lab/wg-lab.sh).
# NOT production: the peer is the lab VM. Undo: sudo lab/wg-lab.sh down
[Interface]
Address    = $MY_ADDR
PostUp     = wg set %i private-key $KEY

[Peer]
# vanityhost-lab (lab VM), endpoint on the lab host-only network
PublicKey  = $1
Endpoint   = $ENDPOINT:$PORT
AllowedIPs = $ALLOWED
PersistentKeepalive = 25
EOF
}

guards() {
  local prod_if
  prod_if=$(python3 -I -B -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb")).get("admin",{}).get("workstation_wg_interface","wg0"))' "$ROOT/private.toml" 2>/dev/null) ||
    die "can't read the production tunnel name from private.toml (fail closed)"
  [[ $IF != "$prod_if" ]] || die "$IF is the production tunnel's name: refusing"
  python3 -I -B - "$ROOT/private.toml" "$WG_NET" "$BACKNET" <<'PY' || die "a lab range overlaps production: refusing"
import ipaddress, sys, tomllib
c = tomllib.load(open(sys.argv[1], "rb"))
prod = [c["uplink"]["block"], c["backnet"]["cidr"], c.get("honeynet", {}).get("cidr"),
        str(ipaddress.ip_interface(c["wireguard"]["address"]).network)]
prod = [ipaddress.ip_network(p) for p in prod if p]
for lab in sys.argv[2:]:
    n = ipaddress.ip_network(lab)
    bad = [str(p) for p in prod if p.overlaps(n)]
    if bad:
        print(f"wg-lab: {n} overlaps production {', '.join(bad)}", file=sys.stderr); sys.exit(1)
PY
  local net dev
  for net in $WG_NET $BACKNET; do
    while read -r dev; do
      [[ -z $dev || $dev == "$IF" ]] || die "$net already routes via $dev: refusing"
    done < <(ip -4 route show "$net" | awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}')
  done
  "$HERE/route-guard.sh" "$ENDPOINT" >/dev/null || die "route guard refused the endpoint $ENDPOINT"
  dev=$(ip -4 route get "$ENDPOINT" | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
  ip -o -4 addr show dev "$dev" | grep -q " $LAB_IF_IP/" ||
    die "the endpoint $ENDPOINT routes via $dev, not the lab host-only interface (carrying $LAB_IF_IP)"
}

case $CMD in
  fetch)
    [[ $EUID -ne 0 ]] || die "fetch: run as yourself"
    install -d -m 0700 "$BUILD"
    "$HERE/vbox-lab.sh" run wg show wg0 public-key > "$VM_PUB.new" && mv "$VM_PUB.new" "$VM_PUB"
    say "VM wg0 public key -> $VM_PUB" ;;
  show)
    [[ -s $VM_PUB ]] || die "no $VM_PUB: run '$0 fetch' first"
    echo "# $CONF (0600) as 'up' writes it; the private key stays in $KEY (0600)"
    conf_text "$(cat "$VM_PUB")"
    echo "# routes wg-quick adds: $ALLOWED dev $IF (no default route)" ;;
  up)
    [[ $EUID -eq 0 ]] || die "up: needs root: sudo $0 up"
    [[ -s $VM_PUB ]] || die "no $VM_PUB: run '$0 fetch' as yourself first"
    guards
    install -d -m 0700 /etc/wireguard
    if [[ ! -s $KEY ]]; then
      (umask 077; wg genkey > "$KEY.new") && mv -f "$KEY.new" "$KEY"
      say "generated $KEY (0600; not printed)"
    fi
    chmod 0600 "$KEY"
    tmp=$(mktemp /etc/wireguard/.wg-lab.XXXXXX)
    conf_text "$(cat "$VM_PUB")" > "$tmp"
    chmod 0600 "$tmp"
    if ! cmp -s "$tmp" "$CONF"; then mv -f "$tmp" "$CONF"; say "wrote $CONF"; else rm -f "$tmp"; fi
    if ip link show dev "$IF" >/dev/null 2>&1; then wg-quick down "$IF" >/dev/null 2>&1 || true; fi
    wg-quick up "$IF" >/dev/null
    install -d -m 0700 "$BUILD"
    wg pubkey < "$KEY" > "$PUB_OUT"
    [[ -n ${SUDO_USER:-} ]] && chown "$SUDO_USER:" "$PUB_OUT" "$BUILD"
    say "$IF up: $MY_ADDR -> $ENDPOINT:$PORT, AllowedIPs $ALLOWED (undo: sudo $0 down)"
    say "its public key is in $PUB_OUT (lab/mkconfig.py puts it into lab/lab.toml)" ;;
  down)
    [[ $EUID -eq 0 ]] || die "down: needs root: sudo $0 down"
    if ip link show dev "$IF" >/dev/null 2>&1; then
      wg-quick down "$IF" >/dev/null 2>&1 || ip link del dev "$IF"
      say "$IF down"
    fi
    rm -f "$CONF" "$KEY" "$PUB_OUT"
    say "removed $CONF, $KEY, $PUB_OUT" ;;
  status)
    if ! ip link show dev "$IF" >/dev/null 2>&1; then say "$IF: absent"; exit 0; fi
    ip -br -4 addr show dev "$IF"
    ip -4 route show dev "$IF"
    hs=$(wg show "$IF" latest-handshakes 2>/dev/null | awk '{print $2}') || hs=""
    if [[ -z $hs ]]; then echo "latest handshake: (needs root)"
    elif [[ $hs -eq 0 ]]; then echo "latest handshake: never"
    else echo "latest handshake: $(date -d "@$hs" '+%F %T') ($(( $(date +%s) - hs ))s ago)"; fi
    echo "transfer: $(wg show "$IF" transfer 2>/dev/null | awk '{print "rx " $2 " B, tx " $3 " B"}' || echo "(needs root)")" ;;
  *) usage ;;
esac
