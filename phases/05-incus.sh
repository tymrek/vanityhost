#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 05-incus: the Incus daemon, its storage pool, the two bridges and the default profile.
# No containers: those are 06-logmon and 07-roles.
#
# usage: phases/05-incus.sh [-c CONFIG] [apply|status]     (as root)
#
# apply (default)
#   1. Packages incus-base (daemon, containers only: the `incus` package would add QEMU,
#      swtpm and virtiofsd for VMs, which this design never runs), incus-client, and
#      incus-base's Recommends that the bridges need: dnsmasq-base (DHCP/DNS) and
#      apparmor. incus.socket and incus-startup.service enabled and active (Debian's
#      incus.service is socket-activated, "indirect"). incus-user.socket and
#      incus-user.service (a per-user daemon for members of the `incus` group, enabled by
#      the package) are stopped and masked: admin access is root via sudo only.
#      /etc/subuid and /etc/subgid get root:1000000:1000000000 (the unprivileged
#      container map production runs with), before the daemon first starts.
#   2. Storage pool [incus].storage_pool, driver dir. An existing pool with another driver
#      is refused (never deleted or converted).
#   3. [backnet].bridge: ipv4.address [backnet].host_ip/<prefix of cidr>, ipv4.nat
#      [backnet].nat, ipv6.address none, raw.dnsmasq stop-dns-rebind with rebind-domain-ok for
#      [site].domain (a public name answering with a private address is refused: DNS
#      rebinding against a URL-fetching role; the role template's Decision #6).
#      [honeynet].bridge (when roles.honey is enabled): the same, ipv4.nat always false and
#      no DNS for the honeypot (SR-16: its dnsmasq forwarded recursive queries to the
#      internet, a way out of a no-egress network): dns.mode=none (no instance names) and
#      raw.dnsmasq port=0 (dnsmasq serves no DNS at all; dns.mode alone leaves :53 open).
#      DHCP stays, for its lease
#      (an invariant: the honeypot's logs must keep its real source address).
#      Every enabled manifest role's private bridge (roles-install.json, lib/mroles.py):
#      vhp<label> at its host_ip/<prefix>, ipv4.nat false, ipv6.address none, raw.dnsmasq
#      stop-dns-rebind (docs/config-reference.md#manifest-roles).
#      Every bridge gets ipv4.dhcp.ranges ([backnet]/[honeynet].dhcp_range, default .100-.199
#      in a /24; a private /29 its last usable address): without it dnsmasq leases any address,
#      and a container launched without a fixed one could take a reserved address (addendum 7).
#      Each key is compared and only a differing one is set; keys not managed here are
#      left alone. A bridge whose address is taken by another interface is refused.
#   4. Profile default: config boot.autostart, snapshots.schedule, snapshots.expiry
#      ([incus]); devices root (disk, path /, the pool) and eth0 (nic on the backnet
#      bridge). Containers on the honeynet override eth0 themselves (07-roles).
#   Idempotent: a second run changes nothing and restarts nothing.
#   No auto-revert: nothing here touches the uplink, the admin's SSH path or wg0. Incus
#   adds its own `inet incus` nft table; the vanityhost tables (03-firewall) are not
#   touched, and their input chain already admits DHCP/DNS from both bridges.
# status
#   the pool, the bridges and the default profile as Incus has them.
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=05-incus
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
phase_init "$@"

POOL=$VH_INCUS_STORAGE_POOL
IDMAP="root:1000000:1000000000"

bool() { [[ $1 == 1 || $1 == true ]] && echo true || echo false; }
prefix_of() { python3 -I -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]).prefixlen)' "$1"; }

subids() {
  local f
  for f in /etc/subuid /etc/subgid; do
    if grep -qx "$IDMAP" "$f" 2>/dev/null; then
      unchanged "$f: $IDMAP"
    elif grep -q '^root:' "$f" 2>/dev/null; then
      fail "$f has another root range ($(grep '^root:' "$f" | tr '\n' ' ')): refusing to change existing container maps"
    else
      echo "$IDMAP" >> "$f"
      changed "$f: $IDMAP"
    fi
  done
}

daemon() {
  local fresh=0
  # the id maps go in before the daemon's first start
  [[ -e /var/lib/incus/database ]] || fresh=1
  subids
  pkg_install incus-base incus-client dnsmasq-base apparmor || true
  # Debian: incus.service has no install target of its own ("indirect"); the socket
  # starts it on demand, incus-startup.service at boot (and the autostart containers)
  unit_enable_now incus.socket || true
  unit_enable_now incus-startup.service || true
  local u
  for u in incus-user.socket incus-user.service; do
    if [[ $(systemctl is-enabled "$u" 2>/dev/null || true) == masked &&
          $(systemctl is-active "$u" 2>/dev/null || true) != active ]]; then
      unchanged "$u masked"
    else
      systemctl mask --now "$u" >/dev/null 2>&1 || fail "systemctl mask --now $u"
      changed "$u stopped and masked"
    fi
  done
  local i
  for ((i = 0; i < 30; i++)); do incus info >/dev/null 2>&1 && break; sleep 1; done
  incus info >/dev/null 2>&1 || fail "the Incus daemon does not answer"
  [[ $fresh -eq 0 ]] || say "Incus daemon initialised (no default pool or bridge: this phase creates them)"
}

pool() {
  if incus storage show "$POOL" >/dev/null 2>&1; then
    local drv
    drv=$(incus storage show "$POOL" | awk '$1 == "driver:" {print $2}')
    [[ $drv == dir ]] || fail "storage pool $POOL exists with driver '$drv', not dir: refusing"
    unchanged "storage pool $POOL (dir)"
  else
    incus storage create "$POOL" dir >/dev/null
    changed "storage pool $POOL created (dir)"
  fi
}

# NAME KEY=VALUE...: create the bridge, or set only the keys that differ
bridge() {
  local name=$1; shift
  local kv k v cur
  if ! incus network show "$name" >/dev/null 2>&1; then
    ip link show dev "$name" >/dev/null 2>&1 && fail "$name exists but isn't an Incus network: refusing"
    incus network create "$name" --type=bridge "$@" >/dev/null
    changed "bridge $name created: $*"
    return
  fi
  [[ $(incus network list -f csv -c nt | awk -F, -v n="$name" '$1 == n {print $2}') == bridge ]] ||
    fail "$name is an Incus network but not a managed bridge: refusing"
  for kv in "$@"; do
    k=${kv%%=*} v=${kv#*=}
    cur=$(incus network get "$name" "$k")
    if [[ $cur == "$v" ]]; then
      unchanged "bridge $name $k=$v"
    else
      incus network set "$name" "$k=$v"
      changed "bridge $name $k: '$cur' -> '$v'"
    fi
  done
}

address_free() { # ADDR BRIDGE: refuse if another interface already holds ADDR
  local dev
  dev=$(ip -o -4 addr show | awk -v a="$1" '{split($4, x, "/")} x[1] == a {print $2; exit}')
  [[ -z $dev || $dev == "$2" ]] || fail "$1 is already on $dev, not $2: refusing"
}

networks() {
  address_free "$VH_BACKNET_HOST_IP" "$VH_BACKNET_BRIDGE"
  # Decision #6 (role template): dnsmasq refuses upstream answers in private ranges (DNS
  # rebinding: a public name that resolves to a backnet address), the site's own domain excepted
  bridge "$VH_BACKNET_BRIDGE" "ipv4.address=$VH_BACKNET_HOST_IP/$(prefix_of "$VH_BACKNET_CIDR")" \
    "ipv4.nat=$(bool "$VH_BACKNET_NAT")" "ipv6.address=none" "ipv4.dhcp.ranges=$VH_BACKNET_DHCP_RANGE" \
    "raw.dnsmasq=stop-dns-rebind"$'\n'"rebind-domain-ok=/$VH_SITE_DOMAIN/"
  if [[ ${VH_ROLES_HONEY_ENABLED:-0} == 1 ]]; then
    address_free "$VH_HONEYNET_HOST_IP" "$VH_HONEYNET_BRIDGE"
    bridge "$VH_HONEYNET_BRIDGE" "ipv4.address=$VH_HONEYNET_HOST_IP/$(prefix_of "$VH_HONEYNET_CIDR")" \
      "ipv4.nat=false" "ipv6.address=none" "ipv4.dhcp.ranges=$VH_HONEYNET_DHCP_RANGE" "dns.mode=none" "raw.dnsmasq=port=0"
  elif incus network show "$VH_HONEYNET_BRIDGE" >/dev/null 2>&1; then
    say "roles.honey is disabled; bridge $VH_HONEYNET_BRIDGE exists and is left alone (07-roles removes roles)"
  fi
  private_bridges
}

# a manifest role's private bridges (network.private_bridges; docs/config-reference.md#manifest-roles):
# never NAT'd (lib/roles.py refuses nat = true), no IPv6, dnsmasq refusing private answers;
# who may talk to whom on it is nftables-isolate.nft's (03-firewall), egress the forward chain's
private_bridges() {
  local name hip prefix role range n=0 want
  want=$(python3 -I -B "$ROOT/lib/mroles.py" steps "$RENDER/roles-install.json" bridges) ||
    fail "lib/mroles.py: can't read roles-install.json"
  while IFS=$'\t' read -r name hip prefix role range <&3; do   # fd 3: incus reads stdin
    [[ -n $name ]] || continue
    [[ -n $range ]] || fail "bridge $name: no DHCP range from lib/mroles.py"
    address_free "$hip" "$name"
    bridge "$name" "ipv4.address=$hip/$prefix" "ipv4.nat=false" "ipv6.address=none" \
      "ipv4.dhcp.ranges=$range" "raw.dnsmasq=stop-dns-rebind"
    [[ $(incus network get "$name" ipv4.nat) == false ]] || fail "bridge $name: ipv4.nat is not false"
    say "bridge $name: role $role's private bridge ($hip/$prefix, no NAT)"
    n=$((n + 1))
  done 3<<<"$want"
  [[ $n -eq $(grep -c . <<<"$want" || true) ]] || fail "private bridges: $n of $(grep -c . <<<"$want") set up"
}

# PROFILE-DEVICE NAME KEY=VALUE...: add the device, or set only the keys that differ
device() {
  local dev=$1; shift
  local type=${1#type=} kv k v cur
  if ! incus profile device get default "$dev" type >/dev/null 2>&1; then
    incus profile device add default "$dev" "$type" "${@:2}" >/dev/null
    changed "profile default: device $dev added ($*)"
    return
  fi
  cur=$(incus profile device get default "$dev" type)
  [[ $cur == "$type" ]] || fail "profile default: device $dev is a $cur, not a $type: refusing"
  for kv in "${@:2}"; do
    k=${kv%%=*} v=${kv#*=}
    cur=$(incus profile device get default "$dev" "$k")
    if [[ $cur == "$v" ]]; then unchanged "profile default: $dev $k=$v"
    else incus profile device set default "$dev" "$k=$v"; changed "profile default: $dev $k: '$cur' -> '$v'"; fi
  done
}

profile() {
  local kv k v cur
  for kv in "boot.autostart=$(bool "$VH_INCUS_AUTOSTART")" \
            "snapshots.schedule=$VH_INCUS_SNAPSHOT_SCHEDULE" \
            "snapshots.expiry=$VH_INCUS_SNAPSHOT_EXPIRY"; do
    k=${kv%%=*} v=${kv#*=}
    cur=$(incus profile get default "$k")
    if [[ $cur == "$v" ]]; then unchanged "profile default: $k=$v"
    else incus profile set default "$k=$v"; changed "profile default: $k: '$cur' -> '$v'"; fi
  done
  device root type=disk path=/ "pool=$POOL"
  device eth0 type=nic name=eth0 "network=$VH_BACKNET_BRIDGE"
}

do_apply() {
  daemon
  pool
  networks
  profile
  local t
  for t in "inet edge" "ip edge_nat" "bridge isolate"; do
    # shellcheck disable=SC2086  # "family name": two words on purpose
    nft list table $t >/dev/null 2>&1 || say "WARNING: nft table $t is missing (03-firewall not applied?)"
  done
  phase_done
}

do_status() {
  if ! command -v incus >/dev/null || ! incus info >/dev/null 2>&1; then say "Incus not installed or not running"; return; fi
  incus storage list -f csv -c nds | sed "s/^/$PHASE  pool: /"
  incus network list -f csv -c ntm4 | awk -F, '$3 == "YES"' | sed "s/^/$PHASE  network: /"
  local n
  for n in "$VH_BACKNET_BRIDGE" "$VH_HONEYNET_BRIDGE"; do
    incus network show "$n" >/dev/null 2>&1 &&
      say "$n: ipv4.nat=$(incus network get "$n" ipv4.nat) ipv4.address=$(incus network get "$n" ipv4.address)"
  done
  incus profile show default | sed "s/^/$PHASE  profile: /"
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, status)" >&2; exit 2 ;;
esac
