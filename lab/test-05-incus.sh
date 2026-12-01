#!/usr/bin/env bash
# test-05-incus.sh: the 05-incus lab cases, each starting from snapshot 04-wireguard.
#
# usage: lab/test-05-incus.sh [CASE...]      CASE = 1, 2 or 3 (default: all three)
#   1  normal run + smoke containers: apply; pool (dir), both bridges (addresses, NAT on
#      the backnet, off on the honeynet, no IPv6), the default profile; the vanityhost nft
#      tables still there next to Incus's own; no QEMU installed; incus-user.socket and
#      incus-user.service masked. Then a throwaway
#      container on each bridge ([incus].image): DHCP address in the right net,
#      unprivileged (idmap Hostid 1000000, its init runs as uid 1000000 on the host); the backnet one reaches the internet
#      through NAT, the honeynet one doesn't (no NAT, and the host's forward chain drops
#      its egress). Both deleted afterwards.
#   2  idempotent second run: lab/idempotency-check.sh 05-incus (incus not restarted,
#      the incus-user units still masked)
#   3  reboot: a container with the default profile (boot.autostart) is running again
#      after a reboot; both bridges are back; the vanityhost tables too
#
# The containers download [incus].image through the lab's NAT on crash (not production).
#
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
cd "$ROOT"
read -r IP BACK_IP BACK_CIDR HONEY_IP HONEY_CIDR IMAGE < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["uplink"]["host_ip"], c["backnet"]["host_ip"], c["backnet"]["cidr"],
      c["honeynet"]["host_ip"], c["honeynet"]["cidr"], c["incus"]["image"])')
FAILED=()

hr() { printf '\n======== %s\n' "$*"; }
ok() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED+=("$CASE: $*"); }
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 04-wireguard 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
}
wait_ssh() {
  local i
  for ((i = 0; i < 180; i += 5)); do timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && return 0; sleep 5; done
  return 1
}
in_net() { python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]) not in ipaddress.ip_network(sys.argv[2]))' "$1" "$2"; }
# NAME [NETWORK]: launch a container and wait for its IPv4 address (prints it)
launch() {
  run bash -c "incus launch '$IMAGE' '$1' ${2:+--network '$2'} >/dev/null &&
    for i in \$(seq 60); do a=\$(incus list '$1' -f csv -c 4 | awk '{print \$1}'); [ -n \"\$a\" ] && { echo \"\$a\"; exit 0; }; sleep 2; done; exit 1"
}

case1() {
  hr "case 1: normal run, then a smoke container on each bridge"
  fresh
  local out rc
  out=$(run phases/05-incus.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | indent
  [[ $rc -eq 0 ]] && ok "apply succeeded" || { bad "apply failed (rc=$rc)"; return; }
  out=$(run bash -c '
    echo "pool: $(incus storage show default | awk "\$1 == \"driver:\" {print \$2}")"
    for n in incusbr0 honeynet; do echo "$n: $(incus network get $n ipv4.address) nat=$(incus network get $n ipv4.nat) v6=$(incus network get $n ipv6.address)"; done
    echo "profile: autostart=$(incus profile get default boot.autostart) schedule=$(incus profile get default snapshots.schedule) expiry=$(incus profile get default snapshots.expiry)"
    echo "root: $(incus profile device get default root pool) eth0: $(incus profile device get default eth0 network)"
    echo "tables: $(nft list tables | tr "\n" " ")"
    echo "qemu: $(dpkg-query -W -f="\${Status}" qemu-system-x86 2>/dev/null | grep -c "install ok" || true)"
    echo "units: $(systemctl is-enabled incus.socket incus-startup.service | tr "\n" " ")"
    echo "user units: $(systemctl is-enabled incus-user.socket incus-user.service 2>/dev/null | tr "\n" " ")/ $(systemctl is-active incus-user.socket incus-user.service 2>/dev/null | tr "\n" " ")"' 2>&1)
  printf '%s\n' "$out" | indent
  grep -q "^pool: dir" <<<"$out" && ok "storage pool default: dir" || bad "pool wrong"
  grep -q "^incusbr0: $BACK_IP/${BACK_CIDR#*/} nat=true v6=none" <<<"$out" && ok "incusbr0 $BACK_IP, NAT on, no IPv6" || bad "incusbr0 wrong"
  grep -q "^honeynet: $HONEY_IP/${HONEY_CIDR#*/} nat=false v6=none" <<<"$out" && ok "honeynet $HONEY_IP, NAT off, no IPv6" || bad "honeynet wrong"
  grep -q "^profile: autostart=true schedule=@daily expiry=7d" <<<"$out" && grep -q "^root: default eth0: incusbr0" <<<"$out" &&
    ok "default profile: autostart, @daily/7d snapshots, root on default, eth0 on incusbr0" || bad "default profile wrong"
  grep -q "inet edge" <<<"$out" && grep -q "ip edge_nat" <<<"$out" && grep -q "bridge isolate" <<<"$out" && grep -q "inet incus" <<<"$out" &&
    ok "nft: the vanityhost tables and Incus's inet incus side by side" || bad "nft tables wrong"
  grep -q "^qemu: 0" <<<"$out" && ok "no QEMU installed (incus-base only)" || bad "QEMU installed"
  grep -q "^units: enabled enabled" <<<"$out" && ok "incus.socket and incus-startup.service enabled" || bad "units not enabled"
  grep -q "^user units: masked masked / inactive inactive" <<<"$out" && ok "incus-user.socket and incus-user.service masked, inactive" ||
    bad "incus-user units not masked"

  local a
  if a=$(launch vh-smoke-back 2>&1); then
    in_net "$a" "$BACK_CIDR" && ok "backnet container got $a by DHCP" || bad "backnet container address $a not in $BACK_CIDR"
  else bad "backnet container got no address: $a"; fi
  out=$(run bash -c '
    echo "idmap: $(incus config get vh-smoke-back volatile.idmap.current | grep -o "\"Hostid\":[0-9]*" | sort -u | tr "\n" " ")"
    echo "init uid: $(ps -o uid= -p "$(incus info vh-smoke-back | awk "\$1 == \"PID:\" {print \$2}")" | tr -d " ")"
    incus exec vh-smoke-back -- bash -c "timeout 8 bash -c \"</dev/tcp/deb.debian.org/443\" && echo out: reached || echo out: blocked"' 2>&1) || true
  printf '%s\n' "$out" | indent
  # Files on disk stay uid 0: Incus uses kernel idmapped mounts. The map and the running
  # processes are what show the container is unprivileged.
  grep -q '^idmap: "Hostid":1000000 $' <<<"$out" && grep -q "^init uid: 1000000$" <<<"$out" &&
    ok "unprivileged: idmap Hostid 1000000, the container's init runs as uid 1000000 on the host" || bad "container not mapped to 1000000"
  grep -q "^out: reached" <<<"$out" && ok "backnet container reaches deb.debian.org:443 (NAT)" || bad "backnet container has no internet"
  if a=$(launch vh-smoke-honey honeynet 2>&1); then
    in_net "$a" "$HONEY_CIDR" && ok "honeynet container got $a by DHCP" || bad "honeynet container address $a not in $HONEY_CIDR"
  else bad "honeynet container got no address: $a"; fi
  out=$(run bash -c 'incus exec vh-smoke-honey -- bash -c "timeout 8 bash -c \"</dev/tcp/deb.debian.org/443\" 2>/dev/null && echo out: reached || echo out: blocked"; incus exec vh-smoke-honey -- bash -c "timeout 5 bash -c \"</dev/tcp/1.1.1.1/443\" 2>/dev/null && echo out-ip: reached || echo out-ip: blocked"' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "^out: blocked" <<<"$out" && grep -q "^out-ip: blocked" <<<"$out" && ok "honeynet container has no egress (no NAT, forward drop)" ||
    bad "honeynet container reached the internet"
  run bash -c 'incus delete -f vh-smoke-back vh-smoke-honey' >/dev/null 2>&1 && ok "smoke containers deleted" || bad "smoke containers not deleted"
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  run phases/05-incus.sh -c "$CFG" apply | tail -n 1 | indent
  if "$HERE/idempotency-check.sh" 05-incus | indent; then ok "second run changed nothing"; else bad "second run changed something"; fi
}

case3() {
  hr "case 3: a reboot brings Incus, the bridges and an autostart container back"
  fresh
  run phases/05-incus.sh -c "$CFG" apply | tail -n 1 | indent
  local a out
  a=$(launch vh-smoke-boot 2>&1) && ok "container vh-smoke-boot up ($a)" || { bad "no container: $a"; return; }
  echo "    rebooting the VM ..."
  run systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  if wait_ssh; then ok "SSH back after the reboot"; else bad "no SSH after the reboot"; return; fi
  sleep 10
  out=$(run bash -c '
    echo "state: $(incus list vh-smoke-boot -f csv -c s)"
    echo "addr: $(incus list vh-smoke-boot -f csv -c 4 | awk "{print \$1}")"
    for n in incusbr0 honeynet; do echo "$n: $(ip -o -4 addr show dev $n | awk "{print \$4}")"; done
    echo "tables: $(nft list tables | wc -l)"' 2>&1) || true
  printf '%s\n' "$out" | indent
  grep -q "^state: RUNNING" <<<"$out" && ok "vh-smoke-boot running again (boot.autostart via incus-startup)" || bad "container not running after the reboot"
  grep -q "^incusbr0: $BACK_IP/" <<<"$out" && grep -q "^honeynet: $HONEY_IP/" <<<"$out" && ok "both bridges back with their addresses" || bad "bridges not back"
  grep -q "^tables: 4" <<<"$out" && ok "nft: 3 vanityhost tables + inet incus" || bad "nft tables after the reboot"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3)
for CASE in "${CASES[@]}"; do
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
hr "summary"
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "all cases passed: ${CASES[*]}"; exit 0; fi
printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1
