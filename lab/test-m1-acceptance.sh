#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-m1-acceptance.sh: M1 acceptance (docs/ROADMAP.md): a fresh lab VM + lab/lab.toml →
# install.sh → every test passes; a second install.sh changes nothing.
#
# usage: lab/test-m1-acceptance.sh [-c CONFIG]
#   CONFIG  default lab/lab.toml; or a generated one in lab/vbox/build/gen-*.toml (it's pushed
#           to lab/ in the VM; crash's wg-lab must be up for it: sudo lab/wg-lab.sh -c CONFIG up)
#
#   1. From snapshot `clean` (Debian 13 as the installer left it). What an operator places
#      before installing: the secrets files (lab/lab-secrets.sh: znc.conf, the viewer key),
#      the pinned defcon binary (lab/lab-defcon.sh), and the lab's WireGuard key (read from
#      snapshot 04-wireguard into memory, never printed) so crash's wg-lab peer matches.
#   2. install.sh, run again in a NEW SSH session each time it stops for a confirm (exit 3)
#      — over the tunnel (crash wg-lab -> the VM's tunnel address) when it asks for that —
#      while the session that applied stays open, until it exits 0 (at most 6 runs). It
#      validates the config, runs preflight first and 10-selftest last (after 14-integrity).
#   3. Every phase is recorded in /var/lib/vanityhost/state; the red-team round passes
#      (10-selftest redteam; defcon is in --dry-run in the lab).
#   4. A second install.sh: lab/idempotency-check.sh install (every phase "done: 0
#      changed", no file newer than the marker, no unit restarted, no ssh reload).
#
# Takes about 40 minutes. Exit: 0 accepted · 1 not.
# shellcheck disable=SC2015  # "A && ok || bad" (ok always succeeds)
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
LCFG=lab/lab.toml
if [[ ${1:-} == -c && -n ${2:-} ]]; then LCFG=$2; shift 2; fi
[[ $# -eq 0 ]] || { sed -n '2,/^# Takes/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
cd "$ROOT"
[[ -r $LCFG ]] || { echo "no $LCFG" >&2; exit 2; }
case $LCFG in */gen-*.toml) CFG=lab/$(basename "$LCFG") ;; *) CFG=lab/lab.toml ;; esac   # the path in the VM
export VH_LAB_CFG=$CFG
read -r IP ADMIN VM_WG < <(python3 -I -c '
import ipaddress, sys, tomllib; c = tomllib.load(open(sys.argv[1], "rb"))
print(c["uplink"]["host_ip"], c["host"]["admin_user"], ipaddress.ip_interface(c["wireguard"]["address"]).ip)' "$LCFG")
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$HERE/vbox/build/known_hosts" "$ADMIN@$IP")
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
# shellcheck source=lab/installlib.sh
. "$HERE/installlib.sh"

hr "1. a fresh VM and what the operator places before installing"
"${LAB[@]}" restore 04-wireguard 2>&1 | grep -v '%' | tail -n 1
WGKEY=$(run cat /etc/wireguard/host.key)
[[ $WGKEY =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "no usable key in snapshot 04-wireguard" >&2; exit 1; }
"${LAB[@]}" restore clean 2>&1 | grep -v '%' | tail -n 1
"${LAB[@]}" push >/dev/null
"$HERE/lab-secrets.sh" | tail -n 1 | indent
"$HERE/lab-defcon.sh" | sed 's/sha256 .*/sha256 ok)/' | indent
TARPIT_BIN_DEST=$(python3 -I -c 'import sys, tomllib; c = tomllib.load(open(sys.argv[1], "rb")); t = c.get("roles", {}).get("tarpit", {}); print(t.get("binary_file", "") if t.get("enabled") else "")' "$LCFG")
if [[ -n $TARPIT_BIN_DEST ]]; then
  TARSSH_SRC=${TARSSH_BIN:-$ROOT/build/tarssh-v0.7.6-vh.1.bin}
  [[ -x $TARSSH_SRC ]] || { echo "tarpit enabled in $LCFG but $TARSSH_SRC missing (run tools/build-tarssh.sh)" >&2; exit 2; }
  "$HERE/lab-put.sh" "$TARSSH_SRC" "$TARPIT_BIN_DEST" 0755 | indent
fi
printf '%s\n' "$WGKEY" | "${SSH[@]}" 'umask 077; cat > ~/.vh-wgkey'
run sh -c "install -d -m 0700 /etc/wireguard && install -m 0600 -o root -g root /home/$ADMIN/.vh-wgkey /etc/wireguard/host.key && rm -f /home/$ADMIN/.vh-wgkey"
ok "secrets, defcon binary and the lab WireGuard key in place (not printed)"

hr "2. install.sh until it is done"
install_until_done "$CFG" "$VM_WG" "$HERE/vbox/build/m1"
rc=$INSTALL_RC n=$INSTALL_RUNS
[[ $rc -eq 0 ]] && ok "install.sh finished after $n run(s) (each confirm from a new SSH session with the applying one open; 04 over the tunnel)" ||
  bad "install.sh didn't finish (last exit $rc)"

if [[ $rc -eq 0 ]]; then
  hr "3. every phase recorded; the red-team round"
  st=$(run cat /var/lib/vanityhost/state)
  missing=""
  for p in 01-base 02-uplink 03-firewall 04-wireguard 05-incus 06-logmon 07-roles 08-defcon 09-viewers \
           10-selftest 11-backup 12-updates 13-disk 14-integrity; do
    grep -q "^$p" <<<"$st" || missing+=" $p"
  done
  [[ -z $missing ]] && ok "all 14 phases recorded (10-selftest passed inside install.sh)" || bad "not recorded:$missing"
  # 10-selftest runs last, after 14-integrity, so it checks the whole install
  order=$(run sh -c "grep -oE -- '---- [0-9]{2}-[a-z-]+\$' /var/log/vanityhost-install.log | tail -n 2 | cut -c6- | tr '\n' ' '")
  [[ $order == "14-integrity 10-selftest " ]] && ok "install.sh ran 10-selftest last (after 14-integrity)" ||
    bad "the last phases install.sh ran: '$order', not '14-integrity 10-selftest'"
  out=$(run phases/10-selftest.sh -c "$CFG" redteam 2>&1) && r=0 || r=$?
  printf '%s\n' "$out" | grep -E 'passed|FAIL' | indent
  [[ $r -eq 0 ]] && ok "the red-team round passes" || bad "the red-team round failed"

  hr "4. a second install.sh changes nothing"
  if "$HERE/idempotency-check.sh" install | indent; then ok "second install.sh: every phase 0 changed, nothing rewritten or restarted"
  else bad "the second install.sh changed something"; fi
fi

hr "M1 acceptance"
finish "ACCEPTED"
