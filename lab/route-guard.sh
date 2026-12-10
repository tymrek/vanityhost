#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# route-guard.sh: refuse lab targets that would reach production.
#
# usage: lab/route-guard.sh [-p PROD_CONFIG] TARGET...
#   TARGET        IPv4 address or host name (every A record is checked)
#   -p CONFIG     production config holding the ranges to refuse (default: private.toml)
#   env VH_GUARD_DEVS  space-separated interfaces that lead to production
#                      (default: [admin].workstation_wg_interface from the production
#                      config, else "wg0")
#
# A target is refused if it lies inside a production range (uplink block, backnet,
# honeynet, WireGuard) or if the kernel would route it through a production interface.
# Fails closed: with no production config there's nothing to compare against, so every
# target is refused.
#
# Lab tests run inside the lab VM by default. Anything that runs from crash calls this
# first:   lab/route-guard.sh "$target" || exit 3
#
# Exit: 0 every target is safe · 3 at least one refused · 2 usage or config error.
# Read-only: it uses `ip route get` and DNS lookups only.

set -euo pipefail
export LC_ALL=C

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
PROD=$ROOT/private.toml

usage() { sed -n '2,19s/^# \{0,1\}//p' "$0" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p) [[ $# -ge 2 ]] || usage; PROD=$2; shift 2 ;;
    -h|--help) usage ;;
    --) shift; break ;;
    -*) echo "route-guard: unknown option $1" >&2; usage ;;
    *) break ;;
  esac
done
[[ $# -ge 1 ]] || usage

if [[ ! -r $PROD ]]; then
  echo "route-guard: REFUSE all: production config $PROD not readable (fail closed)" >&2
  exit 2
fi
if ! ENV_OUT=$(python3 -I "$ROOT/lib/config.py" env "$PROD" 2>&1); then
  echo "route-guard: REFUSE all: $ENV_OUT" >&2
  exit 2
fi
eval "$ENV_OUT"
DEVS=${VH_GUARD_DEVS:-${VH_ADMIN_WORKSTATION_WG_INTERFACE:-wg0}}
RANGES="$VH_UPLINK_BLOCK $VH_BACKNET_CIDR ${VH_HONEYNET_CIDR:-} $VH_WG_NET"

in_ranges() { # IP -> prints the matching range, status 0 if inside one
  # shellcheck disable=SC2086  # RANGES is a deliberate word list
  python3 -I -c '
import ipaddress, sys
a = ipaddress.ip_address(sys.argv[1])
for r in sys.argv[2:]:
    if a in ipaddress.ip_network(r):
        print(r); sys.exit(0)
sys.exit(1)' "$1" $RANGES
}

refused=0
for t in "$@"; do
  if [[ $t =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    addrs=$t
  else
    addrs=$(getent ahostsv4 "$t" 2>/dev/null | awk '{print $1}' | sort -u || true)
    if [[ -z $addrs ]]; then
      echo "REFUSE $t: does not resolve" >&2
      refused=1
      continue
    fi
  fi
  for a in $addrs; do
    if r=$(in_ranges "$a"); then
      echo "REFUSE $t ($a): inside production range $r" >&2
      refused=1
      continue
    fi
    route=$(ip -4 route get "$a" 2>/dev/null | head -n1 || true)
    dev=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}' <<<"$route")
    if [[ -z $dev ]]; then
      echo "REFUSE $t ($a): no route" >&2
      refused=1
    elif [[ " $DEVS " == *" $dev "* ]]; then
      echo "REFUSE $t ($a): routed via $dev, which leads to production" >&2
      refused=1
    else
      echo "ok     $t ($a) via $dev"
    fi
  done
done
[[ $refused -eq 0 ]] || exit 3
