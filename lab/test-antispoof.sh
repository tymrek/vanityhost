#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-antispoof.sh: active L2/L3 anti-spoofing red team toward logmon for EVERY enabled
# non-logmon container (Decision 55: condition for the v0.1 plaintext log-transport exception).
#
# usage: lab/test-antispoof.sh [-c CONFIG] [--from-clean]
#   -c CONFIG      config path inside the VM (default: lab/lab.toml)
#   --from-clean   run lab/test-m1-acceptance.sh first to install cleanly from snapshot `clean`
#                  before executing the per-container L2/L3 anti-spoofing red team.
#
# Checks:
#   1. 10-selftest passive check (30-containers): every container NIC has mac/ipv4 filtering on
#      and bridge isolate's first forward rule drops IPv6.
#   2. lab/antispoof-vm.py on the VM: for EVERY running non-logmon container (default lab:
#      www, ns, znc, canary on backnet + honey on honeynet), toggles its NIC filters off (proves
#      forged IPv4, forged MAC, forged ARP arrive alongside honest positive control), restores
#      filters on (proves honest positive control arrives and all forged frames are dropped),
#      and proves IPv6 is dropped and never reaches logmon.
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$ROOT/lab/testlib.sh"
LAB=("$ROOT/lab/vbox-lab.sh")
run() { "${LAB[@]}" run "$@"; }

CFG="lab/lab.toml"
FROM_CLEAN=0
while [[ $# -gt 0 ]]; do
  case $1 in
    -c) CFG="$2"; shift 2 ;;
    --from-clean) FROM_CLEAN=1; shift ;;
    -h|--help) sed -n '3,18s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) echo "test-antispoof: unknown option '$1'" >&2; exit 2 ;;
  esac
done

if [[ $FROM_CLEAN -eq 1 ]]; then
  hr "0. clean M1 install from snapshot 'clean'"
  "$ROOT/lab/test-m1-acceptance.sh"
fi

"${LAB[@]}" push > /dev/null

hr "1. passive anti-spoofing verification (30-containers)"
mark
run sh -c "phases/10-selftest.sh -c '$CFG' apply --report-only > /root/as-st.log 2>&1" || true
p=$(run grep -c 'filtering on' /root/as-st.log || true)
f=$(run grep -cE 'FAIL.*(filtering off|anti-spoofing)' /root/as-st.log || true)
ct_n=$(run sh -c "incus list -f csv -c n,s | grep -c ',RUNNING$' || true")
[[ $p -ge $ct_n && $ct_n -ge 2 && $f -eq 0 ]] &&
  ok "10-selftest (30-containers): $p NIC(s) with mac/ipv4 filtering across $ct_n running containers, 0 FAIL" ||
  bad "10-selftest: $p NIC(s) filtered for $ct_n containers; $(run grep -E 'FAIL.*(filtering off|anti-spoofing)' /root/as-st.log | head -n 3 | tr '\n' ' ')"
expect 1 "passive anti-spoofing check"

hr "2. active L2/L3 anti-spoofing red team toward logmon (all non-logmon containers)"
"$ROOT/lab/lab-put.sh" "$ROOT/lab/antispoof-vm.py" /root/antispoof-vm.py > /dev/null
mark
want_n=0
while IFS= read -r l; do
  case $l in
    "R ok "*) ok "${l#R ok }" ;;
    "R bad "*) bad "${l#R bad }" ;;
    "R expect "*) want_n="${l#R expect }" ;;
    *) echo "    $l" ;;
  esac
done < <(run python3 -I /root/antispoof-vm.py 2>&1)
[[ $want_n -gt 0 ]] || bad "antispoof-vm.py reported no expected check count"
expect "${want_n:-1}" "active L2/L3 anti-spoofing checks"
finish "antispoof"
