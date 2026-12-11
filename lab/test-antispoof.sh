#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-antispoof.sh: the anti-spoofing red team (operator decision 2026-12-11) on the lab VM as
# roles/ircbot/tests/lab.sh leaves it (core containers + ircbot, installed by this tree's 07-roles).
#   1  07-roles applied again with this tree (ct_nic_filter on every NIC); 30-containers passes
#   2  lab/antispoof-vm.py on the VM: forged IPv4 (www's address, the bot's address), a forged
#      MAC, a forged ARP reply and IPv6 from the canary, with the canary's filters off (they
#      must arrive: the method sees a spoof) and on (dropped); the canary's honest frame
#      arrives both times; the private ircbot bridge's NICs filtered in Incus's ruleset
# usage: lab/test-antispoof.sh
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$ROOT/lab/testlib.sh"
LAB=("$ROOT/lab/vbox-lab.sh")
run() { "${LAB[@]}" run "$@"; }
run test -f /root/ircbot.toml || { bad "no /root/ircbot.toml in the VM: run roles/ircbot/tests/lab.sh first"; finish "antispoof"; }
"${LAB[@]}" push > /dev/null

hr "1. 07-roles with ct_nic_filter; the self-test's check"
mark
run sh -c 'cd /root/vanityhost && phases/07-roles.sh -c /root/ircbot.toml apply > /root/as-07.log 2>&1' &&
  ok "07-roles apply" || bad "07-roles apply: $(run grep FAIL /root/as-07.log | tail -n 3 | tr '\n' ' ')"
echo "    07-roles set $(run grep -c 'filtering=true' /root/as-07.log || true) filter key(s)"
run sh -c 'cd /root/vanityhost && phases/10-selftest.sh -c /root/ircbot.toml apply --report-only > /root/as-st.log 2>&1' || true
p=$(run grep -c 'filtering on' /root/as-st.log || true); f=$(run grep -cE 'FAIL.*(filtering off|anti-spoofing)' /root/as-st.log || true)
[[ $p -ge 7 && $f -eq 0 ]] && ok "10-selftest (30-containers): $p NIC(s) with mac/ipv4/ipv6 filtering, none without" ||
  bad "10-selftest: $p NIC(s) filtered; $(run grep -E 'FAIL.*(filtering off|anti-spoofing)' /root/as-st.log | head -n 3 | tr '\n' ' ')"
expect 2 "VM checks (install)"

hr "2. the red team"
"$ROOT/lab/lab-put.sh" "$ROOT/lab/antispoof-vm.py" /root/antispoof-vm.py > /dev/null
mark
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; *) echo "    $l" ;; esac
done < <(run python3 -I /root/antispoof-vm.py 2>&1)
expect 15 "red-team checks"
finish "antispoof"
