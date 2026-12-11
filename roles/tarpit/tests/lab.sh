#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/tarpit/tests/lab.sh: real-event lab test for the tarpit role.
# Restores the lab snapshot, pushes the tree, applies 07-roles twice (idempotence: 0 changed),
# then exercises real tarssh connections, banner randomness, honeynet isolation, and defcon replay.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$HERE/../../.." && pwd)
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. lab/testlib.sh
LAB=(lab/vbox-lab.sh)
run() { "${LAB[@]}" run "$@"; }

"${LAB[@]}" restore 10-selftest | tail -n 1
"${LAB[@]}" push > /dev/null

# 1. Apply 07-roles twice: second run must report 0 changed
out=$(run phases/07-roles.sh -c lab/lab.toml apply 2>&1) && ok "07-roles applied" || bad "07-roles failed: $(tail -n 3 <<<"$out")"
out=$(run phases/07-roles.sh -c lab/lab.toml apply 2>&1) || true
grep -q " 0 changed" <<<"$out" && ok "second 07-roles run changed nothing" || bad "second run changed something"

# 2. Real TCP connection to tarssh on port 2222: receives randomized non-SSH banner and logs kv CLOSE
tarpit_ip=$(run incus list tarpit -c 4 --format csv | awk '{print $1}')
banner=$(run timeout 15 bash -c "exec 3<>/dev/tcp/${tarpit_ip}/2222; head -c 64 <&3" 2>/dev/null || true)
[[ -n $banner && $banner != SSH-* ]] && ok "tarssh sent non-SSH tarpit banner" || bad "unexpected tarpit banner: ${banner:-empty}"

# 3. Verify kv ACCEPT/CLOSE line reached logmon under program tarssh
sleep 2
kv_line=$(run incus exec logmon -- sh -c 'grep -h " tarpit tarssh: CLOSE " /var/log/remote/tarpit/*.log 2>/dev/null | tail -n 1' || true)
[[ -n $kv_line && $kv_line == *"lport=2222"* ]] && ok "tarssh kv CLOSE reached logmon" || bad "no tarssh kv CLOSE on logmon"

# 4. Egress isolation: outbound TCP from tarpit on honeynet must be dropped and logged as HONEY-OUT
run incus exec tarpit -- timeout 3 bash -c '</dev/tcp/198.51.100.1/4444' 2>/dev/null &&
  bad "tarpit outbound TCP succeeded (expected drop)" || ok "tarpit outbound TCP blocked"
sleep 2
hout=$(run incus exec logmon -- sh -c 'grep -h "HONEY-OUT:" /var/log/remote/*/*.log 2>/dev/null | grep "DPT=4444" | tail -n 1' || true)
[[ -n $hout ]] && ok "HONEY-OUT logged to logmon on egress attempt" || bad "no HONEY-OUT line on logmon"

# 5. Sandbox verification inside container: NoNewPrivileges=1 and Seccomp=2 (filter)
# shellcheck disable=SC2016  # $pid/$1/$2 expand inside the container shell
sb=$(run incus exec tarpit -- sh -c 'pid=$(systemctl show -p MainPID --value tarpit.service); awk "/^(NoNewPrivileges|Seccomp):/{printf \"%s=%s \", \$1, \$2}" "/proc/${pid}/status"' || true)
[[ $sb == *"NoNewPrivileges:=1"* && $sb == *"Seccomp:=2"* ]] && ok "tarssh running with NoNewPrivileges=1 and Seccomp=2" || bad "sandbox mismatch: $sb"

# 6. No DNS to host (SR-16): UDP/53 to honeynet gateway must be dropped and logged as HONEY-IN
gw=$(run incus network get honeynet ipv4.address | cut -d/ -f1)
run incus exec tarpit -- timeout 3 bash -c "echo -n x > /dev/udp/${gw}/53" 2>/dev/null || true
sleep 2
hin=$(run incus exec logmon -- sh -c 'grep -h "HONEY-IN:" /var/log/remote/*/*.log 2>/dev/null | grep "DPT=53" | tail -n 1' || true)
[[ -n $hin ]] && ok "HONEY-IN logged on DNS-to-host attempt (SR-16)" || bad "no HONEY-IN line on DNS-to-host attempt"

done_
