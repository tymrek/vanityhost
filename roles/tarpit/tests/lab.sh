#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# roles/tarpit/tests/lab.sh: the tarpit end to end in the lab VM (addendum 8 §1; neon's five
# cases, with the firewall half). From r15-defcon082, the lab config plus [roles.tarpit]:
#   1  install: 03-firewall (apply, confirm), 05..08; the rotation ran (07's hook); a second
#      07-roles and a second 03-firewall change nothing, and the live set keeps the rotating
#      ports; 10-selftest --report-only (65-roles + passive.sh) without FAIL
#   2  trapping, from crash (an internet client): 22 on www's address, 2222 on the host's,
#      a rotating port on ns's: a non-SSH line; a CLOSE line with that lport reaches logmon
#   3  exceptions: host:22 from crash (the break-glass source) is sshd (SSH-2.0), honey's
#      address:22 is honey's, www's 443 is Caddy (TLS), WireGuard's UDP untouched
#   4  containment: the tarpit's egress dropped (HONEY-OUT), DNS to the bridge dropped
#      (HONEY-IN); a tarssh line forged from www: log-forgery (DEFCON 2) in defcon's replay
#   5  rotation: the next period (TARPIT_DATE + 7 days): tarssh restarted on the new ports,
#      the set refilled; a new rotating port traps, a dropped one doesn't; vh-tarpit-spool
#      writes yesterday's file into the spool
# usage: roles/tarpit/tests/lab.sh [--no-restore]
# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$HERE/../../.." && pwd)
LAB=("$ROOT/lab/vbox-lab.sh")
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$ROOT/lab/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
SCR=$(mktemp -d)
trap 'rm -rf -- "$SCR"' EXIT
BIN=${TARSSH_BIN:-$ROOT/build/tarssh-v0.7.6-vh.1.bin}   # tools/build-tarssh.sh
WANT=$(python3 -I -c 'import tomllib; m = tomllib.load(open("roles/tarpit/manifest.toml", "rb")); print(m["artefacts"][0]["sha256"]["x86_64"])')
[[ -x $BIN && $(sha256sum < "$BIN" | cut -d' ' -f1) == "$WANT" ]] || { echo "no tarssh binary with the manifest's sha256 at $BIN (run tools/build-tarssh.sh, or TARSSH_BIN=…)" >&2; exit 2; }

hr "1. crash: the config, render, firewall"
python3 -I lab/mkconfig.py > /dev/null
cp lab/lab.toml "$SCR/tarpit.toml"
cat >> "$SCR/tarpit.toml" <<'EOF'

[roles.tarpit]
enabled     = true
honeynet_ip = "10.110.20.225"
binary_file = "/usr/local/lib/vanityhost/tarssh-0.7.6-vh.1"
EOF
r=$(python3 -I lib/config.py check "$SCR/tarpit.toml" 2>&1 | grep -E 'roles-manifest' || true)
[[ $r == PASS* ]] && ok "config check: ${r//$'\t'/ }" || bad "config check: ${r:-no row}"
python3 -I lib/render.py "$SCR/tarpit.toml" "$SCR/r" > /dev/null
read -r HOSTIP WWWIP NSIP HONEYIP WWWHOST < <(python3 -I -c 'import tomllib,sys; c = tomllib.load(open(sys.argv[1], "rb"))
s = c.get("site", {}); dom = s["domain"]; can = s.get("canonical", "www"); wh = f"{can}.{dom}" if can else dom
print(c["uplink"]["host_ip"], c["roles"]["www"]["public_ip"], c["roles"]["ns"]["public_ip"], c["roles"]["honey"]["public_ip"], wh)' "$SCR/tarpit.toml")
grep -q "dnat to 10.110.20.225" "$SCR/r/host/etc/nftables.conf" && ! grep -q "set tarpit_addrs.*$HONEYIP" "$SCR/r/host/etc/nftables.conf" &&
  ok "render: DNAT to the tarpit, honey's $HONEYIP not in tarpit_addrs" || bad "render: the tarpit's nat rules"
if [[ ${1:-} != --no-restore ]]; then
  "${LAB[@]}" restore r15-defcon082 2>&1 | grep -v '%' | tail -n 1 || true
fi
"${LAB[@]}" push > /dev/null
"$ROOT/lab/lab-defcon.sh" > /dev/null
"$ROOT/lab/lab-put.sh" "$SCR/tarpit.toml" /root/tarpit.toml > /dev/null
"$ROOT/lab/lab-put.sh" "$BIN" /usr/local/lib/vanityhost/tarssh-0.7.6-vh.1 0755 > /dev/null
for a in apply confirm; do
  run phases/03-firewall.sh -c /root/tarpit.toml "$a" > "$SCR/fw-$a.log" 2>&1 ||
    { bad "03-firewall $a: $(grep FAIL "$SCR/fw-$a.log" | tail -n 2 | tr '\n' ' ')"; finish "tarpit-lab"; }
done
ok "03-firewall applied and confirmed"

hr "1. VM: install, the rotation, idempotence"
cat > "$SCR/vm1.sh" <<'VM'
#!/usr/bin/env bash
set -uo pipefail
say() { echo "R $*"; }
CFG=/root/tarpit.toml
for ph in 05-incus 06-logmon 07-roles 08-defcon; do
  phases/$ph.sh -c "$CFG" apply < /dev/null > /root/tp-$ph.log 2>&1 || { say bad "$ph: $(grep FAIL /root/tp-$ph.log | tail -n 3 | tr '\n' ' ')"; exit 0; }
done
say ok "05-incus, 06-logmon, 07-roles, 08-defcon applied"
J=/var/lib/vanityhost/tarpit-ports.json
rot=$(python3 -I -c 'import json,sys; print(" ".join(map(str, json.load(open(sys.argv[1]))["rotating_ports"])))' $J 2>/dev/null)
[[ $(wc -w <<<"$rot") -eq 8 ]] && say ok "the rotation ran (07's hook): 8 rotating ports ($rot)" || say bad "no rotation: '$rot'"
set_ports=$(nft list set ip edge_nat tarpit_ports | tr -cs '0-9' ' ')
miss=""; for p in 22 2222 22222 $rot; do [[ " $set_ports " == *" $p "* ]] || miss+="$p "; done
[[ -z $miss ]] && say ok "the firewall's set has the fixed and rotating ports" || say bad "missing from tarpit_ports: $miss"
# addendum 8 §4: tarssh's own SANDBOX line, Landlock fully enforced (the lab kernel has it)
sb=$(incus exec tarpit -- journalctl -u tarpit.service -b --no-pager -o cat 2>/dev/null | grep -m1 'SANDBOX ' || true)
[[ $sb == *" landlock=FullyEnforced "* && $sb == *" seccomp="* && $sb != *"seccomp=off"* ]] && say ok "tarssh: $sb" ||
  say bad "tarssh's sandbox line isn't landlock=FullyEnforced with seccomp on: '${sb:-none}'"
phases/07-roles.sh -c "$CFG" apply > /root/tp-07b.log 2>&1; ch=$(grep -E ' changed ' /root/tp-07b.log | grep -i tarpit || true)
[[ -z $ch ]] && say ok "a second 07-roles: 0 changed for the tarpit" || say bad "second 07-roles: $(head -n 3 <<<"$ch" | tr '\n' ' ')"
phases/03-firewall.sh -c "$CFG" apply > /root/tp-03b.log 2>&1
grep -qE 'done: 0 changed' /root/tp-03b.log && [[ $(nft list set ip edge_nat tarpit_ports | tr -cs '0-9' ' ') == "$set_ports" ]] &&
  say ok "a second 03-firewall: 0 changed, the rotating ports still in the set" || say bad "second 03-firewall: $(grep -E 'changed|FAIL' /root/tp-03b.log | head -n 3 | tr '\n' ' ')"
phases/10-selftest.sh -c "$CFG" apply --report-only > /root/tp-selftest.log 2>&1
nf=$(grep -cE '^10-selftest +FAIL' /root/tp-selftest.log || true)
[[ $nf -eq 0 ]] && say ok "10-selftest --report-only: 0 FAIL (65-roles, passive.sh)" || say bad "10-selftest: $(grep FAIL /root/tp-selftest.log | head -n 3 | tr '\n' ' ')"
echo "ROT $rot"
VM
"$ROOT/lab/lab-put.sh" "$SCR/vm1.sh" /root/tp1.sh > /dev/null
mark
ROT=""
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; "ROT "*) ROT=${l#ROT } ;; *) echo "    $l" ;; esac
done < <(run bash /root/tp1.sh 2>&1)
expect 7 "VM checks (install)"

hr "2./3. crash: trapping and the exceptions"
first_line() { timeout 15 bash -c "exec 3<>/dev/tcp/$1/$2 && head -n 1 <&3" 2>/dev/null | tr -d '\r' | cut -c1-60 || true; }
R1=${ROT%% *}
for t in "$WWWIP 22" "$HOSTIP 2222" "$NSIP ${R1:-0}"; do
  read -r a p <<<"$t"
  l=$(first_line "$a" "$p")
  [[ -n $l && $l != SSH-* ]] && ok "$a:$p trapped: a non-SSH line ('$l')" || bad "$a:$p: '${l:-nothing}' (expected the tarpit)"
done
l=$(first_line "$HOSTIP" 22); [[ $l == SSH-2.0-* ]] && ok "$HOSTIP:22 from the break-glass source: the host's sshd ($l)" || bad "$HOSTIP:22: '${l:-nothing}'"
l=$(first_line "$HONEYIP" 22); [[ $l == SSH-* ]] && ok "$HONEYIP:22: honey's own SSH ($l), not the tarpit" || bad "$HONEYIP:22: '${l:-nothing}' (expected honey)"
timeout 10 openssl s_client -connect "$WWWIP:443" -servername "$WWWHOST" -brief < /dev/null > "$SCR/tls.txt" 2>&1 || true
grep -qiE 'Protocol version|CONNECTION ESTABLISHED' "$SCR/tls.txt" && ok "$WWWIP:443 is still Caddy (TLS)" || bad "$WWWIP:443: $(head -n 2 "$SCR/tls.txt" | tr '\n' ' ')"

hr "4./5. VM: the logs, containment, forgery, the next period"
cat > "$SCR/vm2.sh" <<'VM'
#!/usr/bin/env bash
set -uo pipefail
say() { echo "R $*"; }
CFG=/root/tarpit.toml R1=$1
RD=$(python3 -I -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb"))["logging"]["remote_dir"])' "$CFG")
n=0; for _ in $(seq 20); do n=$(incus exec logmon -- sh -c "grep -c 'CLOSE.*lport=$R1' $RD/tarpit/tarssh.log 2>/dev/null || true"); n=${n:-0}; [[ $n -ge 1 ]] && break; sleep 2; done
[[ $n -ge 1 ]] && say ok "tarssh's CLOSE with lport=$R1 on logmon under tarpit" || say bad "no CLOSE lport=$R1 in $RD/tarpit/tarssh.log"
incus exec tarpit -- timeout 3 bash -c '</dev/tcp/198.51.100.1/4444' 2>/dev/null; sleep 3
incus exec logmon -- sh -c "grep -h 'HONEY-OUT:.*SRC=10.110.20.225 .*DPT=4444' $RD/*/kernel.log 2>/dev/null | tail -n 1" | grep -q . &&
  say ok "the tarpit's egress dropped and logged (HONEY-OUT)" || say bad "no HONEY-OUT for the tarpit's egress"
gw=$(incus network get honeynet ipv4.address | cut -d/ -f1)
incus exec tarpit -- timeout 3 bash -c "echo -n x > /dev/udp/$gw/53" 2>/dev/null; sleep 3
incus exec logmon -- sh -c "grep -h 'HONEY-IN:.*SRC=10.110.20.225 .*DPT=53' $RD/*/kernel.log 2>/dev/null | tail -n 1" | grep -q . &&
  say ok "DNS from the tarpit to the bridge dropped and logged (HONEY-IN)" || say bad "no HONEY-IN for DNS to $gw"
tag=tpforge$RANDOM$RANDOM
incus exec www -- logger -p daemon.info -t tarssh "CLOSE host=203.0.113.9 port=40000 laddr=0.0.0.0 lport=22 time=1.0 bytes=10 reason=$tag"
n=0; for _ in $(seq 20); do n=$(incus exec logmon -- sh -c "grep -c '$tag' $RD/www/tarssh.log 2>/dev/null || true"); n=${n:-0}; [[ $n -ge 1 ]] && break; sleep 1; done
rep=$(incus exec logmon -- sh -c "grep -- '$tag' $RD/www/tarssh.log > /tmp/tpf.log; runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/tpf.log; rm -f /tmp/tpf.log" 2>&1)
[[ $n -ge 1 ]] && grep -qE '^ *2 +log-forgery +1$' <<<"$rep" && say ok "a tarssh line from www: log-forgery (DEFCON 2)" ||
  say bad "forged tarssh from www: n=$n, $(sed -n '/level  rule/,$p' <<<"$rep" | tr '\n' ' ')"
old=$(python3 -I -c 'import json; print(" ".join(map(str, json.load(open("/var/lib/vanityhost/tarpit-ports.json"))["rotating_ports"])))')
TARPIT_DATE=$(date -u -d '+7 days' +%F) /usr/local/sbin/vh-tarpit-rotate > /root/tp-rot.log 2>&1 && grep -q 'changed    firewall' /root/tp-rot.log &&
  say ok "the next period: tarssh restarted, the set refilled ($(grep -c changed /root/tp-rot.log) change(s))" || say bad "rotation: $(tail -n 3 /root/tp-rot.log | tr '\n' ' ')"
new=$(python3 -I -c 'import json; print(" ".join(map(str, json.load(open("/var/lib/vanityhost/tarpit-ports.json"))["rotating_ports"])))')
gone=$(comm -23 <(tr ' ' '\n' <<<"$old" | sort) <(tr ' ' '\n' <<<"$new" | sort) | head -n 1)
echo "NEW ${new%% *} GONE ${gone:-0}"
incus exec logmon -- /usr/local/bin/vh-tarpit-spool "$(date -u +%F)" > /root/tp-spool.log 2>&1
out=$(python3 -I -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb"))["defcon"]["out_dir"])' "$CFG")
incus exec logmon -- sh -c "grep -q 'CLOSE' $out/tarpit-$(date -u +%F).log && stat -c '%a %U %G' $out/tarpit-$(date -u +%F).log" | grep -qE '^640 defcon ' &&
  say ok "vh-tarpit-spool: today's CLOSE lines in the spool (0640 defcon)" || say bad "vh-tarpit-spool: $(cat /root/tp-spool.log)"
VM
"$ROOT/lab/lab-put.sh" "$SCR/vm2.sh" /root/tp2.sh > /dev/null
mark
NEWP=0 GONEP=0
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; "NEW "*) read -r _ NEWP _ GONEP <<<"$l" ;; *) echo "    $l" ;; esac
done < <(run bash /root/tp2.sh "${R1:-0}" 2>&1)
expect 6 "VM checks (logs, containment, rotation)"
l=$(first_line "$NSIP" "$NEWP"); [[ -n $l && $l != SSH-* ]] && ok "the new period's port $NEWP traps" || bad "new port $NEWP: '${l:-nothing}'"
if [[ $GONEP != 0 ]]; then
  l=$(first_line "$NSIP" "$GONEP"); [[ -z $l ]] && ok "the dropped port $GONEP doesn't trap any more" || bad "dropped port $GONEP still answers: '$l'"
else bad "no rotating port left the set between the two periods"; fi
finish "tarpit-lab"
