#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-backnet-snat.sh: [backnet].nat = false (Decision #1, third list item 4, 2026-12-10).
# The backnet bridge has no Incus NAT; www, ns, znc, logmon and the DHCP pool reach the internet
# through one SNAT rule per address, to the host's uplink address, on the uplink only.
#
# crash: lab/lab.toml with nat = false (lab/lab.override.toml) passes config.py check; the render
#   has no broad backnet accept and an snat rule naming exactly those sources.
# VM (from snapshot r15-defcon082, installed with nat = true): 03-firewall (apply + confirm, from
#   crash), 05-incus, then:
#   - the bridge: ipv4.nat=false, its DHCP pool set; Incus's own masquerade for it gone
#   - 12-updates' path for every role: vh-ct-update runs with no FAILED line (www, ns, znc, logmon
#     upgrade; canary and honey counted from the host); 07-roles refresh-canary installs from a
#     dynamic (pool) address; honey's venv is reinstalled from the pool (six removed first)
#   - each egress container reaches deb.debian.org, and its packets leave the uplink translated
#     to the host's address (observer counters after srcnat: translated > 0, untranslated = 0)
#   - logs from every container reach logmon under its own name (not the host's, not unknown)
#   - nothing from the backnet toward the tunnel, the honeynet or the host is translated
#     (`ct original ip saddr <backnet> ip saddr != <backnet> oifname != <uplink>` = 0, with
#     probes from www to a tunnel peer and to honey sent while counting)
#   - 10-selftest --report-only: no FAIL
# The VM is left with nat = false: restore a snapshot before other tests.
# usage: lab/test-backnet-snat.sh [--no-restore]
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
SCR=$(mktemp -d)
trap 'rm -rf -- "$SCR"' EXIT

hr "1. crash: the config and its render"
[[ $(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["backnet"].get("nat", True))' lab/lab.toml) == False ]] ||
  { bad "lab/lab.toml has [backnet].nat = true: regenerate it (python3 -I lab/mkconfig.py)"; finish "test-backnet-snat"; }
ok "lab/lab.toml: [backnet].nat = false"
r=$(python3 -I lib/config.py check lab/lab.toml 2>&1 | grep -E '^FAIL' || true)
[[ -z $r ]] && ok "config.py check: no FAIL" || bad "config.py check: $r"
python3 -I lib/render.py lab/lab.toml "$SCR/r" > /dev/null || { bad "render failed"; finish "test-backnet-snat"; }
nft=$SCR/r/host/etc/nftables.conf
BB=$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["backnet"]["bridge"])' lab/lab.toml)
grep -qE "iifname \"$BB\" oifname \\\$PUBIF meta nfproto ipv4 accept" "$nft" && bad "render: the broad backnet -> uplink accept is still there" ||
  ok "render: no broad backnet -> uplink accept"
s=$(grep -E "iifname \"$BB\" oifname \\\$PUBIF ip saddr .* snat to " "$nft" || true)
# shellcheck disable=SC2016  # literal nft variables
[[ $s == *'$WWW, $NS, $ZNC, $LOGMON, '*-*' }'* ]] && ok "render: one snat rule, sources www ns znc logmon and the DHCP pool" ||
  bad "render: snat rule '$s'"

if [[ ${1:-} != --no-restore ]]; then
  hr "restore r15-defcon082"
  "${LAB[@]}" restore r15-defcon082 2>&1 | grep -v '%' || true
fi
"${LAB[@]}" push > /dev/null
"$HERE/lab-defcon.sh" > /dev/null   # the pinned defcon: 08-defcon below installs it (50-defcon's checks)
for a in apply confirm; do
  run phases/03-firewall.sh -c lab/lab.toml "$a" > "$SCR/fw-$a.log" 2>&1 ||
    { bad "03-firewall $a: $(grep FAIL "$SCR/fw-$a.log" | tail -n 2 | tr '\n' ' ')"; finish "test-backnet-snat"; }
done
ok "03-firewall applied and confirmed with nat = false"

hr "2. VM: 05-incus, the update path, the counters"
cat > "$SCR/vm.sh" <<'VM'
#!/usr/bin/env bash
# runs as root in the lab VM, in ~/vanityhost: prints "R ok|bad MESSAGE" lines
set -uo pipefail
say() { echo "R $*"; }
CFG=lab/lab.toml
q() { python3 -I -c 'import sys, tomllib; c = tomllib.load(open(sys.argv[1], "rb"))
for k in sys.argv[2:]:
    v = c
    for p in k.split("."): v = v.get(p, "") if isinstance(v, dict) else ""
    print(v if v != "" else "-")' "$CFG" "$@"; }
read -r BB BCIDR HOSTIP PUBIF HCIDR WGIF RD < <(q backnet.bridge backnet.cidr uplink.host_ip uplink.interface \
  honeynet.cidr wireguard.interface logging.remote_dir | tr '\n' ' ')
eval "$(python3 -I -B lib/config.py env "$CFG" | grep -E '^VH_(CT_[A-Z]+|ROLES_[A-Z]+_BACKNET_IP|ROLES_NS_PUBLIC_IP|ROLES_HONEY_HONEYNET_IP|BACKNET_DHCP_RANGE|PEER_NAMES|WIREGUARD_PEERS[A-Z_]*)=')"
EG=("$VH_CT_WWW" "$VH_CT_NS" "$VH_CT_ZNC" "$VH_CT_LOGMON")
declare -A IPOF=([$VH_CT_WWW]=$VH_ROLES_WWW_BACKNET_IP [$VH_CT_NS]=$VH_ROLES_NS_BACKNET_IP
                 [$VH_CT_ZNC]=$VH_ROLES_ZNC_BACKNET_IP [$VH_CT_LOGMON]=$VH_ROLES_LOGMON_BACKNET_IP)
# the translated source: the host's address; ns's own public address when it has one (edge_nat's
# NOTIFY rule takes all of ns's traffic to the uplink, before the backnet's snat; as production)
declare -A XTO=([$VH_CT_WWW]=$HOSTIP [$VH_CT_NS]=${VH_ROLES_NS_PUBLIC_IP:-$HOSTIP} [$VH_CT_ZNC]=$HOSTIP [$VH_CT_LOGMON]=$HOSTIP)

if ! phases/05-incus.sh -c "$CFG" apply > /root/snat-05.log 2>&1; then
  say bad "05-incus: $(grep FAIL /root/snat-05.log | tail -n 2 | tr '\n' ' ')"; exit 0
fi
phases/08-defcon.sh -c "$CFG" apply > /root/snat-08.log 2>&1 ||
  say bad "08-defcon: $(grep FAIL /root/snat-08.log | tail -n 2 | tr '\n' ' ')"
v="$(incus network get "$BB" ipv4.nat)|$(incus network get "$BB" ipv4.dhcp.ranges)"
[[ $v == "false|$VH_BACKNET_DHCP_RANGE" ]] && say ok "bridge $BB: ipv4.nat=false, DHCP pool $VH_BACKNET_DHCP_RANGE" || say bad "bridge $BB: $v"
# Incus's bridge-wide NAT is a masquerade from the bridge's subnet; its network forwards keep
# hairpin rules (ip saddr X ip daddr X: a container reaching its own forwarded address), which
# aren't the bridge's NAT and stay (round 11 counted those 11 as a failure)
all=$(nft list table inet incus 2>/dev/null | grep masquerade || true)
hp=$(grep -cE 'ip saddr ([0-9.]+) ip daddr \1 ' <<<"$all" || true)
m=$(grep -vE 'ip saddr ([0-9.]+) ip daddr \1 ' <<<"$all" | grep -c masquerade || true)
[[ -n $(nft list table inet incus 2>/dev/null) && $m -eq 0 ]] &&
  say ok "Incus's masquerade for the backnet is gone ($hp hairpin rule(s) for its forwards remain)" ||
  say bad "Incus still masquerades ($m non-hairpin rule(s)): $(grep -vE 'ip saddr ([0-9.]+) ip daddr \1 ' <<<"$all" | head -n 2 | tr -s ' ' | tr '\n' ';')"
s=$(nft list chain ip edge_nat postrouting | grep -c "snat to $HOSTIP" || true)
[[ $s -ge 1 ]] && say ok "edge_nat: snat to the host's uplink address loaded" || say bad "edge_nat: no snat to $HOSTIP"

# observers after srcnat (a filter chain, priority 500: every packet, with its translated source): per egress container translated / untranslated on the
# uplink; anything from the backnet translated on any other interface (original direction only:
# the replies to the containers' own connections leave by the bridge with a foreign source)
obs="table ip vhobs {
  chain post {
    type filter hook postrouting priority 500; policy accept;"   # filter, not nat: a nat chain sees no packet after edge_nat's snat
for c in "${EG[@]}"; do
  obs+="
    ct original ip saddr ${IPOF[$c]} ip saddr ${XTO[$c]} oifname \"$PUBIF\" counter comment \"xlat-$c\"
    ip saddr ${IPOF[$c]} oifname \"$PUBIF\" counter comment \"raw-$c\""
done
obs+="
    ct direction original ct original ip saddr $BCIDR ip saddr != $BCIDR oifname != \"$PUBIF\" counter comment \"elsewhere\"
  }
}"
nft delete table ip vhobs 2>/dev/null || true
nft -f - <<<"$obs" || { say bad "couldn't load the observer table"; exit 0; }
trap 'nft delete table ip vhobs 2>/dev/null' EXIT
cnt() { nft list chain ip vhobs post | grep -F "comment \"$1\"" | grep -oE 'packets [0-9]+' | awk '{print $2}' | head -n 1; }

# the update path, every role
t0=$(date +%s)
/usr/local/sbin/vh-ct-update > /root/snat-upd.log 2>&1; rc=$?
lines=$(journalctl -t vh-updates --since "@$t0" --no-pager -o cat 2>/dev/null)
f=$(grep -E '(^| )FAILED ' <<<"$lines" || true)
roles=$(grep -oE 'role=[a-z0-9-]+' <<<"$lines" | sort -u | tr '\n' ' ')
[[ $rc -eq 0 && -z $f && -n $roles ]] && say ok "vh-ct-update: no FAILED ($roles)" ||
  say bad "vh-ct-update rc=$rc: ${f:-no lines} ($roles)"
for r in www ns znc logmon; do
  grep -qE "role=$r( |$)" <<<"$lines" && say ok "update path: $r ran" || say bad "update path: no line for $r"
done
phases/07-roles.sh -c "$CFG" refresh-canary > /root/snat-canary.log 2>&1 &&
  say ok "canary: refresh-canary installed from the DHCP pool ($(grep -cE ' (changed|unchanged) ' /root/snat-canary.log) step(s))" ||
  say bad "canary: refresh-canary: $(grep FAIL /root/snat-canary.log | tail -n 2 | tr '\n' ' ')"
if incus info "$VH_CT_HONEY" >/dev/null 2>&1; then
  incus exec "$VH_CT_HONEY" -- /opt/opencanary/bin/pip uninstall -y -q six >/dev/null 2>&1
  phases/07-roles.sh -c "$CFG" apply > /root/snat-honey.log 2>&1 && grep -q "honey: pip freeze = " /root/snat-honey.log &&
    say ok "honey: venv reinstalled from the DHCP pool" ||
    say bad "honey: reinstall: $(grep -E 'FAIL|honey' /root/snat-honey.log | tail -n 3 | tr '\n' ' ')"
fi

# each egress container to the internet, translated
for c in "${EG[@]}"; do
  incus exec "$c" -- timeout 15 bash -c 'exec 3<>/dev/tcp/deb.debian.org/80; printf "HEAD / HTTP/1.0\r\nHost: deb.debian.org\r\n\r\n" >&3; head -n 1 <&3' \
    > /root/snat-$c.txt 2>&1
  x=$(cnt "xlat-$c") r=$(cnt "raw-$c")
  grep -q '^HTTP/' /root/snat-$c.txt && [[ ${x:-0} -gt 0 && ${r:-1} -eq 0 ]] &&
    say ok "$c -> deb.debian.org: answered; on the uplink $x packet(s) translated to ${XTO[$c]}, 0 untranslated" ||
    say bad "$c -> internet: '$(head -n 1 /root/snat-$c.txt | tr -d '\r')', translated ${x:-?}, untranslated ${r:-?}"
done

# never translated toward the tunnel, the honeynet or the host
peer=$(wg show "$WGIF" allowed-ips 2>/dev/null | awk '{print $2}' | head -n 1); peer=${peer%/*}
[[ -n $peer ]] && incus exec "$VH_CT_WWW" -- timeout 4 bash -c "exec 3<>/dev/tcp/$peer/22" >/dev/null 2>&1
incus info "$VH_CT_HONEY" >/dev/null 2>&1 && incus exec "$VH_CT_WWW" -- timeout 4 bash -c "exec 3<>/dev/tcp/$VH_ROLES_HONEY_HONEYNET_IP/21" >/dev/null 2>&1
incus exec "$VH_CT_WWW" -- timeout 4 bash -c "exec 3<>/dev/tcp/$(q backnet.host_ip)/22" >/dev/null 2>&1
e=$(cnt elsewhere)
[[ -n $peer && ${e:-1} -eq 0 ]] && say ok "nothing from the backnet translated off the uplink (probes to tunnel peer $peer, honey and the host: counter 0)" ||
  say bad "translated off the uplink: ${e:-?} packet(s) (peer ${peer:-none found})"

# logs under their own names
tag="vhsnat$RANDOM$RANDOM" n=0
for c in "${EG[@]}" "$VH_CT_CANARY"; do incus exec "$c" -- logger -p local6.info -t snattest "$tag $c" && n=$((n + 1)); done
sleep 5
miss=""
for c in "${EG[@]}" "$VH_CT_CANARY"; do
  incus exec "$VH_CT_LOGMON" -- grep -qs "$tag $c" "$RD/$c/snattest.log" || miss+=" $c"
done
wrong=$(incus exec "$VH_CT_LOGMON" -- sh -c "grep -ls '$tag' $RD/*/snattest.log" | grep -vE "/($(IFS='|'; echo "${EG[*]}|$VH_CT_CANARY"))/" || true)
[[ $n -eq 5 && -z $miss && -z $wrong ]] && say ok "logs from ${EG[*]} $VH_CT_CANARY reached logmon under their own names" ||
  say bad "logs: missing:${miss:- none}; under another name: ${wrong:-none}"
incus exec "$VH_CT_LOGMON" -- sh -c "rm -f $RD/*/snattest.log"

phases/10-selftest.sh -c "$CFG" apply --report-only > /root/snat-st.log 2>&1
st=$(grep -E 'passed, [0-9]+ failed' /root/snat-st.log | tail -n 1)
[[ $st == *", 0 failed"* ]] && say ok "10-selftest: $st" || say bad "10-selftest: ${st:-no summary}: $(grep FAIL /root/snat-st.log | head -n 3 | tr '\n' ' ')"
VM
"$HERE/lab-put.sh" "$SCR/vm.sh" /root/snat-vm.sh > /dev/null
out=$(run bash /root/snat-vm.sh 2>&1) || true
n=0
while IFS= read -r l; do
  case $l in
    "R ok "*) ok "${l#R ok }"; n=$((n + 1)) ;;
    "R bad "*) bad "${l#R bad }"; n=$((n + 1)) ;;
  esac
done <<<"$out"
# bridge, masquerade, snat, vh-ct-update, 4 roles, canary, honey, 4 egress, elsewhere, logs, selftest
[[ $n -eq 17 ]] && ok "VM checks: $n ran" || bad "VM checks: $n ran, expected 17: $(tail -n 5 <<<"$out" | tr '\n' ' ')"
finish "test-backnet-snat"
