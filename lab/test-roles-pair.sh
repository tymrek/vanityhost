#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-roles-pair.sh: a two-container role built end to end in the lab by the framework itself
# (lib/mroles.py, render, 05-incus, 07-roles), from lab/fixtures/roles/vcpair: the shape of
# docs/design/ircbot.md without its programs (docs/design/role-framework-changes.md).
#
#   vcpair        backnet + the private bridge vhppair; egress "restricted": only vcpair-fetch:9100
#   vcpair-fetch  vhppair only; egress "internet" (the host's per-address SNAT); listens on 9100;
#                 a system account and a secret
#   vcpair-spare  vhppair only; egress "none"; listens on nothing (systemd-resolved masked)
#
# crash: the fixture validates; a config (lab.toml + the role, an apt proxy, a secret) passes
#   `config.py check` (config.roles-manifest PASS).
# VM (from snapshot r15-defcon082): an allowlisting apt proxy on the host's backnet address stands
#   in for [updates].apt_proxy; then 03-firewall (apply + confirm, from crash), 05-incus, 06-logmon,
#   07-roles and 08-defcon with that config, and:
#   - the bridge: no NAT, no IPv6, stop-dns-rebind
#   - the containers at their addresses; vcpair one default route (eth0); the unit and secret
#   - pairs (bridge table): vcpair -> fetch:9100 works; spare -> fetch:9100 dropped and logged
#   - item 0: fetch reaches an internet server (deb.debian.org over http: its response) and its
#     packets leave the uplink translated to the host's address (nft counters after srcnat:
#     `ct original ip saddr <fetch> ip saddr <host> oifname <uplink>` > 0, untranslated = 0);
#     no ICMP/TCP from the internet side needed
#   - a log line from fetch (and from spare) reaches logmon under its own name (srchost maps the
#     container's private address; translated it would be the host's or "unknown")
#   - spare: no route out (dropped, BOT-OUT logged with its address), never translated (no NAT
#     rule names it, counters 0); vcpair: its routed egress dropped (BOT-OUT)
#   - 10-selftest --report-only: no FAIL at all; 65-roles checks each container by name, the
#     database-port check counts every running container
#     (vcpair-spare included: no listener at all is a pass, addendum 2 B1)
#   - defcon >= 0.8.1: vcpair-fetch logging as named and opencanary raises no trusted rule
#     (replayed through the live defcon: only log-forgery, DEFCON 2), and 50-defcon FAILs on
#     the files until they're removed
#   - a second 07-roles apply changes nothing in the three containers
# The VM is left with the role installed: restore a snapshot before other tests.
# usage: lab/test-roles-pair.sh [--no-restore]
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

hr "1. crash: the fixture and its config"
mkdir -p "$SCR/repo"
cp -r lib docs templates roles tools "$SCR/repo/"
mkdir -p "$SCR/repo/lab" && cp lab/lab.toml "$SCR/repo/lab/" && cp "$0" "$SCR/repo/lab/"
cp -r lab/fixtures/roles/vcpair "$SCR/repo/roles/"
python3 -I - lab/lab.toml "$SCR/repo/lab/pair.toml" <<'PY'
import re, sys, tomllib
src, dst = sys.argv[1:]
text = open(src, encoding="utf-8").read()
c = tomllib.loads(text)
hip = c["backnet"]["host_ip"]
if "secrets" in c:
    text = re.sub(r"(?m)^\[secrets\][^\n]*\n", lambda m: m[0] + 'vcpair_token = "/root/vcpair-token"\n', text, count=1)
else:
    text += '\n[secrets]\nvcpair_token = "/root/vcpair-token"\n'
if "updates" in c:
    text = re.sub(r"(?m)^\[updates\][^\n]*\n", lambda m: m[0] + f'apt_proxy = "http://{hip}:3142"\n', text, count=1)
else:
    text += f'\n[updates]\napt_proxy = "http://{hip}:3142"\n'
text += '''
[roles.vcpair]                      # lab/fixtures/roles/vcpair (lab/test-roles-pair.sh)
enabled         = true
backnet_ip      = "10.110.10.240"
private_ip      = "10.110.30.10"
fetch_ip        = "10.110.30.11"
spare_ip        = "10.110.30.12"
private_cidr    = "10.110.30.0/24"
private_host_ip = "10.110.30.1"
'''
tomllib.loads(text)
open(dst, "w", encoding="utf-8").write(text)
PY
r=$(python3 -I "$SCR/repo/lib/roles.py" check vcpair 2>&1) && ok "fixture: $r" || bad "fixture: $r"
r=$( (cd "$SCR/repo" && python3 -I lib/config.py check lab/pair.toml) 2>&1 | grep -E 'roles-manifest' || true)
[[ $r == PASS* ]] && ok "config check: ${r//$'\t'/ }" || bad "config check: ${r:-no config.roles-manifest row}"
tar -C "$SCR/repo" -czf "$SCR/pair.tgz" roles/vcpair lab/pair.toml

if [[ ${1:-} != --no-restore ]]; then
  hr "restore r15-defcon082"
  "${LAB[@]}" restore r15-defcon082 2>&1 | grep -v '%' || true
fi
"${LAB[@]}" push > /dev/null
"$HERE/lab-put.sh" "$SCR/pair.tgz" /root/vcpair.tgz > /dev/null
run tar -xzf /root/vcpair.tgz -C . || bad "can't unpack the fixture in the VM"
# 03-firewall's confirm must come over a new SSH connection (its lock-out guard): two runs
for a in apply confirm; do
  run phases/03-firewall.sh -c lab/pair.toml "$a" > "$SCR/fw-$a.log" 2>&1 ||
    { bad "03-firewall $a: $(grep FAIL "$SCR/fw-$a.log" | tail -n 2 | tr '\n' ' ')"; finish "test-roles-pair"; }
done

hr "2. VM: install with the framework, then look"
cat > "$SCR/vm.sh" <<'VM'
#!/usr/bin/env bash
# runs as root in the lab VM, in ~/vanityhost: prints "R ok|bad MESSAGE" lines
set -uo pipefail
say() { echo "R $*"; }
CFG=lab/pair.toml
q() { python3 -I -c 'import sys, tomllib; c = tomllib.load(open(sys.argv[1], "rb"))
for k in sys.argv[2:]:
    v = c
    for p in k.split("."): v = v[p]
    print(v)' "$CFG" "$@"; }
read -r BHOST HOSTIP PUBIF < <(q backnet.host_ip uplink.host_ip uplink.interface | tr '\n' ' ')
LM=$(q roles.logmon.name 2>/dev/null || echo logmon)
CAN=$(q roles.canary.name 2>/dev/null || echo canary)
HON=$(q roles.honey.name 2>/dev/null || echo honey)
RD=$(q logging.remote_dir)
FETCH=10.110.30.11 SPARE=10.110.30.12 MAIN=10.110.10.240 MAIN1=10.110.30.10 BR=vhppair
for ct in vcpair vcpair-fetch vcpair-spare; do incus info "$ct" >/dev/null 2>&1 && { say bad "$ct exists before the test: restore a snapshot"; exit 0; }; done
head -c 32 /dev/urandom | base64 > /root/vcpair-token; chmod 600 /root/vcpair-token

# the apt proxy ([updates].apt_proxy): Debian's two hosts only
cat > /root/vcproxy.py <<'PY'
import http.server, socketserver, sys, urllib.request, urllib.parse
ALLOW = {"deb.debian.org", "security.debian.org"}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.scheme != "http" or u.hostname not in ALLOW:
            print("REFUSED", self.client_address[0], self.path, flush=True)
            self.send_error(403); return
        print("PROXY", self.client_address[0], u.hostname, flush=True)
        try:
            with urllib.request.urlopen(self.path, timeout=60) as r:
                body = r.read()
                self.send_response(r.status)
                for k in ("Content-Type", "Last-Modified", "ETag"):
                    if r.headers.get(k):
                        self.send_header(k, r.headers[k])
        except urllib.error.HTTPError as e:
            print("UPSTREAM", e.code, self.path, flush=True)
            self.send_error(e.code); return
        except OSError as e:
            print("UPSTREAM-ERR", type(e).__name__, e, self.path, flush=True)
            self.send_error(502); return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_HEAD = do_GET
    def log_message(self, *a):
        pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
S((sys.argv[1], 3142), H).serve_forever()
PY
python3 -I /root/vcproxy.py "$BHOST" > /root/vcproxy.log 2>&1 &
PP=$!
trap 'kill $PP 2>/dev/null; nft delete table ip vcobs 2>/dev/null' EXIT

while read -r ph act; do
  if ! "phases/$ph.sh" -c "$CFG" "$act" < /dev/null > "/root/vcpair-$ph-$act.log" 2>&1; then
    say bad "phases/$ph.sh $act failed: $(grep -E 'FAIL' "/root/vcpair-$ph-$act.log" | tail -n 3 | tr '\n' ' ') proxy: $(grep -cE '^PROXY ' /root/vcproxy.log) request(s), by source: $(awk '$1 == "PROXY" {print $2}' /root/vcproxy.log | sort | uniq -c | tr '\n' ' ')$(grep -E '^(UPSTREAM|REFUSED)' /root/vcproxy.log | tail -n 3 | tr '\n' ' ')"
    tail -n 15 "/root/vcpair-$ph-$act.log" | sed 's/^/    /'
    exit 0
  fi
done <<'PH'
05-incus apply
06-logmon apply
07-roles apply
08-defcon apply
PH
[[ -s /root/vcpair-07-roles-apply.log ]] || { say bad "07-roles didn't run"; exit 0; }
say ok "03-firewall (from crash), 05-incus, 06-logmon, 07-roles, 08-defcon applied with the vcpair role ($(grep -c ' changed ' /root/vcpair-07-roles-apply.log) changes in 07)"

# ---- the bridge
v="$(incus network get $BR ipv4.nat)|$(incus network get $BR ipv6.address)|$(incus network get $BR ipv4.address)|$(incus network get $BR raw.dnsmasq)"
[[ $v == "false|none|10.110.30.1/24|stop-dns-rebind" ]] && say ok "bridge $BR: ipv4.nat=false, no IPv6, 10.110.30.1/24, stop-dns-rebind" || say bad "bridge $BR: $v"

# ---- the containers
a=$(incus exec vcpair -- ip -4 -o addr show | awk '{print $2, $4}' | tr '\n' ' ')
d=$(incus exec vcpair -- ip -4 route show default | grep -c . || true)
dv=$(incus exec vcpair -- ip -4 route show default | awk '{print $3, $5}')
f=$(incus exec vcpair-fetch -- ip -4 -o addr show dev eth0 | awk '{print $4}')
s=$(incus exec vcpair-spare -- ip -4 -o addr show dev eth0 | awk '{print $4}')
[[ $a == *"eth0 $MAIN/24"* && $a == *"eth1 $MAIN1/24"* && $d == 1 && $dv == "$BHOST eth0" && $f == "$FETCH/24" && $s == "$SPARE/24" ]] &&
  say ok "vcpair eth0 $MAIN + eth1 $MAIN1, one default route (via $BHOST on eth0); fetch $FETCH, spare $SPARE" ||
  say bad "addresses: vcpair '$a' default x$d '$dv'; fetch '$f'; spare '$s'"
u=$(incus exec vcpair-fetch -- systemctl is-active vcpair-ipc.service 2>&1)
t=$(incus exec vcpair-fetch -- stat -c '%a %U %G' /etc/vcfetch/token 2>&1)
ts=$(incus exec vcpair-fetch -- sha256sum /etc/vcfetch/token 2>/dev/null | cut -d' ' -f1)
[[ $u == active && $t == "600 vcfetch vcfetch" && $ts == "$(sha256sum < /root/vcpair-token | cut -d' ' -f1)" ]] &&
  say ok "vcpair-fetch: vcpair-ipc.service active; the secret 0600 vcfetch:vcfetch, identical to the host's (not printed)" ||
  say bad "vcpair-fetch: unit $u; secret '$t' (same bytes: $([[ $ts == "$(sha256sum < /root/vcpair-token | cut -d' ' -f1)" ]] && echo yes || echo no))"
l=$(incus exec vcpair-spare -- sh -c 'ss -Hltn && echo END' 2>&1)
[[ $l == END ]] && say ok "vcpair-spare listens on no TCP socket at all (the B1 lab case)" || say bad "vcpair-spare: ss -Hltn: $l"

# ---- pairs on the private bridge (bridge isolate)
t0=$(date +%s)
c1=$(incus exec vcpair -- curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$FETCH:9100/" 2>&1)
c2=$(incus exec vcpair-spare -- curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$FETCH:9100/" 2>&1 || true)
sleep 2
lg=$(journalctl -k --since "@$t0" --no-pager -o cat | grep -c "BOT-OUT: .*SRC=$SPARE DST=$FETCH .*DPT=9100" || true)
[[ $c1 == 200 && $c2 == 000 && $lg -ge 1 ]] &&
  say ok "pair: vcpair -> fetch:9100 HTTP 200; spare -> fetch:9100 dropped on the bridge and logged ($lg BOT-OUT)" ||
  say bad "pair: vcpair -> fetch:9100 '$c1', spare -> fetch:9100 '$c2', BOT-OUT lines $lg"

# ---- item 0: fetch to the internet, translated to the host's address on the uplink only
nft -f - <<NFT || say bad "couldn't load the observer table"
table ip vcobs {
  chain post {
    type filter hook postrouting priority 500; policy accept;
    ct original ip saddr $FETCH ip saddr $HOSTIP oifname "$PUBIF" counter
    ip saddr $FETCH oifname "$PUBIF" counter
    ct original ip saddr $SPARE oifname "$PUBIF" counter
    ip saddr $MAIN oifname "$PUBIF" counter
  }
}
NFT
cnt() { nft list chain ip vcobs post | grep -E "$1" | grep -oE 'packets [0-9]+' | awk '{print $2}' | head -1; }
code=$(incus exec vcpair-fetch -- curl -s -m 20 -o /dev/null -w '%{http_code}' http://deb.debian.org/debian/dists/trixie/Release 2>&1)
x=$(cnt "ct original ip saddr $FETCH ip saddr $HOSTIP"); y=$(cnt "^\s*ip saddr $FETCH oifname")
[[ $code == 200 && ${x:-0} -gt 0 && ${y:-1} -eq 0 ]] &&
  say ok "fetch -> deb.debian.org: HTTP 200; $x packet(s) left $PUBIF from $HOSTIP (the host), 0 from $FETCH" ||
  say bad "fetch -> internet: HTTP '$code', translated packets ${x:-?}, untranslated ${y:-?}"
r=$(nft list table ip edge_nat | grep -E 'snat|masquerade' | grep -E "$FETCH|$SPARE|$MAIN|10\.110\.30\." || true)
[[ $(grep -c . <<<"$r") -eq 1 && $r == *"iifname \"$BR\" ip saddr $FETCH oifname \"$PUBIF\" snat to $HOSTIP"* ]] &&
  say ok "edge_nat: one rule for the role, fetch's own address, out of $PUBIF only" ||
  say bad "edge_nat rules for the role: ${r:-none}"

# ---- logs reach logmon under each container's own name (no translation on the way)
for c in vcpair-fetch vcpair-spare; do
  tag="vcpairlog-$c-$RANDOM$RANDOM"
  incus exec "$c" -- logger -t vcpair-ipc -p daemon.info "$tag"
  where=""
  for _ in $(seq 20); do
    where=$(incus exec "$LM" -- grep -rl -- "$tag" "$RD" 2>/dev/null | tr '\n' ' ')
    [[ -n $where ]] && break; sleep 1
  done
  [[ $where == "$RD/$c/vcpair-ipc.log " ]] && say ok "$c: its log line is on logmon in $RD/$c/ (named by its own address)" ||
    say bad "$c: log line on logmon at '${where:-nowhere}' (expected $RD/$c/vcpair-ipc.log)"
done

# ---- no egress: spare and vcpair
t0=$(date +%s)
incus exec vcpair-spare -- curl -s -m 5 -o /dev/null http://203.0.113.9/ 2>/dev/null; rs=$?
incus exec vcpair -- curl -s -m 5 -o /dev/null http://203.0.113.9/ 2>/dev/null; rm_=$?
sleep 2
ls_=$(journalctl -k --since "@$t0" --no-pager -o cat | grep -c "BOT-OUT: .*SRC=$SPARE DST=203.0.113.9" || true)
lm_=$(journalctl -k --since "@$t0" --no-pager -o cat | grep -c "BOT-OUT: .*SRC=$MAIN DST=203.0.113.9" || true)
z=$(cnt "ct original ip saddr $SPARE"); w=$(cnt "^\s*ip saddr $MAIN oifname")
[[ $rs -ne 0 && $ls_ -ge 1 && ${z:-1} -eq 0 ]] &&
  say ok "spare: no route out (curl rc=$rs), BOT-OUT logged with $SPARE, nothing of it left $PUBIF, no NAT rule names it" ||
  say bad "spare: curl rc=$rs, BOT-OUT $ls_, packets out ${z:-?}"
[[ $rm_ -ne 0 && $lm_ -ge 1 && ${w:-1} -eq 0 ]] &&
  say ok "vcpair (restricted): routed egress dropped (curl rc=$rm_), BOT-OUT logged with $MAIN, nothing left $PUBIF" ||
  say bad "vcpair: curl rc=$rm_, BOT-OUT $lm_, packets out ${w:-?}"

# ---- 10-selftest (the whole passive set) with the role installed
phases/10-selftest.sh -c "$CFG" apply --report-only > /root/vcpair-selftest.log 2>&1
r65=$(grep -E '65-roles' /root/vcpair-selftest.log || true)
nf=$(grep -cE '^10-selftest +FAIL' /root/vcpair-selftest.log || true)
for ct in vcpair vcpair-fetch vcpair-spare; do
  grep -qE "PASS +65-roles: $ct: " /root/vcpair-selftest.log || r65+=" FAIL(no 65-roles check named $ct)"
done
db=$(grep -E 'no database port beyond loopback in [0-9]+ running container' /root/vcpair-selftest.log | grep -oE 'in [0-9]+' | awk '{print $2}')
nct=$(incus list -c ns -f csv | awk -F, -v a="$CAN" -v b="$HON" '$2 == "RUNNING" && $1 != a && $1 != b' | grep -c . || true)
if [[ -n $r65 && $r65 != *FAIL* && $nf -eq 0 && -n $db && $db -eq $nct ]]; then
  say ok "10-selftest: no FAIL at all; 65-roles checked vcpair, vcpair-fetch and vcpair-spare by name; the database-port check covered $db running container(s)"
else
  say bad "10-selftest 65-roles: db-check count '${db:-none}' (expected $nct); $(grep -E 'FAIL' /root/vcpair-selftest.log | head -n 4 | tr '\n' ' ')"
fi

# ---- defcon 0.8.1: a role container logging as named and opencanary raises no trusted rule
tag="vcpairforge$RANDOM$RANDOM"; fip=10.110.30.11
incus exec vcpair-fetch -- logger -p local6.info -t named "client @0x1 $fip#4000 ($tag.example): zone transfer '$tag.example/AXFR/IN' denied"
incus exec vcpair-fetch -- logger -p local6.info -t opencanary "{\"dst_port\":21,\"logtype\":2000,\"src_host\":\"$fip\",\"logdata\":{\"USERNAME\":\"$tag\"}}"
n=0
for _ in $(seq 20); do
  n=$(incus exec "$LM" -- sh -c "cat $RD/vcpair-fetch/named.log $RD/vcpair-fetch/opencanary.log 2>/dev/null | grep -c -- '$tag'") || n=0
  [[ $n -ge 2 ]] && break; sleep 1
done
rep=$(incus exec "$LM" -- sh -c "cat $RD/vcpair-fetch/named.log $RD/vcpair-fetch/opencanary.log | grep -- '$tag' > /tmp/vcf.log; runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/vcf.log; rm -f /tmp/vcf.log" 2>&1)
if [[ $n -lt 2 ]]; then say bad "vcpair-fetch's forged named/opencanary lines never reached logmon under vcpair-fetch ($n of 2)"
elif grep -qE 'dns-axfr-denied|honey-internal|honeypot-login' <<<"$rep" || ! grep -qE '^ *2 +log-forgery +2$' <<<"$rep"; then
  say bad "vcpair-fetch's forged named/opencanary lines: $(sed -n '/level  rule/,$p' <<<"$rep" | tr '\n' ' ')"
else say ok "vcpair-fetch logging as named and opencanary: on logmon under its own name; no dns-axfr-denied, no honey-internal, 2x log-forgery (defcon 0.8.2)"; fi
# the self-test sees the files too (50-defcon: a trusted name from the wrong sender)
phases/10-selftest.sh -c "$CFG" apply --report-only > /root/vcpair-selftest2.log 2>&1
f50=$(grep -E 'FAIL .*trusted program names from the wrong sender' /root/vcpair-selftest2.log || true)
[[ $f50 == *vcpair-fetch:named* && $f50 == *vcpair-fetch:opencanary* ]] &&
  say ok "50-defcon FAILs on them: ${f50##*sender }" ||
  say bad "50-defcon didn't flag vcpair-fetch's named/opencanary files: ${f50:-$(grep -E '50-defcon|source binding' /root/vcpair-selftest2.log | head -n 3 | tr '\n' ' ')}"
incus exec "$LM" -- sh -c "rm -f $RD/vcpair-fetch/named.log $RD/vcpair-fetch/opencanary.log"   # only these lines (50-defcon would flag them)

# ---- idempotent
phases/07-roles.sh -c "$CFG" apply > /root/vcpair-07-second.log 2>&1; rc=$?
ch=$(grep -E ' changed ' /root/vcpair-07-second.log | grep -E 'vcpair' || true)
[[ $rc -eq 0 && -z $ch ]] && say ok "a second 07-roles apply: nothing changed in vcpair, vcpair-fetch, vcpair-spare" ||
  say bad "second 07-roles apply rc=$rc: $(head -n 4 <<<"$ch" | tr '\n' ' ')"
VM
"$HERE/lab-put.sh" "$SCR/vm.sh" /root/vcpair-test.sh > /dev/null
mark
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; *) echo "    $l" ;; esac
done < <(run bash /root/vcpair-test.sh 2>&1)
expect 16 "VM checks"
finish "test-roles-pair"
