#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# roles/ircbot/tests/lab.sh: end-to-end lab VM test for the two-container ircbot role,
# modelled on lab/test-roles-pair.sh.
#
# Tests:
#   - manifest validation, config.roles-manifest check, and render
#   - 03-firewall (apply + confirm), 05-incus, 06-logmon, 07-roles, 08-defcon
#   - ircbot's packages through [updates].apt_proxy (an allowlisting stand-in on the host's
#     backnet address, as lab/test-role-updates.sh): ircbot has no other way to Debian
#   - private bridge vhpircbot: ipv4.nat=false, ipv6=none, stop-dns-rebind
#   - ircbot (eth0 backnet + eth1 vhpircbot) and ircbot-fetch (eth0 vhpircbot only)
#   - 0600 ircbot:ircbot secret, live NoNewPrivs=1, zero TCP listeners on ircbot
#   - bridge isolate: ircbot -> ircbot-fetch:9100 allowed; reverse/unauthorised dropped (BOT-OUT)
#   - uplink-only SNAT for ircbot-fetch; ircbot routed egress dropped (BOT-OUT)
#   - logmon receives ircbot and ircbot-fetch logs under their own source-IP names
#   - 10-selftest --report-only (65-roles + passive.sh) passes with 0 FAIL
#   - second 07-roles apply reports 0 changed for ircbot and ircbot-fetch
#
# usage: roles/ircbot/tests/lab.sh [--no-restore]
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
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

hr "1. workstation: manifest, release binaries, and lab config"
r=$(python3 -I lib/roles.py check ircbot 2>&1) && ok "manifest: $r" || bad "manifest: $r"

BOT_BIN="$ROOT/components/ircbot/target/release/ircbot"
FETCH_BIN="$ROOT/components/ircbot/target/release/ircbot-fetch"
# always: cargo rebuilds only what changed. (Round 14 ran a stale binary: this built only when
# the binaries were missing, so a source fix never reached the lab.)
(cd "$ROOT/components/ircbot" && cargo build --release --locked --offline >/dev/null 2>&1) &&
  ok "ircbot + ircbot-fetch release binaries built from the current source" ||
  { bad "failed to build components/ircbot release binaries"; finish "ircbot-lab"; }
BOT_SHA=$(sha256sum "$BOT_BIN" | awk '{print $1}')
FETCH_SHA=$(sha256sum "$FETCH_BIN" | awk '{print $1}')

python3 -I - lab/lab.toml "$SCR/ircbot.toml" "$BOT_SHA" "$FETCH_SHA" <<'PY'
import re, sys, tomllib
src, dst, bsha, fsha = sys.argv[1:]
text = open(src, encoding="utf-8").read()
c = tomllib.loads(text)
hip = c["backnet"]["host_ip"]
znc_ip = c["roles"]["znc"]["backnet_ip"]
if "secrets" in c:
    text = re.sub(r"(?m)^\[secrets\][^\n]*\n", lambda m: m[0] + 'ircbot_auth_file = "/root/ircbot-auth.toml"\n', text, count=1)
else:
    text += '\n[secrets]\nircbot_auth_file = "/root/ircbot-auth.toml"\n'
if "updates" in c:
    text = re.sub(r"(?m)^\[updates\][^\n]*\n", lambda m: m[0] + f'apt_proxy = "http://{hip}:3142"\n', text, count=1)
else:
    text += f'\n[updates]\napt_proxy = "http://{hip}:3142"\n'
text += f'''
[roles.ircbot]
enabled          = true
backnet_ip       = "10.110.10.225"
private_cidr     = "10.110.30.0/29"
private_host_ip  = "10.110.30.1"
private_ip       = "10.110.30.2"
fetch_private_ip = "10.110.30.3"

[ircbot]
binary_file         = "/root/ircbot-bin"
binary_sha256       = "{bsha}"
fetch_binary_file   = "/root/ircbot-fetch-bin"
fetch_binary_sha256 = "{fsha}"
znc_host            = "{znc_ip}"
bot_nick            = "labbot"
bot_channels        = ["#lab"]
'''
tomllib.loads(text)
open(dst, "w", encoding="utf-8").write(text)
PY

r=$(python3 -I lib/config.py check "$SCR/ircbot.toml" 2>&1 | grep -E 'roles-manifest' || true)
[[ $r == PASS* ]] && ok "config check: ${r//$'\t'/ }" || bad "config check: ${r:-no config.roles-manifest row}"

if [[ ${1:-} != --no-restore ]]; then
  hr "restore r15-defcon082"
  "${LAB[@]}" restore r15-defcon082 2>&1 | grep -v '%' || true
fi
"${LAB[@]}" push > /dev/null
"$ROOT/lab/lab-defcon.sh" > /dev/null   # the pinned defcon (0.8.3: the manifest program bindings)
"$ROOT/lab/lab-put.sh" "$SCR/ircbot.toml" /root/ircbot.toml > /dev/null
"$ROOT/lab/lab-put.sh" "$BOT_BIN" /root/ircbot-bin > /dev/null
"$ROOT/lab/lab-put.sh" "$FETCH_BIN" /root/ircbot-fetch-bin > /dev/null

for a in apply confirm; do
  run phases/03-firewall.sh -c /root/ircbot.toml "$a" > "$SCR/fw-$a.log" 2>&1 ||
    { bad "03-firewall $a: $(grep FAIL "$SCR/fw-$a.log" | tail -n 2 | tr '\n' ' ')"; finish "ircbot-lab"; }
done

hr "2. VM: install ircbot role and verify containment"
cat > "$SCR/vm.sh" <<'VM'
#!/usr/bin/env bash
set -uo pipefail
say() { echo "R $*"; }
CFG=/root/ircbot.toml
BHOST=$(python3 -I -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["backnet"]["host_ip"])' "$CFG")
LM=$(python3 -I -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["roles"]["logmon"].get("name","logmon"))' "$CFG")
RD=$(python3 -I -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["logging"]["remote_dir"])' "$CFG")

# Create placeholder lab auth secret (64-hex cert hash)
cat > /root/ircbot-auth.toml <<'EOF'
znc_user = "labbot"
znc_network = "labnet"
znc_password = "lab-only-test-password"
znc_cert_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
EOF
chmod 600 /root/ircbot-auth.toml

# [updates].apt_proxy = http://$BHOST:3142 (section 1): the cluster's update path, here an
# allowlisting stand-in (lab/test-role-updates.sh's); ircbot's egress is restricted, so 07-roles
# installs its packages only through this
cat > /root/vhaptproxy.py <<'PY'
import http.server, socketserver, sys, urllib.request, urllib.parse
ALLOW = {"deb.debian.org", "security.debian.org"}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.scheme != "http" or u.hostname not in ALLOW:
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
            self.send_error(e.code); return
        except OSError:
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
python3 -I /root/vhaptproxy.py "$BHOST" > /root/vhaptproxy.log 2>&1 &
PP=$!
trap 'kill $PP 2>/dev/null' EXIT

for ph in 05-incus 06-logmon 07-roles 08-defcon; do
  if ! "phases/$ph.sh" -c "$CFG" apply < /dev/null > "/root/ircbot-$ph.log" 2>&1; then
    say bad "phases/$ph.sh apply failed: $(grep -E 'FAIL' "/root/ircbot-$ph.log" | tail -n 3 | tr '\n' ' ')"
    exit 0
  fi
done
say ok "05-incus, 06-logmon, 07-roles, 08-defcon applied cleanly"
bip=$(incus list '^ircbot$' -c 4 -f csv | grep -oE '[0-9.]+ \(eth0\)' | cut -d' ' -f1)
n=$(grep -c "^PROXY ${bip:-none} " /root/vhaptproxy.log || true)
[[ -n $bip && $n -gt 0 ]] && say ok "ircbot's apt went through [updates].apt_proxy ($n request(s) from $bip)" ||
  say bad "no request from ircbot (${bip:-no address}) at the apt proxy: its packages came another way, or none"

v="$(incus network get vhpircbot ipv4.nat)|$(incus network get vhpircbot ipv6.address)|$(incus network get vhpircbot raw.dnsmasq)"
[[ $v == "false|none|stop-dns-rebind" ]] &&
  say ok "bridge vhpircbot: ipv4.nat=false, no IPv6, stop-dns-rebind" ||
  say bad "bridge vhpircbot: $v"

# Containment: ircbot routed egress to 203.0.113.9 must fail and log BOT-OUT
t0=$(date +%s)
incus exec ircbot -- timeout 3 bash -c '</dev/tcp/203.0.113.9/443' 2>/dev/null; rc=$?
sleep 2
lg=$(journalctl -k --since "@$t0" --no-pager -o cat | grep -c "BOT-OUT: .*SRC=10.110.10.225 DST=203.0.113.9" || true)
[[ $rc -ne 0 && $lg -ge 1 ]] &&
  say ok "ircbot: internet egress dropped and logged ($lg BOT-OUT)" ||
  say bad "ircbot egress check: rc=$rc BOT-OUT=$lg"

# Containment: ircbot-fetch to private/canary address must fail and log BOT-OUT
t0=$(date +%s)
incus exec ircbot-fetch -- timeout 3 bash -c '</dev/tcp/10.110.10.230/80' 2>/dev/null; rc=$?
sleep 2
lg=$(journalctl -k --since "@$t0" --no-pager -o cat | grep -c "BOT-OUT: .*SRC=10.110.30.3 DST=10.110.10.230" || true)
[[ $rc -ne 0 && $lg -ge 1 ]] &&
  say ok "ircbot-fetch: private/canary probe dropped and logged ($lg BOT-OUT)" ||
  say bad "ircbot-fetch private probe: rc=$rc BOT-OUT=$lg"

# Passive selftest (65-roles + roles/ircbot/tests/passive.sh)
phases/10-selftest.sh -c "$CFG" apply --report-only > /root/ircbot-selftest.log 2>&1
nf=$(grep -cE '^10-selftest +FAIL' /root/ircbot-selftest.log || true)
[[ $nf -eq 0 ]] && say ok "10-selftest: 0 FAIL (65-roles + ircbot passive.sh)" ||
  say bad "10-selftest failed: $(grep -E 'FAIL' /root/ircbot-selftest.log | head -n 4 | tr '\n' ' ')"

# Idempotency: second 07-roles apply changes nothing in ircbot or ircbot-fetch
phases/07-roles.sh -c "$CFG" apply > /root/ircbot-07-second.log 2>&1; rc=$?
ch=$(grep -E ' changed ' /root/ircbot-07-second.log | grep -E 'ircbot' || true)
[[ $rc -eq 0 && -z $ch ]] && say ok "second 07-roles apply: 0 changed for ircbot + ircbot-fetch" ||
  say bad "second 07-roles apply rc=$rc: $(head -n 3 <<<"$ch" | tr '\n' ' ')"

# Both containers up, each service running with NoNewPrivileges in effect (the process's own view)
for x in ircbot:ircbot.service ircbot-fetch:ircbot-fetch.service; do
  c=${x%%:*} u=${x#*:}
  st=$(incus list "^$c\$" -c s -f csv 2>/dev/null)   # anchored: "ircbot" alone also matches ircbot-fetch
  pid=$(incus exec "$c" -- systemctl show -p MainPID --value "$u" 2>/dev/null)
  nnp=$(incus exec "$c" -- awk '/^NoNewPrivs:/ {print $2}' "/proc/${pid:-0}/status" 2>/dev/null)
  [[ $st == RUNNING && ${pid:-0} != 0 && $nnp == 1 ]] && say ok "$c: running, $u pid $pid with NoNewPrivs=1" ||
    say bad "$c: state '${st:-?}', $u pid '${pid:-?}', NoNewPrivs '${nnp:-?}'"
done

# the header's "0600 ircbot:ircbot secret, zero TCP listeners on ircbot" (expected since 1e45521,
# never written: round 19 counted 14 of 15). ss's END proves it ran inside the container.
sec=$(incus exec ircbot -- stat -c '%a %U %G' /etc/ircbot/auth.toml 2>/dev/null)
lst=$(incus exec ircbot -- sh -c 'ss -Hltn && echo END' 2>/dev/null)
[[ $sec == "600 ircbot ircbot" && $lst == END ]] && say ok "ircbot: /etc/ircbot/auth.toml 0600 ircbot:ircbot, no TCP listener at all" ||
  say bad "ircbot: auth.toml '${sec:-missing}', listeners '$(tr '\n' ' ' <<<"${lst:-ss did not run}")'"

# ircbot-fetch reaches the internet (an address resolved on the host: fetch's own DNS is
# the role's business), which from 10.110.30.3 only works through the uplink SNAT
ip=$(getent ahostsv4 deb.debian.org | awk 'NR == 1 {print $1}')
r=$(incus exec ircbot-fetch -- timeout 10 bash -c "exec 3<>/dev/tcp/$ip/80 && printf 'HEAD / HTTP/1.0\r\nHost: deb.debian.org\r\n\r\n' >&3 && head -n 1 <&3" 2>/dev/null | tr -d '\r')
[[ -n $ip && $r == HTTP/* ]] && say ok "ircbot-fetch: reaches the internet ($ip:80 -> '$r') through the uplink SNAT" ||
  say bad "ircbot-fetch: no internet ($ip:80 -> '${r:-nothing}')"

# the pair rule: ircbot -> ircbot-fetch:9100 connects; nothing else between them
incus exec ircbot -- timeout 3 bash -c '</dev/tcp/10.110.30.3/9100' 2>/dev/null && say ok "ircbot -> ircbot-fetch:9100 connects (the pair rule)" ||
  say bad "ircbot -> ircbot-fetch:9100 doesn't connect"
t0=$(date +%s)
incus exec ircbot-fetch -- timeout 3 bash -c '</dev/tcp/10.110.30.2/22' 2>/dev/null; rc1=$?
incus exec ircbot -- timeout 3 bash -c '</dev/tcp/10.110.30.3/22' 2>/dev/null; rc2=$?
sleep 2
lg=$(journalctl -k --since "@$t0" --no-pager -o cat | grep -cE "SRC=10.110.30.(2|3) DST=10.110.30.(2|3) .*DPT=22 " || true)
[[ $rc1 -ne 0 && $rc2 -ne 0 && $lg -ge 2 ]] && say ok "ircbot <-> ircbot-fetch on any other port: dropped and logged ($lg)" ||
  say bad "pair: fetch->bot:22 rc=$rc1, bot->fetch:22 rc=$rc2, logged $lg"

# each container's own lines reach logmon filed under its own name, and nowhere else
for c in ircbot ircbot-fetch; do
  m="vh-ircbot-lab-$c-$$-$(date +%s)"
  incus exec "$c" -- logger -p auth.info -t vhlabmark "$m"   # auth: a forwarded facility
  f=""
  for _ in $(seq 20); do
    f=$(incus exec "$LM" -- sh -c "grep -rl -- '$m' '$RD' 2>/dev/null" | sed "s|^$RD/||" | tr '\n' ' ')
    [[ -n $f ]] && break; sleep 1
  done
  [[ $f == "$c/"*" " && $(wc -w <<<"$f") -eq 1 ]] && say ok "$c: its line filed under $c only ($f)" ||
    say bad "$c: its line filed under '${f:-nowhere}'"
done
VM

"$ROOT/lab/lab-put.sh" "$SCR/vm.sh" /root/ircbot-test.sh > /dev/null
mark
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; *) echo "    $l" ;; esac
done < <(run bash /root/ircbot-test.sh 2>&1)
expect 15 "VM checks"
finish "ircbot-lab"
