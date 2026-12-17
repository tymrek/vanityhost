#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-role-updates.sh: a role made by tools/new-role (network.egress.mode = "none", no allow,
# updates.apt_strategy = "auto") gets its Debian security updates in the lab with no egress of
# its own: through the cluster's update path ([updates].apt_proxy) and the real vh-ct-update
# (docs/design/role-framework-changes.md, Decision #1 as revised 2026-12-10).
#
#   1. crash: tools/new-role in a throwaway copy of the repo; the generated manifest validates
#      as far as the egress/updates rules go and says mode "none", no allow, apt auto
#   2. VM: a container from the same image as www on the backnet, with what egress "none" will
#      render: every routed packet from it dropped (a test table; egress rendering isn't built
#      yet). An allowlisting HTTP proxy on the host's backnet address stands in for
#      [updates].apt_proxy; the container's input is opened to it only.
#   3. controls: apt-get update without the proxy FAILs (no egress); with it, the proxy saw the
#      container's requests
#   4. the repo's vh-ct-update (--settings: just this container, --no-push) logs OK or APPLIED for
#      it and no FAILED; with the proxy line removed (no update path) it logs FAILED stage=update
# Everything is removed afterwards (container, rules, proxy, state).
# usage: lab/test-role-updates.sh [--no-restore]
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
NAME=vcupd
SCR=$(mktemp -d)
trap 'rm -rf -- "$SCR"' EXIT

hr "1. tools/new-role $NAME (a throwaway copy)"
mkdir -p "$SCR/repo/roles" "$SCR/repo/tools"
cp -r lib docs "$SCR/repo/"
cp -r roles/_template "$SCR/repo/roles/"
cp tools/new-role "$SCR/repo/tools/"
python3 -I "$SCR/repo/tools/new-role" "$NAME" > "$SCR/nr.txt" 2>&1 || true
r=$(python3 -I - "$SCR/repo" "$NAME" <<'PY'
import sys
sys.path.insert(0, sys.argv[1] + "/lib")
import roles as R
root, n = sys.argv[1:]
m, errs = R.load_one(f"{root}/roles/{n}/manifest.toml", n, R.docs_anchors(root))
eg, up = m["network"]["egress"], m["updates"]
rel = [e for e in errs if "egress" in e or "updates" in e]
print(eg["mode"], len(eg["allow"]), up["apt_strategy"], up["self_fetch"], len(rel), "|".join(rel))
PY
) || r=""
read -r mode nallow strat selff nrel _ <<<"$r"
[[ $mode == none && $nallow == 0 && $strat == auto && $selff == False && $nrel == 0 ]] &&
  ok "new-role $NAME: egress \"none\" with no allow, apt_strategy auto, no egress/updates error" ||
  bad "new-role $NAME: $r $(tail -n 3 "$SCR/nr.txt")"

if [[ ${1:-} != --no-restore ]]; then
  hr "restore r11-step0"
  "${LAB[@]}" restore r11-step0 2>&1 | grep -v '%' || true
fi
"${LAB[@]}" push > /dev/null

hr "2-4. in the VM"
cat > "$SCR/vm.sh" <<'VM'
#!/usr/bin/env bash
# runs as root in the lab VM: prints "R ok|bad MESSAGE" lines
set -uo pipefail
N=$1 BR=$2
say() { echo "R $*"; }
HOSTIP=$(incus network get "$BR" ipv4.address); HOSTIP=${HOSTIP%/*}
cleanup() {
  incus delete -f "$N" >/dev/null 2>&1
  nft delete table inet vctest 2>/dev/null
  [[ -n ${H:-} ]] && nft delete rule inet edge input handle "$H" 2>/dev/null
  [[ -n ${PP:-} ]] && kill "$PP" 2>/dev/null
  rm -f /root/vh-ct-update.cur /root/vcupd-settings.json /var/lib/vanityhost/ct-update/"$N".json /root/vcproxy.py
}
trap cleanup EXIT
cat > /root/vcproxy.py <<'PY'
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
python3 -I /root/vcproxy.py "$HOSTIP" > /root/vcproxy.log 2>&1 &
PP=$!
img=$(incus config get www volatile.base_image)
incus launch -q "$img" "$N" || { say bad "incus launch $img $N failed"; exit 0; }
ip=""
for _ in $(seq 60); do
  ip=$(incus list "^$N\$" -c 4 -f csv | grep -oE '^[0-9.]+' | head -1); [[ -n $ip ]] && break; sleep 2   # anchored: exact name
done
[[ -n $ip ]] || { say bad "$N got no IPv4 address on $BR"; exit 0; }
# what network.egress.mode = "none" renders: nothing routed out of the container
if ! nft -f - <<NFT
table inet vctest {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr $ip counter drop
  }
}
NFT
then say bad "couldn't load the test table (egress \"none\" for $ip)"; exit 0; fi
H=$(nft -e -a insert rule inet edge input iifname "$BR" ip saddr "$ip" tcp dport 3142 accept | grep -oE 'handle [0-9]+' | awk '{print $2}')
[[ -n $H ]] || { say bad "couldn't open $HOSTIP:3142 to $ip"; exit 0; }
# control: no egress
if incus exec "$N" -- timeout 90 apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=10 -o APT::Update::Error-Mode=any update -qq >/dev/null 2>&1; then
  say bad "apt-get update worked WITHOUT the proxy: $N has egress, the test proves nothing"
else
  d=$(nft list table inet vctest | grep -oE 'packets [0-9]+' | awk '{print $2}')
  [[ ${d:-0} -gt 0 ]] && say ok "without the proxy apt-get update fails: $d packet(s) from $ip dropped (egress \"none\")" ||
    say bad "apt-get update failed without the proxy, but nothing was dropped: not because of egress"
fi
# the cluster's update path: what 12-updates installs, with [updates].apt_proxy set
{ incus exec www -- cat /etc/apt/apt.conf.d/52security-only | grep -v '^Acquire::http::Proxy'
  echo "Acquire::http::Proxy \"http://$HOSTIP:3142\";"; } |
  incus exec "$N" -- sh -c 'cat > /etc/apt/apt.conf.d/52security-only'
if incus exec "$N" -- sh -c 'apt-get -o APT::Update::Error-Mode=any update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades >/dev/null' >/dev/null 2>&1; then
  k=$(grep -c "PROXY $ip " /root/vcproxy.log)
  [[ $k -gt 0 ]] && say ok "through the proxy: apt-get update and unattended-upgrades installed ($k requests from $ip)" ||
    say bad "apt worked but the proxy saw nothing from $ip: another path is open"
else
  say bad "apt through the proxy failed: $(tail -n 3 /root/vcproxy.log | tr '\n' ' ')"
fi
# the real vh-ct-update, for this container only
python3 -I - "$N" <<'PY'
import json, sys
s = json.load(open("/etc/vanityhost/ct-update.json"))
s.update(auto=[[sys.argv[1], sys.argv[1]]], decoys=[], verify={}, pins=[])
json.dump(s, open("/root/vcupd-settings.json", "w"))
PY
t0=$(date +%s)
/root/vh-ct-update.cur --settings /root/vcupd-settings.json --no-push >/dev/null 2>&1; rc=$?
sleep 2
lines=$(journalctl -t vh-updates --since "@$t0" -o cat --no-pager | grep "role=$N " || true)
if [[ $rc -eq 0 && $lines =~ (^|$'\n')\ *(OK|APPLIED)\ role=$N\  && $lines != *FAILED* ]]; then
  say ok "vh-ct-update: $(head -n 1 <<<"$lines" | sed 's/^ *//' | cut -c1-120)"
else
  say bad "vh-ct-update rc=$rc for $N: ${lines:-no line} $(journalctl -t vh-updates --since "@$t0" -o cat --no-pager | tail -n 3 | tr '\n' ' ')"
fi
# a lost update path is a FAILED (apt-get update's Error-Mode=any; before it, apt exited 0)
incus exec "$N" -- sed -i '/^Acquire::http::Proxy/d' /etc/apt/apt.conf.d/52security-only
t0=$(date +%s)
/root/vh-ct-update.cur --settings /root/vcupd-settings.json --no-push >/dev/null 2>&1
sleep 2
lines=$(journalctl -t vh-updates --since "@$t0" -o cat --no-pager | grep "role=$N " || true)
[[ $lines == *"FAILED role=$N stage=update"* ]] && say ok "without its update path: vh-ct-update logs FAILED stage=update for $N" ||
  say bad "without its update path vh-ct-update logged: ${lines:-nothing} (expected FAILED stage=update)"
VM
"$HERE/lab-put.sh" "$SCR/vm.sh" /root/vcupd-test.sh > /dev/null
# the repo's vh-ct-update, not the snapshot's (r11-step0 predates Error-Mode=any, 14e2282)
"$HERE/lab-put.sh" templates/host/usr/local/sbin/vh-ct-update /root/vh-ct-update.cur > /dev/null
run chmod 0755 /root/vh-ct-update.cur
BR=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml", "rb"))["backnet"].get("bridge", "incusbr0"))')
mark
while IFS= read -r l; do
  case $l in "R ok "*) ok "${l#R ok }" ;; "R bad "*) bad "${l#R bad }" ;; *) echo "    $l" ;; esac
done < <(run bash /root/vcupd-test.sh "$NAME" "$BR" 2>&1)
expect 4 "VM checks"
remote_absent "cleanup: no $NAME container, no test table, no proxy" "cleanup left something behind" \
  sh -c "incus list -c n -f csv | grep -qx $NAME || nft list table inet vctest >/dev/null 2>&1 || pgrep -f vcprox[y].py >/dev/null"
finish "test-role-updates"
