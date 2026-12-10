#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-new-config.sh: per-install randomisation, end to end. Two configs are generated from
# the same input; they differ in everything drawn; each installs on a fresh lab VM through
# install.sh (the confirms as in M1) and passes 10-selftest (incl. 70-fingerprint) and the
# red-team round; and from outside (crash) neither gives itself away and they don't look alike.
#
# usage: lab/test-new-config.sh [prepare|a|b|outside-a|outside-b|compare|all]     (default: all = the next step)
#   prepare  lab/vbox/build/gen-input.toml = lab/lab.toml with [admin].routed_networks set to
#            crash's 10/8 routes and production's ranges; then gen-a.toml and gen-b.toml
#            (tools/new-config, B --avoid A); offline: every drawn item differs
#            (tools/test-new-config.py --compare), both check without FAIL
#   a | b    install gen-X.toml from snapshot `clean` (lab/test-m1-acceptance.sh -c), then the
#            outside view from crash, saved to lab/vbox/build/outside-X.txt:
#              - the honeypot's ports: each banner / HTTP header / SSH version as drawn; no
#                giveaway word (honey, canary, logmon, vanityhost, opencanary)
#              - www: the response headers are the drawn set; Server present only if not
#                stripped; a 404 and the TLS certificate say nothing either
#              - ns: an AXFR from crash (the lab's secondary) has no giveaway name; the lure
#                name is there
#            Needs crash's wg-lab for that config: if it isn't, prints the command and exits 3.
#   outside-a | outside-b   only the outside view of the gen-X install that's on the VM now
#            (after a fix to these checks; no reinstall). Doesn't mark the step done.
#   compare  outside-a.txt and outside-b.txt differ (headers, Server token, honeypot banners)
# Steps already done are remembered in lab/vbox/build/new-config.state; `all` runs the rest.
#
# Exit: 0 passed · 1 failed · 2 usage · 3 waiting for: sudo lab/wg-lab.sh -c CONFIG up
# shellcheck disable=SC2015  # "A && ok || bad" (ok always succeeds)
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
B=$HERE/vbox/build
STATE=$B/new-config.state
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
indent() { sed 's/^/    /'; }
done_step() { echo "$1" >> "$STATE"; }
is_done() { grep -qx "$1" "$STATE" 2>/dev/null; }
GIVE='honey|canary|logmon|vanityhost|opencanary'

prepare() {
  hr "prepare: two configs from one input"
  install -d -m 0700 "$B"
  rm -f "$B/gen-a.toml" "$B/gen-b.toml" "$B/outside-a.txt" "$B/outside-b.txt" "$STATE"
  python3 -I - lab/lab.toml private.toml "$B/gen-input.toml" <<'PY'
import ipaddress, re, subprocess, sys, tomllib
src, prod, out = sys.argv[1:4]
p = tomllib.load(open(prod, "rb"))
nets = {p["backnet"]["cidr"], p["honeynet"]["cidr"], str(ipaddress.ip_interface(p["wireguard"]["address"]).network)}
for l in subprocess.run(["ip", "-4", "route"], capture_output=True, text=True).stdout.splitlines():
    a = l.split()[0]
    if a != "default" and "/" in a and ipaddress.ip_network(a).subnet_of(ipaddress.ip_network("10.0.0.0/8")):
        nets.add(a)
text = open(src).read()
line = "routed_networks = [" + ", ".join(f'"{n}"' for n in sorted(nets)) + "]"
text, n = re.subn(r"^\[admin\][^\n]*\n", lambda m: m.group(0) + line + "\n", text, count=1, flags=re.M)
assert n == 1
open(out, "w").write(text)
PY
  chmod 0600 "$B/gen-input.toml"
  tools/new-config -i "$B/gen-input.toml" -o "$B/gen-a.toml" | indent
  tools/new-config -i "$B/gen-input.toml" -o "$B/gen-b.toml" --avoid "$B/gen-a.toml" | indent
  if out=$(python3 -I -B tools/test-new-config.py --compare "$B/gen-a.toml" "$B/gen-b.toml"); then
    ok "A and B differ in all $(grep -c '^diff' <<<"$out") drawn items"
  else
    bad "A and B share: $(grep '^SAME' <<<"$out" | cut -c7- | tr '\n' ' ')"
  fi
  for x in a b; do
    f=$(python3 -I -B lib/config.py check "$B/gen-$x.toml" | grep -c $'^FAIL' || true)
    [[ $f -eq 0 ]] && ok "gen-$x: config.py check without FAIL" || bad "gen-$x: $f FAIL rows"
  done
  [[ ${#FAILED[@]} -eq 0 ]] && done_step prepare
}

need_tunnel() { # CONFIG: crash's wg-lab must route this config's tunnel net
  local net
  net=$(python3 -I -c 'import ipaddress,sys,tomllib; print(ipaddress.ip_interface(tomllib.load(open(sys.argv[1],"rb"))["wireguard"]["address"]).network)' "$1")
  if [[ $(ip -4 route show "$net" | grep -c 'dev wg-lab') -eq 0 ]]; then
    echo
    echo "crash's lab tunnel isn't set up for $(basename "$1") ($net). Run, then re-run this test:"
    echo "    sudo $ROOT/lab/wg-lab.sh -c $(realpath "$1") up"
    exit 3
  fi
}

outside() { # X: what crash (outside) sees of gen-X's install
  local cfg=$B/gen-$1.toml o=$B/outside-$1.txt
  : > "$o"
  read -r HIP WIP NSIP DOMAIN CANON STRIP LURE < <(python3 -I -c '
import sys, tomllib; c = tomllib.load(open(sys.argv[1], "rb"))
print(c["roles"]["honey"]["public_ip"], c["roles"]["www"]["public_ip"], c["roles"]["ns"]["public_ip"], c["site"]["domain"],
      c["site"].get("canonical", "www"), str(c["site"].get("strip_server_header", False)).lower(), c["roles"]["honey"]["dns_name"])' "$cfg")
  local host=$DOMAIN; [[ -n $CANON ]] && host=$CANON.$DOMAIN
  "$HERE/route-guard.sh" "$HIP" >/dev/null && "$HERE/route-guard.sh" "$WIP" >/dev/null || { bad "route guard refused"; return; }
  # the honeypot: every drawn service, as an outsider sees it (the list is read first, so a
  # failure to read it is a FAIL, not zero checks)
  if ! python3 -I -c '
import sys, tomllib; c = tomllib.load(open(sys.argv[1], "rb"))
n_on = 0
for n, s in sorted(c["honey"]["services"].items()):
    if s.get("enabled"):
        want = s.get("version", "") if n == "ssh" else s.get("banner", "") if n in ("http", "ftp", "mysql") else ""
        print(n, s["port"], want, sep="\t")
        n_on += 1
sys.exit(0 if n_on else 1)' "$cfg" > "$B/honey-svcs-$1.tsv"; then
    bad "$1: couldn't read the drawn honeypot services from $cfg"
  fi
  mark
  while IFS=$'\t' read -r svc port want; do
    local got
    case $svc in
      http) got=$(curl -s -m 5 -I "http://$HIP:$port/" | tr -d '\r' | grep -i '^server:' || true) ;;
      # what the service sends first, within 3 s (a socket read: `timeout … head` lost it, head
      # buffers into the pipe and dies with it)
      *) got=$(python3 -I -c '
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5); s.settimeout(3)
    d = s.recv(200)
except OSError:
    d = b""
sys.stdout.write(d.decode("latin-1"))' "$HIP" "$port" | tr -d '\0\r' | tr -c '[:print:]\n' '.' | head -n 2 || true) ;;
    esac
    printf 'honey %s/%s: %s\n' "$svc" "$port" "$(tr '\n' ' ' <<<"$got")" >> "$o"
    if grep -qiE "$GIVE" <<<"$got"; then bad "$1: honeypot $svc/$port gives itself away: $got"
    elif [[ -n $want && $got != *"$want"* ]]; then bad "$1: honeypot $svc/$port shows '$got', drawn '$want'"
    else ok "$1: honeypot $svc/$port: ${got:-(silent)}"; fi
  done < "$B/honey-svcs-$1.tsv"
  expect "$(grep -c . "$B/honey-svcs-$1.tsv" || true)" "$1: honeypot services checked from outside"
  # www: headers, Server token, a 404, the certificate
  local hdr body cert
  hdr=$(curl -sk -m 10 -I --resolve "$host:443:$WIP" "https://$host/" | tr -d '\r')
  printf 'www headers:\n%s\n' "$hdr" | grep -viE '^(date|content-length|last-modified|etag|alt-svc):' >> "$o"
  printf '%s\n' "$hdr" > "$B/hdr-$1.txt"
  if python3 -I - "$cfg" "$STRIP" "$B/hdr-$1.txt" <<'PY'
import sys, tomllib
c = tomllib.load(open(sys.argv[1], "rb")); strip = sys.argv[2] == "true"
got = {}
for l in open(sys.argv[3]).read().splitlines()[1:]:
    if ":" in l:
        k, v = l.split(":", 1); got[k.strip().lower()] = v.strip()
want = {k.lower(): v for k, v in c["site"]["headers"].items()}
miss = {k: v for k, v in want.items() if got.get(k) != v}
extra = [k for k in ("strict-transport-security", "x-content-type-options", "referrer-policy", "x-frame-options", "permissions-policy")
         if k in got and k not in want]
server_ok = ("server" in got) != strip
if miss or extra or not server_ok:
    print(f"    missing/different {miss}, unexpected {extra}, server {'present' if 'server' in got else 'absent'}", file=sys.stderr)
    sys.exit(1)
PY
  then ok "$1: www sends exactly the drawn headers; Server $([[ $STRIP == true ]] && echo absent || echo present)"
  else bad "$1: www headers differ from the drawn set"; fi
  body=$(curl -sk -m 10 --resolve "$host:443:$WIP" "https://$host/no-such-page-$RANDOM" -w '\nHTTP %{http_code}')
  cert=$(timeout 10 openssl s_client -connect "$WIP:443" -servername "$host" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null || true)
  printf 'www 404: %s\nwww cert: %s\n' "$(tail -n 1 <<<"$body")" "$(tr '\n' ' ' <<<"$cert")" >> "$o"
  if nonempty "$1: www headers" "$hdr" && nonempty "$1: www 404 page" "$body" && nonempty "$1: www certificate" "$cert"; then
    ! grep -qiE "$GIVE" <<<"$hdr$body$cert" && ok "$1: www headers, a 404 page and the certificate say nothing" ||
      bad "$1: www gives itself away"
  fi
  # ns: crash is the lab's secondary, so it may transfer the zone
  local axfr
  axfr=$(dig +time=5 +tries=1 @"$NSIP" "$DOMAIN" AXFR 2>/dev/null | grep -v '^;' || true)
  printf 'zone names: %s\n' "$(awk '{print $1}' <<<"$axfr" | sort -u | tr '\n' ' ')" >> "$o"
  if [[ -z $axfr ]]; then bad "$1: no AXFR from ns $NSIP"
  elif grep -qiE "$GIVE" <<<"$axfr"; then bad "$1: the zone gives a role away"
  elif ! grep -q "^$LURE\.$DOMAIN\." <<<"$axfr"; then bad "$1: the lure $LURE.$DOMAIN isn't in the zone"
  else ok "$1: the zone names nothing it shouldn't; the lure is $LURE.$DOMAIN"; fi
}

install_one() { # X
  local x=$1 cfg=$B/gen-$1.toml
  is_done prepare || { echo "prepare first" >&2; exit 1; }
  need_tunnel "$cfg"
  hr "install gen-$x on a fresh VM (lab/test-m1-acceptance.sh -c)"
  if lab/test-m1-acceptance.sh -c "$cfg" > "$B/m1-gen-$x.log" 2>&1; then
    grep -E '^(PASS|FAIL)' "$B/m1-gen-$x.log" | indent
    ok "gen-$x: installed by install.sh; 10-selftest (with 70-fingerprint) and the red team passed; a second run changed nothing"
  else
    grep -E '^(PASS|FAIL)|FAILED' "$B/m1-gen-$x.log" | indent
    bad "gen-$x: the acceptance run failed (lab/vbox/build/m1-gen-$x.log)"
    return
  fi
  grep -E '70-fingerprint|fingerprint' "$B/m1-gen-$x.log" | head -n 3 | indent || true
  hr "gen-$x from outside (crash)"
  outside "$x"
  [[ ${#FAILED[@]} -eq 0 ]] && done_step "$x"
}

compare() {
  hr "compare: the two installs don't look alike from outside"
  local a=$B/outside-a.txt b=$B/outside-b.txt
  [[ -s $a && -s $b ]] || { bad "outside-a.txt / outside-b.txt missing (run a and b)"; return; }
  local x
  for x in "$a" "$b"; do   # identical-or-not only means something if both have what's compared
    [[ $(sed -n '/^www headers:/,/^www 404:/p' "$x" | wc -l) -gt 2 && $(grep -c '^honey' "$x") -gt 0 ]] ||
      { bad "$(basename "$x") lacks the www headers or the honeypot lines"; return; }
  done
  diff -q <(sed -n '/^www headers:/,/^www 404:/p' "$a") <(sed -n '/^www headers:/,/^www 404:/p' "$b") >/dev/null &&
    bad "www's headers are identical" || ok "www's response headers differ"
  diff -q <(grep '^honey' "$a" | sort) <(grep '^honey' "$b" | sort) >/dev/null &&
    bad "the honeypots look identical" || ok "the honeypots' services, ports and banners differ"
  [[ ${#FAILED[@]} -eq 0 ]] && done_step compare
}

STEP=${1:-all}
case $STEP in
  prepare) prepare ;;
  a|b) install_one "$STEP" ;;
  outside-a|outside-b) x=${STEP#outside-}; need_tunnel "$B/gen-$x.toml"; hr "gen-$x from outside (crash)"; outside "$x" ;;
  compare) compare ;;
  all)
    is_done prepare || prepare
    for x in a b; do [[ ${#FAILED[@]} -eq 0 ]] && ! is_done "$x" && install_one "$x"; done
    [[ ${#FAILED[@]} -eq 0 ]] && ! is_done compare && compare ;;
  *) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
hr "summary"
finish "passed: $(tr '\n' ' ' < "$STATE" 2>/dev/null)"
