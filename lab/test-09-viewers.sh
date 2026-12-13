#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-09-viewers.sh: the 09-viewers lab cases, each starting from snapshot 08-defcon.
#
# usage: lab/test-09-viewers.sh [CASE...]      CASE = 1, 2 or 3 (default: all three)
#   1  normal run, then the viewer user and clusterwatch, from crash over the lab tunnel:
#        - on the host: the viewers and vh-view root:root 0755, dnscheck.timer enabled,
#          sudoers 0440 (visudo -c ok), sudo -l for the viewer user = exactly the viewers;
#          the user: shell /bin/sh, no password, no groups, home and .ssh root-owned,
#          authorized_keys root 0644 with restrict,command="/usr/local/bin/vh-view";
#          sshd allows the admin and the viewer user
#        - as the viewer (lab key, wg-lab -> 10.120.0.1): dnscheck runs; id, bash, shell
#          syntax, an unknown flag, a path, an empty command (no shell) are refused and
#          logged (vh-view, auth); port forwarding is refused
#        - YaLt (installed yalt binary or YALT_BIN, lab config: viewer@10.120.0.1, wg-lab)
#          --check 40 with activity part-way (a tagged web request, a telescope probe, a
#          tagged FTP login on the honeypot): every one of the six tabs gets lines, and the
#          tagged request arrives in the Web tab and the tagged login in the Honeypot tab
#          while they stream
#   2  idempotent second run: lab/idempotency-check.sh 09-viewers
#   3  a keys file whose line carries its own options is refused; authorized_keys unchanged
#
# Needs: crash's wg-lab up, and YaLt installed (tools/install-yalt.sh or YALT_BIN).
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
B=$HERE/vbox/build
YALT=${YALT_BIN:-$(command -v yalt 2>/dev/null || echo /usr/local/bin/yalt)}
cd "$ROOT"
read -r IP ADMIN VU VKEYS VM_WG WWW_PUB HONEY_PUB < <(python3 -I -c '
import ipaddress, tomllib
c = tomllib.load(open("lab/lab.toml", "rb")); r = c["roles"]
print(c["uplink"]["host_ip"], c["host"]["admin_user"], c["viewers"]["user"], c["viewers"]["authorized_keys_file"],
      ipaddress.ip_interface(c["wireguard"]["address"]).ip, r["www"]["public_ip"], r["honey"]["public_ip"])')
DOMAIN=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb"))["site"]["domain"])')
V=(ssh -T -o BatchMode=yes -o ConnectTimeout=10 -i "$B/viewer_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="$B/known_hosts" "$VU@$VM_WG")

# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
fresh() {
  "${LAB[@]}" restore 08-defcon 2>&1 | grep -v '%' || true
  "${LAB[@]}" push >/dev/null
  "$HERE/lab-secrets.sh" >/dev/null
  "$HERE/lab-defcon.sh" >/dev/null
  "${LAB[@]}" run phases/08-defcon.sh -c lab/lab.toml apply >/dev/null   # the currently pinned defcon
}
apply() {
  local out rc
  out=$(run phases/09-viewers.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  printf '%s\n' "$out" | grep -v '  unchanged  ' | indent
  return $rc
}
tunnel_wait() { # after a restore crash's wg-lab needs a fresh handshake
  local t0=$SECONDS
  until timeout 3 bash -c "</dev/tcp/$VM_WG/22" 2>/dev/null; do [[ $((SECONDS - t0)) -lt 90 ]] || return 1; sleep 3; done
}

case1() {
  hr "case 1: normal run, then the viewer user and clusterwatch"
  fresh
  apply && ok "apply succeeded" || { bad "apply failed"; return; }
  local out
  out=$(run bash -c "
    for f in weblog scopelog honeylog attackcheck defconlog dnscheck vh-view; do printf '%s ' \"\$(stat -c '%n:%U:%G:%a' /usr/local/bin/\$f)\"; done; echo
    echo timer: \$(systemctl is-enabled dnscheck.timer) \$(systemctl is-active dnscheck.timer)
    echo sudoers: \$(stat -c '%a' /etc/sudoers.d/viewers) \$(visudo -c >/dev/null 2>&1 && echo valid)
    echo sudo-l: \$(sudo -l -U $VU | grep -o '/usr/local/bin/[a-z]*' | sort | tr '\n' ' ')
    echo user: \$(getent passwd $VU | cut -d: -f7) pw=\$(getent shadow $VU | cut -d: -f2) groups=\$(id -nG $VU)
    echo home: \$(stat -c '%U:%G:%a' /home/$VU /home/$VU/.ssh /home/$VU/.ssh/authorized_keys | tr '\n' ' ')
    echo forced: \$(grep -c '^restrict,command=\"/usr/local/bin/vh-view\" ssh-' /home/$VU/.ssh/authorized_keys)
    echo allow: \$(sshd -T | awk '\$1==\"allowusers\"{print \$2}' | tr '\n' ' ')" 2>&1) || true
  printf '%s\n' "$out" | indent
  [[ $(grep -o ':root:root:755' <<<"$(head -n 1 <<<"$out")" | wc -l) -eq 7 ]] && ok "6 viewers + vh-view root:root 0755" || bad "viewer files"
  grep -q "^timer: enabled active" <<<"$out" && ok "dnscheck.timer enabled and active" || bad "dnscheck.timer"
  grep -q "^sudoers: 440 valid" <<<"$out" && ok "sudoers.d/viewers 0440, visudo -c valid" || bad "sudoers"
  grep -q "^sudo-l: /usr/local/bin/attackcheck /usr/local/bin/defconlog /usr/local/bin/dnscheck /usr/local/bin/honeylog /usr/local/bin/scopelog /usr/local/bin/weblog$" <<<"$out" &&
    ok "sudo -l -U $VU: exactly the six viewers" || bad "sudo rights of $VU"
  grep -q "^user: /bin/sh pw=\* groups=$VU$" <<<"$out" && ok "$VU: /bin/sh, no password, no groups" || bad "$VU account"
  grep -q "^home: root:root:755 root:root:755 root:root:644$" <<<"$out" && ok "home, .ssh, authorized_keys root-owned (the viewer can't change them)" || bad "home ownership"
  grep -q "^forced: 1" <<<"$out" && ok "the key is restrict,command=\"/usr/local/bin/vh-view\"" || bad "authorized_keys options"
  wgnet=$(python3 -I -c 'import ipaddress,tomllib; print(ipaddress.ip_interface(tomllib.load(open("lab/lab.toml","rb"))["wireguard"]["address"]).network)')
  grep -qF "allow: $ADMIN $VU@$wgnet" <<<"$out" && ok "sshd allows $ADMIN, and $VU from the WireGuard network only ($wgnet, SR-21)" || bad "sshd allowusers: $(grep '^allow:' <<<"$out")"

  "$HERE/route-guard.sh" "$VM_WG" >/dev/null || { bad "route guard refused $VM_WG"; return; }
  tunnel_wait || { bad "no SSH over the tunnel"; return; }
  timeout 60 "${V[@]}" dnscheck >/dev/null 2>&1 && ok "as $VU over the tunnel: dnscheck runs" || bad "dnscheck as $VU failed"
  # defconlog --no-follow (-N for the operator; vh-view's filter takes lowercase only): prints and exits (addendum 3: `defconlog | tail` hung on production: it follows)
  rc=0; out=$(timeout 30 "${V[@]}" defconlog --no-follow -n 5 2>&1) || rc=$?
  [[ $rc -eq 0 && $(grep -c . <<<"$out") -ge 1 && $(grep -c . <<<"$out") -le 6 ]] && ok "as $VU: defconlog --no-follow -n 5 printed $(grep -c . <<<"$out") line(s) and exited" ||
    bad "as $VU: defconlog --no-follow -n 5 rc=$rc (124: it followed): $(tail -n 2 <<<"$out" | tr '\n' ' ')"
  local t0 c
  t0=$(run date +%s)
  mark
  for c in "id" "bash -c id" "weblog -n 5; id" "weblog -x" "cat /etc/shadow" "" "weblog --no-follow"; do
    out=$(timeout 20 "${V[@]}" "$c" 2>&1) && bad "as $VU: '$c' was allowed" ||
      { grep -q "vh-view: not allowed" <<<"$out" && ok "as $VU: '${c:-<no command>}' refused" || bad "as $VU: '$c' failed oddly: $out"; }
  done
  expect 7 "refused commands"
  sleep 2
  out=$(run bash -c "journalctl --since @$t0 -t vh-view --no-pager -o cat | grep -c 'refused for $VU'" 2>&1) || true
  [[ $out -ge 7 ]] && ok "refusals logged (auth.warning, tag vh-view: $out)" || bad "refusals not logged ($out)"
  ssh -o BatchMode=yes -i "$B/viewer_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="$B/known_hosts" -N -L 19999:127.0.0.1:22 "$VU@$VM_WG" 2>"$B/fwd.err" &
  local p=$!
  sleep 4
  out=$(timeout 4 bash -c "exec 3<>/dev/tcp/127.0.0.1/19999; head -c 20 <&3" 2>/dev/null) || true
  kill $p 2>/dev/null || true
  [[ -z $out ]] && grep -q "administratively prohibited" "$B/fwd.err" && ok "port forwarding refused (administratively prohibited)" || bad "port forwarding possible"

  # YaLt over the tunnel
  [[ -x $YALT ]] || { bad "yalt not installed ($YALT; install with tools/install-yalt.sh or set YALT_BIN)"; return; }
  cat > "$B/yalt-lab.toml" <<EOF
# YaLt against the lab VM (written by lab/test-09-viewers.sh; git-ignored)
title = "YaLt · lab"
ssh_host = "$VU@$VM_WG"
ssh_args = ["-i", "$B/viewer_ed25519", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=$B/known_hosts"]
wg_interface = "wg-lab"
wg_unit = ""
heartbeat_remote = ""

[[tabs]]
title = "Web · www"
command = "weblog -w"
mode = "stream"

[[tabs]]
title = "Telescope · host"
command = "scopelog"
mode = "stream"

[[tabs]]
title = "Honeypot · honey"
command = "honeylog"
mode = "stream"

[[tabs]]
title = "defcon · logmon"
command = "defconlog"
mode = "stream"

[[tabs]]
title = "Attack check"
command = "attackcheck 10"
mode = "every"
interval_secs = 60

[[tabs]]
title = "DNS · ns"
command = "dnscheck"
mode = "every"
interval_secs = 300
EOF
  local tag="cw$RANDOM$RANDOM"
  "$HERE/route-guard.sh" "$WWW_PUB" >/dev/null && "$HERE/route-guard.sh" "$HONEY_PUB" >/dev/null && "$HERE/route-guard.sh" "$IP" >/dev/null ||
    { bad "route guard refused a lab address"; return; }
  ( sleep 12
    curl -sk -o /dev/null --max-time 8 --resolve "www.$DOMAIN:443:$WWW_PUB" "https://www.$DOMAIN/$tag" || true
    timeout 3 bash -c "</dev/tcp/$IP/23" 2>/dev/null || true
    timeout 8 bash -c "exec 3<>/dev/tcp/$HONEY_PUB/21; IFS= read -r l <&3; printf 'USER $tag\r\n' >&3; IFS= read -r l <&3; printf 'PASS x\r\n' >&3; IFS= read -r l <&3" 2>/dev/null || true
  ) &
  local act=$!
  "$YALT" --config "$B/yalt-lab.toml" --check 40 > "$B/yalt-check.txt" 2>&1 && c=0 || c=$?
  wait $act || true
  grep '^SUMMARY' "$B/yalt-check.txt" | indent
  [[ $c -eq 0 ]] && [[ $(grep -c '^SUMMARY' "$B/yalt-check.txt") -eq 6 ]] &&
    ok "yalt: no tab failed over the tunnel (OK or QUIET)" || bad "yalt --check: a tab failed (rc=$c)"
  grep -q "^Web · www	.*/$tag" "$B/yalt-check.txt" && ok "the tagged web request streamed into the Web tab" || bad "web request not streamed"
  grep -q "^Honeypot · honey	.*$tag" "$B/yalt-check.txt" && ok "the tagged FTP login streamed into the Honeypot tab" || bad "honeypot login not streamed"
}

case2() {
  hr "case 2: idempotent second run"
  fresh
  apply | tail -n 1
  if "$HERE/idempotency-check.sh" 09-viewers | indent; then ok "second run changed nothing"; else bad "second run changed something"; fi
}

case3() {
  hr "case 3: a keys file with its own options is refused"
  fresh
  apply | tail -n 1
  local before out rc
  before=$(run sha256sum "/home/$VU/.ssh/authorized_keys")
  run sh -c "printf 'command=\"/bin/sh\" %s\n' \"\$(cut -d' ' -f1,2 '$VKEYS')\" > '$VKEYS'"
  out=$(run phases/09-viewers.sh -c "$CFG" apply 2>&1) && rc=0 || rc=$?
  grep -E 'line 1|FAIL' <<<"$out" | indent
  [[ $rc -ne 0 ]] && grep -q "not a bare public key" <<<"$out" && ok "refused (rc=$rc)" || bad "keys file with options accepted"
  [[ $(run sha256sum "/home/$VU/.ssh/authorized_keys") == "$before" ]] && ok "authorized_keys unchanged" || bad "authorized_keys changed"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3)
for CASE in "${CASES[@]}"; do
  case_begin
  case $CASE in 1) case1 ;; 2) case2 ;; 3) case3 ;; *) sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
  case_end
done
hr "summary"
finish "all cases passed: ${CASES[*]}"
