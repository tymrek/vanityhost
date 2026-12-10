#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-container-updates.sh: 12-updates and defcon 0.5.1's vh-updates rules in the lab
# (docs/design/container-updates.md §10), from snapshot 10-selftest; defcon in --dry-run.
# Updates come from two local repositories (lab/fixtures/updates-repo.sh) whose Release files
# say Label: Debian-Security and Label: Debian; test lines are the real ones vh-ct-update logs.
#
# usage: lab/test-container-updates.sh [CASE...]   (default: all, in order; each builds on the last)
#   1  install: 12-updates applied; the host timer; apt timers masked in every container; the
#      security-only and needrestart drop-ins in www/ns/znc/logmon; updates.json in logmon;
#      idempotent; config.py FAILs [backnet].nat = false without apt_proxy; 82-updates passes
#   2  a pending security update applied by the TIMER (no manual run): vh-lab-sec upgraded in
#      www and logmon, vh-lab-nonsec not (non-security ignored), the host not rebooted, no .deb
#      left, the vh-updates lines with logmon last, updates.json pending 0; needrestart
#      restarted a service in www that maps the upgraded library; the self-test still passes
#   3  alerts: a held security update in www backdated 8 d -> DEFCON 3 container-updates-behind,
#      15 d -> DEFCON 2; honey (decoy) 10 d -> no BEHIND, 36 d -> DEFCON 3, 61 d -> DEFCON 2;
#      /run/reboot-required backdated 15 d -> DEFCON 3 host-reboot-pending, removed -> cleared;
#      a forged vh-updates FAILED from a container -> ignored
#   4  failure: znc's service down after its upgrade -> FAILED stage=verify, DEFCON 2
#      container-update-failed; www, ns and logmon still updated, logmon last
#   5  decoys: a pending security update in canary and honey counted from the host; neither
#      moved (bridge, address), no CANARY-OUT / HONEY-OUT during the run, OpenCanary listening
#   6  the digest's updates section from logmon's updates.json (host + one line per role);
#      STALE when backdated
# defcon's tail persistence across a restart (the design's case 4) is lab/test-defcon-050.sh 1.
# Exit: 0 every case passed · 1 a case failed · 2 usage.

# shellcheck disable=SC2015,SC2016,SC2317  # "A && ok || bad"; single quotes expand in the VM; cases are called as "case$CASE"
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
CFG=lab/tcu.toml   # lab.toml with the binary under test pinned (written in setup)
cd "$ROOT"
BIN=components/defcon/target/release/defcon
read -r HOSTNAME_ RDIR OUTD < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["host"]["hostname"], c["logging"]["remote_dir"], c.get("defcon", {}).get("out_dir", "/var/spool/logmon/defcon"))')
U=/var/lib/vanityhost/updates

# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "${LAB[@]}" run "$@"; }
indent() { sed 's/^/    /'; }
lm() { run incus exec logmon -- "$@"; }
vmnow() { run date +%s; }
journal() { lm sh -c "journalctl -u defcon --since @$1 -o cat --no-pager"; }
seen() { # T PATTERN: up to 60 s in defcon's journal
  local i
  for ((i = 0; i < 30; i++)); do journal "$1" 2>/dev/null | grep -qE -- "$2" && return 0; sleep 2; done
  return 1
}
nlines() { lm sh -c "cat $RDIR/$1/$2.log 2>/dev/null | wc -l"; }
ulog() { lm sh -c "tail -n +$(($1 + 1)) $RDIR/$HOSTNAME_/vh-updates.log 2>/dev/null"; }
logged() { # SKIP RE: up to 30 s in the host's vh-updates.log after line SKIP
  local i
  for ((i = 0; i < 30; i++)); do ulog "$1" | grep -qE -- "$2" && return 0; sleep 1; done
  return 1
}
replay() { # SKIP RE: the host's vh-updates lines after SKIP matching RE, through defcon --replay
  lm sh -c "tail -n +$(($1 + 1)) $RDIR/$HOSTNAME_/vh-updates.log | grep -E -- '$2' > /tmp/tcu.log; runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /tmp/tcu.log; rm -f /tmp/tcu.log"
}
jget() { run python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }
ver() { run incus exec "$1" -- dpkg-query -W -f '${Version}' "$2" 2>/dev/null || true; }
backdate() { # FILE KEY DAYS: set a timestamp in a state file DAYS days back
  run python3 -I -c 'import json, sys, time; f, k, n = sys.argv[1], sys.argv[2], int(sys.argv[3]); d = json.load(open(f))
d[k] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - n * 86400 - 600)); json.dump(d, open(f, "w"))' "$1" "$2" "$3"
}
scan() { run /usr/local/sbin/vh-ct-update --scan-only > /dev/null 2>&1 || bad "vh-ct-update --scan-only failed"; }

SETUP=0
setup() {
  [[ $SETUP -eq 0 ]] || return 0
  SETUP=1
  hr "setup: snapshot 10-selftest, 08-defcon, the binary under test, the repositories"
  [[ -x $BIN ]] || { bad "no $BIN: cargo build --release in components/defcon"; return 1; }
  if [[ -n $(find components/defcon/src components/defcon/Cargo.toml -newer "$BIN" -print -quit) ]]; then
    bad "$BIN is older than components/defcon/src: cargo build --release first"; return 1
  fi
  "${LAB[@]}" restore 10-selftest 2>&1 | grep -v '%' | tail -n 1 | indent
  "${LAB[@]}" push > /dev/null
  "$HERE/lab-secrets.sh" > /dev/null
  local out want
  want=$(sha256sum "$BIN" | cut -d' ' -f1)
  # 08 with a copy of the lab config that pins the binary under test: 08 installs it as
  # production would (the pin may name a build the snapshot doesn't have yet)
  "$HERE/lab-put.sh" "$BIN" /usr/local/lib/vanityhost/defcon-under-test 0755 > /dev/null
  run sh -c 'sed -e "s|^binary_file *=.*|binary_file   = \"/usr/local/lib/vanityhost/defcon-under-test\"|" -e "s|^binary_sha256 *=.*|binary_sha256 = \"$1\"|" lab/lab.toml > $2' sh "$want" "$CFG"
  if ! out=$(run phases/08-defcon.sh -c "$CFG" apply 2>&1); then bad "08-defcon failed: $(grep FAIL <<<"$out" | head -n 2)"; return 1; fi
  [[ $(lm sh -c 'sha256sum < /usr/local/bin/defcon' | cut -d' ' -f1) == "$want" ]] && ok "logmon runs the binary under test" || bad "logmon's defcon isn't the binary under test"
  # the repositories: built on the host, published there (the host's index) and pushed into
  # www and logmon (their apt sources); 1.0-1 installed where the cases need it
  "$HERE/lab-put.sh" "$HERE/fixtures/updates-repo.sh" /root/updates-repo.sh 0755 > /dev/null
  run sh -c '/root/updates-repo.sh build && P=/root/t-upd/pkgs &&
    /root/updates-repo.sh publish sec $P/vh-lab-sec_1.0-1+deb13u1_all.deb &&
    /root/updates-repo.sh publish nonsec $P/vh-lab-nonsec_2.0-1_all.deb &&
    echo "deb [trusted=yes] file:/srv/t-sec trixie-security main" > /etc/apt/sources.list.d/t-lab.list' &&
    ok "local repositories built (Debian-Security and Debian labels)" || bad "the repository fixture failed"
  for c in www logmon; do
    run sh -c "incus exec $c -- rm -rf /srv/t-sec /srv/t-nonsec && incus file push -r -q /srv/t-sec /srv/t-nonsec $c/srv/ &&
      incus exec $c -- sh -c 'printf \"deb [trusted=yes] file:/srv/t-sec trixie-security main\\ndeb [trusted=yes] file:/srv/t-nonsec trixie-updates main\\n\" > /etc/apt/sources.list.d/t-lab.list' &&
      incus file push -q /root/t-upd/pkgs/vh-lab-sec_1.0-1_all.deb /root/t-upd/pkgs/vh-lab-nonsec_1.0-1_all.deb $c/root/ &&
      incus exec $c -- dpkg -i /root/vh-lab-sec_1.0-1_all.deb /root/vh-lab-nonsec_1.0-1_all.deb > /dev/null"
  done
  [[ $(ver www vh-lab-sec) == 1.0-1 && $(ver logmon vh-lab-sec) == 1.0-1 && $(ver www vh-lab-nonsec) == 1.0-1 ]] &&
    ok "vh-lab-sec 1.0-1 in www and logmon, vh-lab-nonsec 1.0-1 in www" || bad "fixture packages not installed"
}

case1() {
  hr "1. install"
  mark
  local out tf n
  out=$(run phases/12-updates.sh -c "$CFG" apply 2>&1) && ok "12-updates apply" || bad "12-updates apply: $(grep -E 'FAIL' <<<"$out" | head -n 3)"
  [[ $(run systemctl is-enabled vh-ct-update.timer) == enabled && $(run systemctl is-active vh-ct-update.timer) == active ]] &&
    ok "vh-ct-update.timer enabled and active" || bad "vh-ct-update.timer not enabled/active"
  out=$(run phases/12-updates.sh -c "$CFG" apply 2>&1 || true)
  grep -q 'done: 0 changed' <<<"$out" && ok "12-updates again: 0 changed" || bad "12-updates again: $(grep changed <<<"$out" | head -n 3)"
  n=0
  for c in www ns logmon canary znc honey; do
    [[ $(run incus exec "$c" -- systemctl is-enabled apt-daily.timer apt-daily-upgrade.timer 2>/dev/null | tr '\n' ' ') == "masked masked " ]] && n=$((n + 1))
  done
  [[ $n -eq 6 ]] && ok "apt timers masked in all 6 containers (honey too)" || bad "apt timers masked in $n of 6 containers"
  n=0
  for c in www ns znc logmon; do
    run incus exec "$c" -- sh -c 'grep -q "label=Debian-Security" /etc/apt/apt.conf.d/52security-only && grep -q "^#clear Unattended-Upgrade::Origins-Pattern;" /etc/apt/apt.conf.d/52security-only &&
      grep -q "Automatic-Reboot \"false\"" /etc/apt/apt.conf.d/52security-only && grep -q "restart} = .a." /etc/needrestart/conf.d/50-auto.conf &&
      command -v unattended-upgrade > /dev/null && command -v needrestart > /dev/null' && n=$((n + 1))
  done
  [[ $n -eq 4 ]] && ok "www, ns, znc, logmon: unattended-upgrades, needrestart, the drop-ins" || bad "drop-ins/packages in $n of 4"
  out=$(run incus exec www -- apt-config dump Unattended-Upgrade::Origins-Pattern)
  [[ $(grep -c 'Origins-Pattern::' <<<"$out") -eq 1 ]] && grep -q 'codename=trixie-security,label=Debian-Security\|codename=${distro_codename}-security,label=Debian-Security' <<<"$out" &&
    ok "apt's effective origins in www: Debian-Security only (Debian's defaults cleared)" || bad "effective origins: $(tr '\n' ' ' <<<"$out")"
  lm test -s "$OUTD/updates.json" && ok "updates.json in logmon (the first scan)" || bad "no updates.json in logmon"
  [[ $(jget "$U/updates.json" 'd["scan_only"]') == True && $(jget "$U/www.json" '"vh-lab-sec" in d["pending_packages"]') == True ]] &&
    ok "first scan: scan only, vh-lab-sec pending in www (host-side count)" || bad "first scan: $(jget "$U/www.json" 'd.get("pending_packages")')"
  [[ $(ver www vh-lab-sec) == 1.0-1 ]] && ok "the scan upgraded nothing" || bad "the scan upgraded vh-lab-sec"
  tf=$(mktemp)
  sed 's/^nat *=.*/nat = false/' lab/lab.toml > "$tf"
  python3 -I -B lib/config.py check "$tf" 2>&1 | grep -qE '^FAIL	config.updates.*apt_proxy' && ok "config.py FAILs [backnet].nat = false without apt_proxy" || bad "config.py accepted nat = false without a proxy"
  rm -f "$tf"
  out=$(run phases/10-selftest.sh -c "$CFG" apply --report-only 2>&1 || true)
  [[ $(grep -cE 'PASS +82-updates' <<<"$out") -eq 13 ]] && ! grep -qE 'FAIL +82-updates' <<<"$out" && ! grep -qE '^10-selftest +FAIL' <<<"$out" &&
    ok "self-test: 82-updates passes (13 checks), nothing fails" || bad "self-test: $(grep -E 'FAIL|82-updates' <<<"$out" | head -n 4 | tr '\n' ' ')"
  expect 11 "case 1"
}

case2() {
  hr "2. a security update applied by the timer"
  mark
  local boot n t0 inv0 inv1 i res0 res1 out
  # a service mapping the library vh-lab-sec ships: needrestart must restart it
  run incus exec www -- sh -c 'printf "[Service]\nExecStart=/usr/bin/python3 -c \"import ctypes, time; ctypes.CDLL(\x27/usr/lib/vh-lab/libvhlab.so.1\x27); time.sleep(10**9)\"\n" > /etc/systemd/system/vh-lab.service && systemctl daemon-reload && systemctl start vh-lab.service'
  sleep 2
  inv0=$(run incus exec www -- systemctl show -p InvocationID --value vh-lab.service)
  run incus exec www -- sh -c 'grep -q libvhlab /proc/$(systemctl show -p MainPID --value vh-lab.service)/maps' && ok "control: vh-lab.service maps libvhlab.so.1" || bad "vh-lab.service doesn't map the library"
  boot=$(run cat /proc/sys/kernel/random/boot_id)
  n=$(nlines "$HOSTNAME_" vh-updates); t0=$(vmnow)
  res0=$(run systemctl show -p ExecMainExitTimestampMonotonic --value vh-ct-update.service)
  # the timer fires by itself: a runtime drop-in, 5 s after the timer (re)starts
  run sh -c 'mkdir -p /run/systemd/system/vh-ct-update.timer.d && printf "[Timer]\nOnActiveSec=5s\n" > /run/systemd/system/vh-ct-update.timer.d/t.conf && systemctl daemon-reload && systemctl restart vh-ct-update.timer'
  for ((i = 0; i < 180; i++)); do
    res1=$(run systemctl show -p ExecMainExitTimestampMonotonic --value vh-ct-update.service)
    [[ $res1 != "$res0" && $(run systemctl is-active vh-ct-update.service || true) != activating ]] && break
    sleep 5
  done
  run sh -c 'rm -rf /run/systemd/system/vh-ct-update.timer.d && systemctl daemon-reload && systemctl restart vh-ct-update.timer'
  [[ $res1 != "$res0" ]] && ok "the timer ran vh-ct-update by itself ($(run systemctl show -p Result --value vh-ct-update.service))" || bad "vh-ct-update never ran from the timer (15 min)"
  [[ $(ver www vh-lab-sec) == 1.0-1+deb13u1 && $(ver logmon vh-lab-sec) == 1.0-1+deb13u1 ]] && ok "vh-lab-sec upgraded to 1.0-1+deb13u1 in www and logmon" || bad "vh-lab-sec: www $(ver www vh-lab-sec), logmon $(ver logmon vh-lab-sec)"
  [[ $(ver www vh-lab-nonsec) == 1.0-1 ]] && ok "vh-lab-nonsec still 1.0-1 (Label: Debian, not security: ignored)" || bad "vh-lab-nonsec upgraded to $(ver www vh-lab-nonsec)"
  [[ $(run cat /proc/sys/kernel/random/boot_id) == "$boot" ]] && ok "the host wasn't rebooted" || bad "the host rebooted"
  for c in www logmon; do
    run incus exec "$c" -- test -d /var/cache/apt/archives && [[ -z $(run incus exec "$c" -- find /var/cache/apt/archives -name '*.deb') ]] &&
      ok "$c: no .deb left in /var/cache/apt/archives" || bad "$c: .debs left in the apt cache"
  done
  out=$(ulog "$n")
  nonempty "the run's vh-updates lines" "$out"
  python3 -I -c '
import re, sys
roles = [m.group(2) for m in re.finditer(r"(APPLIED|OK|FAILED|BEHIND|SKIPPED) role=(\S+)", sys.stdin.read())]
auto = [r for r in roles if r in ("www", "ns", "znc", "logmon")]
sys.exit(0 if auto and auto[-1] == "logmon" and {"www", "ns", "znc"} <= set(auto[:-1]) else 1)' <<<"$out" &&
    ok "www, ns, znc reported before logmon (logmon last)" || bad "order: $(grep -oE 'role=\S+' <<<"$out" | tr '\n' ' ')"
  grep -qE 'APPLIED role=www pending=0 oldest_days=0 upgraded=[1-9]' <<<"$out" && ok "APPLIED role=www pending=0 upgraded>=1" || bad "no APPLIED line for www"
  lm python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); r = d["roles"]; sys.exit(0 if not d["scan_only"] and r["www"]["pending_security"] == 0 and r["logmon"]["pending_security"] == 0 and r["www"].get("last_applied") else 1)' "$OUTD/updates.json" &&
    ok "logmon's updates.json: www and logmon 0 pending, applied" || bad "updates.json in logmon not updated"
  inv1=$(run incus exec www -- systemctl show -p InvocationID --value vh-lab.service)
  [[ -n $inv0 && $inv1 != "$inv0" && $(run incus exec www -- systemctl is-active vh-lab.service) == active ]] &&
    ok "needrestart restarted vh-lab.service (new InvocationID, active)" || bad "vh-lab.service not restarted ($inv0 -> $inv1)"
  out=$(run phases/10-selftest.sh -c "$CFG" apply --report-only 2>&1 || true)
  ! grep -qE '^10-selftest +FAIL' <<<"$out" && grep -qE 'PASS +60-services: www' <<<"$out" && ok "self-test after the update: nothing fails (Caddy 2.6 healthy)" || bad "self-test after the update: $(grep -E '  FAIL  ' <<<"$out" | head -n 3 | tr '\n' ' ')"
  expect 12 "case 2"
}

case3() {
  hr "3. behind, decoys, host reboot"
  mark
  local n t0 out
  # a newer security version, held in www (so it stays pending), and the old one in honey
  run sh -c 'P=/root/t-upd/pkgs; /root/updates-repo.sh publish sec $P/vh-lab-sec_1.0-1+deb13u1_all.deb $P/vh-lab-sec_1.0-1+deb13u2_all.deb &&
    incus exec www -- rm -rf /srv/t-sec && incus file push -r -q /srv/t-sec www/srv/ && incus exec www -- apt-mark hold vh-lab-sec > /dev/null &&
    incus file push -q $P/vh-lab-sec_1.0-1_all.deb honey/root/ && incus exec honey -- dpkg -i /root/vh-lab-sec_1.0-1_all.deb > /dev/null'
  scan
  [[ $(jget "$U/www.json" '"vh-lab-sec" in d["pending_packages"]') == True && $(jget "$U/honey.json" '"vh-lab-sec" in d["pending_packages"]') == True ]] &&
    ok "pending: vh-lab-sec in www (held) and honey (no egress: counted from the host)" || bad "pending not seen: www $(jget "$U/www.json" 'd["pending_packages"]'), honey $(jget "$U/honey.json" 'd["pending_packages"]')"
  backdate "$U/www.json" pending_since 8; n=$(nlines "$HOSTNAME_" vh-updates); scan
  logged "$n" "BEHIND role=www pending=[0-9]+ oldest_days=8 threshold_days=7 escalate_days=14" && ok "8 d: BEHIND role=www" || bad "8 d: no BEHIND for www"
  out=$(replay "$n" "BEHIND role=www")
  grep -qE '^DEFCON 3 container-updates-behind +www' <<<"$out" && ok "replayed: DEFCON 3 container-updates-behind" || bad "replay: $(tr '\n' ' ' <<<"$out" | tail -c 200)"
  backdate "$U/www.json" pending_since 15; t0=$(vmnow); scan
  seen "$t0" 'rule .container-updates-behind. .* key .www.' && ok "15 d: DEFCON 2 container-updates-behind paged" || bad "15 d: no page"
  backdate "$U/honey.json" pending_since 10; n=$(nlines "$HOSTNAME_" vh-updates); scan
  logged "$n" "SKIPPED role=honey pending=[1-9][0-9]* oldest_days=10 reason=rebuild-only" && ! ulog "$n" | grep -q 'BEHIND role=honey' &&
    ok "honey 10 d: SKIPPED, no BEHIND (decoys: 35/60)" || bad "honey 10 d: $(ulog "$n" | grep honey)"
  backdate "$U/honey.json" pending_since 36; n=$(nlines "$HOSTNAME_" vh-updates); scan
  out=$(replay "$n" "BEHIND role=honey")
  grep -qE '^DEFCON 3 container-updates-behind +honey' <<<"$out" && ok "honey 36 d: DEFCON 3" || bad "honey 36 d: $(tr '\n' ' ' <<<"$out" | tail -c 200)"
  backdate "$U/honey.json" pending_since 61; t0=$(vmnow); scan
  seen "$t0" 'rule .container-updates-behind. .* key .honey.' && ok "honey 61 d: DEFCON 2 paged" || bad "honey 61 d: no page"
  run touch /run/reboot-required; scan
  backdate "$U/host.json" reboot_required_since 15; n=$(nlines "$HOSTNAME_" vh-updates); scan
  logged "$n" "REBOOT-PENDING role=host days=15 threshold_days=14" && ok "reboot required 15 d: REBOOT-PENDING" || bad "no REBOOT-PENDING"
  out=$(replay "$n" "REBOOT-PENDING")
  grep -qE '^DEFCON 3 host-reboot-pending' <<<"$out" && ok "replayed: DEFCON 3 host-reboot-pending" || bad "replay: $(tr '\n' ' ' <<<"$out" | tail -c 200)"
  run rm -f /run/reboot-required; scan
  [[ $(jget "$U/host.json" 'd["reboot_required"]') == False && $(jget "$U/host.json" 'd["reboot_required_since"]') == None ]] &&
    ok "rebooted (file gone): host.json cleared" || bad "host.json: $(jget "$U/host.json" 'd')"
  t0=$(vmnow)
  run incus exec www -- logger -p local6.info -t vh-updates "FAILED role=www stage=verify reason=forged"
  for ((n = 0; n < 15; n++)); do lm grep -q 'reason=forged' "$RDIR/www/vh-updates.log" 2>/dev/null && break; sleep 1; done
  lm grep -q 'reason=forged' "$RDIR/www/vh-updates.log" && ok "control: the forged line reached logmon (www/vh-updates.log)" || bad "the forged line never arrived"
  sleep 4
  journal "$t0" | grep -q 'rule .container-update-failed.' && bad "a forged FAILED from www paged" || ok "a forged FAILED from www: ignored"
  run incus exec www -- apt-mark unhold vh-lab-sec > /dev/null
  expect 12 "case 3"
}

case4() {
  hr "4. a failure doesn't stop the others"
  mark
  local n t0 out
  run incus exec znc -- systemctl stop znc.service
  n=$(nlines "$HOSTNAME_" vh-updates); t0=$(vmnow)
  run /usr/local/sbin/vh-ct-update > /dev/null 2>&1 || true
  logged "$n" "FAILED role=znc stage=verify reason=znc.service" && ok "znc down after the run: FAILED stage=verify" || bad "no FAILED stage=verify for znc"
  seen "$t0" 'rule .container-update-failed. .* key .znc.' && ok "DEFCON 2 container-update-failed paged (runbook anchor)" || bad "no container-update-failed page"
  journal "$t0" | grep -q 'docs/runbook.md#container-update-failed' && ok "the page names docs/runbook.md#container-update-failed" || bad "no runbook anchor"
  out=$(ulog "$n")
  [[ $(grep -cE '(APPLIED|OK) role=(www|ns|logmon) ' <<<"$out") -eq 3 ]] && [[ $(grep -oE '(APPLIED|OK|FAILED|BEHIND) role=(www|ns|znc|logmon)' <<<"$out" | tail -n 1) == *role=logmon ]] &&
    ok "www, ns, logmon still updated (3 lines), logmon last" || bad "after znc's failure: $(grep -oE '[A-Z]+ role=\S+' <<<"$out" | tr '\n' ' ')"
  run incus exec znc -- systemctl start znc.service
  expect 4 "case 4"
}

case5() {
  hr "5. canary and honey: counted, never moved"
  mark
  local n t0 cb ci hb out
  run sh -c 'incus file push -q /root/t-upd/pkgs/vh-lab-sec_1.0-1_all.deb canary/root/ && incus exec canary -- dpkg -i /root/vh-lab-sec_1.0-1_all.deb > /dev/null'
  cb=$(run incus config device get canary eth0 network); ci=$(run incus config device get canary eth0 ipv4.address); hb=$(run incus config device get honey eth0 network)
  n=$(nlines "$HOSTNAME_" vh-updates); t0=$(vmnow)
  run /usr/local/sbin/vh-ct-update > /dev/null 2>&1 || true
  logged "$n" "role=logmon" && ok "the run is in vh-updates.log" || bad "the run never reached logmon"
  [[ $(jget "$U/canary.json" 'd["pending_security"] >= 1 and "vh-lab-sec" in d["pending_packages"]') == True &&
     $(jget "$U/honey.json" 'd["pending_security"] >= 1 and "vh-lab-sec" in d["pending_packages"]') == True ]] &&
    ok "canary and honey: vh-lab-sec pending, counted from the host" || bad "decoys: canary $(jget "$U/canary.json" 'd["pending_packages"]'), honey $(jget "$U/honey.json" 'd["pending_packages"]')"
  [[ $(ver canary vh-lab-sec) == 1.0-1 && $(ver honey vh-lab-sec) == 1.0-1 ]] && ok "neither decoy was upgraded" || bad "a decoy was upgraded"
  [[ $(run incus config device get canary eth0 network) == "$cb" && $(run incus config device get canary eth0 ipv4.address) == "$ci" && $(run incus config device get honey eth0 network) == "$hb" ]] &&
    ok "canary ($cb $ci) and honey ($hb) not moved" || bad "a decoy moved"
  out=$(lm sh -c "grep -hE 'CANARY-OUT|HONEY-OUT' $RDIR/$HOSTNAME_/kernel.log 2>/dev/null | awk -v t=\$(date -u -d @$t0 +%Y-%m-%dT%H:%M:%S) '\$1 >= t'" || true)
  [[ -z $out ]] && ok "no CANARY-OUT / HONEY-OUT since the run started" || bad "egress from a decoy: ${out:0:200}"
  for c in canary honey; do
    run incus exec "$c" -- sh -c 'ss -ltn | grep -q LISTEN && ! test -e /root/.cache/pip' && ok "$c: listening, no pip cache" || bad "$c: not listening, or a pip cache"
  done
  expect 7 "case 5"
}

case6() {
  hr "6. the digest's updates section"
  mark
  local uj out want
  uj=$(mktemp)
  lm cat "$OUTD/updates.json" > "$uj"
  want=$(python3 -I -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["roles"]) + 1)' "$uj")
  out=$(python3 -I - "$uj" <<'PY'
import importlib.machinery, importlib.util, json, sys, time
ld = importlib.machinery.SourceFileLoader("vhd", "components/digest/vh-digest")
m = importlib.util.module_from_spec(importlib.util.spec_from_loader("vhd", ld)); ld.exec_module(m)
d = json.load(open(sys.argv[1]))
print("\n".join(m.updates_lines(d)))
d["checked_at"] = time.time() - 40 * 3600
print("\n".join(m.updates_lines(d)))
PY
)
  [[ $(grep -cE '^  (host|www|ns|znc|logmon|canary|honey) ' <<<"$out") -eq $want ]] && grep -q '^  host     reboot not required' <<<"$out" &&
    ok "digest: the host line plus one per role ($want lines)" || bad "digest: $(head -n 9 <<<"$out" | tr '\n' ' ')"
  grep -q '^\*\*updates: STALE (last check 40 h ago' <<<"$out" && ok "digest: 40 h old -> STALE" || bad "digest: no STALE"
  rm -f "$uj"
  expect 2 "case 6"
}

CASES=("$@"); [[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4 5 6)
for c in "${CASES[@]}"; do [[ $c =~ ^[1-6]$ ]] || { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }; done
for CASE in "${CASES[@]}"; do
  setup || break
  case_begin
  "case$CASE"
  case_end
done
hr "summary"
finish "test-container-updates: all passed (${CASES[*]})"
