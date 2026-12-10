#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-integrity.sh: 14-integrity's AIDE side in the lab (docs/security-review.md §2b, SR-05),
# with real file changes, never forged vh-aide lines. The auditd side (real writes on the
# host and inside www and logmon, a rule change while locked, a phase's planned change) is
# rows 4-*, 14-* and 10-cron of the coverage harness (lab/test-coverage.sh).
# Needs a lab VM where 14-integrity has run (defcon --dry-run).
#
# usage: lab/test-integrity.sh
#   1  install: 14-integrity again changes nothing; rules locked; vh-aide.timer at the
#      configured time; Nice 19 / idle I/O; the database 0600 root in a 0700 directory
#   2  dpkg-verified: a package's binary in www modified, baselined, then restored to the
#      package's bytes -> ACCEPTED reason=dpkg-verified, no CHANGED, defcon pages nothing
#   3  dpkg-mismatch: the same binary modified -> CHANGED reason=dpkg-mismatch -> defcon
#      aide-diff DEFCON 2; the next run is quiet (re-baselined: it pages once)
#   4  not a package's file: a new file in ns's /usr/local/bin -> CHANGED reason=not-dpkg;
#      removed -> CHANGED change=removed
#   5  a planted link: www's /etc/sudoers.d/vc -> the host's /etc/shadow: reported as a link
#      (type-l), nothing of the host file read (no checksum of it in AIDE's output)
#   6  aide.json in logmon's out_dir (the digest's copy) with the last run's counts
# Exit: 0 every case passed · 1 a case failed.

# shellcheck disable=SC2015,SC2016  # "A && ok || bad"; single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
cd "$ROOT"
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
run() { "$HERE/vbox-lab.sh" run "$@"; }
lm() { run incus exec logmon -- "$@"; }
journal() { lm sh -c "journalctl -u defcon --since @$1 -o cat --no-pager"; }
seen() { local i; for ((i = 0; i < 30; i++)); do journal "$1" 2>/dev/null | grep -qE -- "$2" && return 0; sleep 2; done; return 1; }
check() { run /usr/local/sbin/vh-aide --check --print 2>&1; }
F=/usr/bin/tac   # coreutils: in every container

CASE=1; hr "1 install"; case_begin
out=$(run phases/14-integrity.sh -c lab/lab.toml apply 2>&1)
grep -q 'done: 0 changed' <<<"$out" && ok "14-integrity again: 0 changed" || bad "14-integrity again changed something: $(grep -E 'changed  |WARN' <<<"$out" | head -5)"
run auditctl -s | grep -qx 'enabled 2' && ok "audit rules locked" || bad "audit rules not locked"
want=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb")).get("integrity",{}).get("aide_time","04:30"))')
run systemctl cat vh-aide.timer | grep -qx "OnCalendar=\*-\*-\* $want:00" && ok "vh-aide.timer at $want" || bad "vh-aide.timer not at $want"
run systemctl show -p Nice -p IOSchedulingClass vh-aide.service | tr '\n' ' ' | grep -q 'Nice=19 IOSchedulingClass=idle\|IOSchedulingClass=idle Nice=19\|Nice=19 IOSchedulingClass=3' &&
  ok "vh-aide.service: Nice 19, idle I/O" || bad "vh-aide.service priorities: $(run systemctl show -p Nice -p IOSchedulingClass vh-aide.service | tr '\n' ' ')"
[[ $(run stat -c '%a %U' /var/lib/aide /var/lib/aide/vh-aide.db | tr '\n' ' ') == "700 root 600 root " ]] && ok "database 0600 root in 0700 root" || bad "database permissions: $(run stat -c '%n %a %U' /var/lib/aide /var/lib/aide/vh-aide.db | tr '\n' ' ')"
case_end

CASE=2; hr "2 dpkg-verified"; case_begin
run incus exec www -- sh -c "cp -p $F /root/vc-orig && printf x >> $F"
run /usr/local/sbin/vh-aide --accept lab-test >/dev/null
run incus exec www -- sh -c "cat /root/vc-orig > $F"
t0=$(run date +%s); out=$(check)
grep -q "ACCEPTED where=www path=$F change=changed reason=dpkg-verified" <<<"$out" && ok "restored to the package's bytes: ACCEPTED dpkg-verified" || bad "no ACCEPTED dpkg-verified for $F: $(grep -E "$F|OK|FAILED" <<<"$out" | head -3)"
grep -q "CHANGED where=www path=$F" <<<"$out" && bad "$F also CHANGED" || ok "not CHANGED"
sleep 20; journal "$t0" | grep -q "aide-diff.*www:$F" && bad "defcon paged aide-diff for a dpkg-verified file" || ok "defcon: no aide-diff for it"
case_end

CASE=3; hr "3 dpkg-mismatch"; case_begin
run incus exec www -- sh -c "printf y >> $F"
t0=$(run date +%s); out=$(check)
grep -q "CHANGED where=www path=$F change=changed reason=dpkg-mismatch" <<<"$out" && ok "modified: CHANGED dpkg-mismatch" || bad "no CHANGED dpkg-mismatch: $(grep -E "$F|OK|FAILED" <<<"$out" | head -3)"
seen "$t0" "DEFCON 2 aide-diff.*www.*$F" && ok "defcon: DEFCON 2 aide-diff" || bad "defcon: no DEFCON 2 aide-diff for $F"
out=$(check)
grep -q "path=$F" <<<"$out" && bad "the next run reports $F again (not re-baselined)" || ok "the next run is quiet: it paged once"
run incus exec www -- sh -c "cat /root/vc-orig > $F && rm -f /root/vc-orig"; run /usr/local/sbin/vh-aide --accept lab-test >/dev/null
case_end

CASE=4; hr "4 not a package's file"; case_begin
run incus exec ns -- sh -c 'echo "#!/bin/sh" > /usr/local/bin/vc-x && chmod 755 /usr/local/bin/vc-x'
out=$(check)
grep -q "CHANGED where=ns path=/usr/local/bin/vc-x change=added reason=not-dpkg" <<<"$out" && ok "new file: CHANGED not-dpkg" || bad "no CHANGED not-dpkg: $(grep -E 'vc-x|OK|FAILED' <<<"$out" | head -3)"
run incus exec ns -- rm -f /usr/local/bin/vc-x
out=$(check)
grep -q "CHANGED where=ns path=/usr/local/bin/vc-x change=removed reason=removed" <<<"$out" && ok "removed: CHANGED removed" || bad "no CHANGED removed: $(grep -E 'vc-x|OK|FAILED' <<<"$out" | head -3)"
case_end

CASE=5; hr "5 a planted link"; case_begin
run incus exec www -- ln -s /etc/shadow /etc/sudoers.d/vc
hsum=$(run sh -c 'sha256sum /etc/shadow | cut -d" " -f1')
out=$(run sh -c 'aide -c /etc/aide/vh-aide.conf --check 2>&1 || true')
grep -q 'sudoers.d/vc' <<<"$out" && ok "AIDE sees the link" || bad "AIDE doesn't list the link"
b64=$(python3 -I -c 'import base64,sys; print(base64.b64encode(bytes.fromhex(sys.argv[1])).decode()[:24])' "$hsum")
grep -qF "$b64" <<<"$out" && bad "the host's /etc/shadow checksum is in AIDE's output: the link was followed" || ok "no checksum of the host's /etc/shadow: the link wasn't followed"
out=$(check)
grep -q "CHANGED where=www path=/etc/sudoers.d/vc change=added reason=type-l" <<<"$out" && ok "vh-aide: CHANGED type-l" || bad "vh-aide: $(grep -E 'sudoers.d/vc|OK|FAILED' <<<"$out" | head -3)"
run incus exec www -- rm -f /etc/sudoers.d/vc; run /usr/local/sbin/vh-aide --accept lab-test >/dev/null
case_end

CASE=6; hr "6 the digest's copy"; case_begin
od=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml","rb")).get("defcon",{}).get("out_dir","/var/spool/logmon/defcon"))')
j=$(lm cat "$od/aide.json" 2>/dev/null || true)
python3 -I -c 'import json,sys,time; d=json.loads(sys.argv[1]); assert d["mode"]=="check" and time.time()-d["checked_at"]<3600 and "paged" in d' "$j" 2>/dev/null &&
  ok "aide.json in logmon: the last check's counts" || bad "aide.json in logmon missing or stale: ${j:0:120}"
case_end

finish "test-integrity"
