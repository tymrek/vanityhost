#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-coverage.sh: the real-event coverage harness (docs/security-review.md §1) in the lab,
# from snapshot 10-selftest with the pinned defcon (lab.toml) in --dry-run.
#   1. From crash, events that must come from outside (route-guarded): a probe of a closed
#      port on the host's public address (telescope), GET /.env on www (web-probe), an FTP
#      login on the honeypot (honey-login), DNS to ns from a non-secondary (dropped).
#   2. In the VM: `phases/10-selftest.sh coverage` (tests/coverage/coverage.sh): every other
#      row, each a real event followed from the source's journal to logmon to defcon.
#   3. The results table: lab/coverage-results.md (git-ignored; copied into the doc by hand).
# usage: lab/test-coverage.sh [--no-restore]
# Exit: 0 every row as expected (covered rows covered, gaps confirmed) · 1 a row failed · 2 usage.
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
cd "$ROOT"
LAB=("$HERE/vbox-lab.sh")
CFG=lab/lab.toml
RESTORE=1
case ${1:-} in --no-restore) RESTORE=0 ;; "") ;; *) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
run() { "${LAB[@]}" run "$@"; }
read -r HOSTIP WWWPUB HONEYPUB NSPUB DOMAIN SITE < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb")); r = c["roles"]; d = c["site"]["domain"]; k = c["site"].get("canonical", "")
print(c["uplink"]["host_ip"], r["www"]["public_ip"], r["honey"]["public_ip"], r["ns"]["public_ip"], d, f"{k}.{d}" if k else d)')
"$HERE/route-guard.sh" "$HOSTIP" "$WWWPUB" "$HONEYPUB" "$NSPUB" > /dev/null || { echo "test-coverage: route guard refused a target" >&2; exit 3; }
SRC=$(ip -4 route get "$HOSTIP" | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
if [[ $RESTORE -eq 1 ]]; then
  "${LAB[@]}" restore 10-selftest 2>&1 | grep -v '%' | tail -n 1
  "${LAB[@]}" push > /dev/null
  "$HERE/lab-secrets.sh" > /dev/null
  "$HERE/lab-defcon.sh" > /dev/null
  run phases/08-defcon.sh -c "$CFG" apply 2>&1 | tail -n 1
else
  "${LAB[@]}" push > /dev/null
fi
TAG="vcx$$"
PORT=$((40000 + $$ % 20000))
T0=$(($(date +%s) - 2))
echo "== outside events from $SRC"
timeout 4 bash -c "exec 3<>/dev/tcp/$HOSTIP/$PORT" 2>/dev/null || true
curl -sk -m 8 -o /dev/null --resolve "$SITE:443:$WWWPUB" "https://$SITE/.env?$TAG-www" || true
[[ $SITE == "$DOMAIN" ]] || curl -sk -m 8 -o /dev/null --resolve "$DOMAIN:443:$WWWPUB" "https://$DOMAIN/.env?$TAG-apex" || true
curl -s -m 8 -o /dev/null --resolve "$SITE:80:$WWWPUB" "http://$SITE/.env?$TAG-http" || true
timeout 8 bash -c "exec 3<>/dev/tcp/$HONEYPUB/21; head -c 20 <&3 >/dev/null; printf 'USER $TAG-ftp\r\nPASS x\r\n' >&3; sleep 2" 2>/dev/null || true
dig +time=2 +tries=1 @"$NSPUB" "$DOMAIN" SOA > /dev/null 2>&1 || true
# control: the outside events reached logmon before the rows look for them (else a FAIL there
# can't tell "not sent" from "lost later")
landed=""
RD=$(python3 -I -c 'import tomllib; print(tomllib.load(open("lab/lab.toml", "rb"))["logging"]["remote_dir"])')
for _ in $(seq 15); do
  landed=$(run sudo -n incus exec logmon -- sh -c "grep -l -- '$TAG' $RD/*/*.log 2>/dev/null" 2>/dev/null | tr -d '\r' | sed "s#^$RD/##" | sort | tr '\n' ' ' || true)
  [[ $landed == *caddy-access* && $landed == *opencanary* ]] && break
  sleep 2
done
echo "== outside events on logmon now: ${landed:-none}"
echo "== the rows, in the VM"
rc=0
run env VH_COVERAGE_LAB=1 VH_COVERAGE_EXT_T0="$T0" VH_COVERAGE_EXT_SRC="$SRC" VH_COVERAGE_EXT_PORT="$PORT" VH_COVERAGE_EXT_TAG="$TAG" \
  phases/10-selftest.sh -c "$CFG" coverage || rc=1
OUTMD=lab/coverage-results.md
{ echo "| Row | Real event | Expected | Emitted (program(facility)) | On logmon | defcon (replay) | Result |"
  echo "|---|---|---|---|---|---|---|"
  run cat /run/vanityhost-coverage.tsv | awk -F'\t' '{ printf "| %s | %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6, $7 }'
} > "$OUTMD"
echo "== $(($(wc -l < "$OUTMD") - 2)) rows -> $OUTMD"
[[ $(($(wc -l < "$OUTMD") - 2)) -ge 40 ]] || { echo "FAIL  only $(($(wc -l < "$OUTMD") - 2)) rows recorded (expected 40+)"; rc=1; }
[[ $rc -eq 0 ]] && echo "test-coverage: every row as expected" || echo "test-coverage: FAILED"
exit $rc
