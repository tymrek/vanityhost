#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# test-log-loss.sh: no forwarded line is lost when logmon goes away (third list item 3, the
# 3c-gpasswd-A line that once never arrived). Numbered lines (logger -t vh-losstest) are sent
# from a container and from the host while logmon is disturbed; every number must arrive in
# logmon's remote tree, each once. The rows say how late the last one was.
#
# usage: lab/test-log-loss.sh [--no-restore] [CASE...]   CASE = 1 2 3 4 (default: all)
#   1  baseline: 200 lines from www, nothing disturbed
#   2  logmon's rsyslog restarted after line 50
#   3  the logmon container restarted after line 50 (down for its whole boot)
#   4  the host's clock stepped 120 s forward after line 50, as lab restores do (and back)
# Each case sends from www and from the host (two senders, 200 lines each, ~20/s).
# auth.info: a forwarded facility ([logging.forward]). The lines are unknown to defcon (unknown-log-program, DEFCON 3, once per sender; the lab's
# defcon is dry-run).
#
# Exit: 0 every line arrived · 1 a line lost or duplicated, or a check couldn't run · 2 usage.
# shellcheck disable=SC2015,SC2016  # "A && ok || bad" (ok always succeeds); single quotes expand in the VM
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
LAB=("$HERE/vbox-lab.sh")
cd "$ROOT"
run() { "${LAB[@]}" run "$@"; }
# shellcheck source=lab/testlib.sh
. "$HERE/testlib.sh"
RESTORE=1
CASES=()
for a in "$@"; do
  case $a in --no-restore) RESTORE=0 ;; [1-4]) CASES+=("$a") ;; *) sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
done
[[ ${#CASES[@]} -gt 0 ]] || CASES=(1 2 3 4)
read -r LM RD HOSTNAME < <(python3 -I -c '
import tomllib; c = tomllib.load(open("lab/lab.toml", "rb"))
print(c["roles"]["logmon"].get("name", "logmon"), c["logging"]["remote_dir"].rstrip("/"), c["host"]["hostname"])')
N=200

if [[ $RESTORE -eq 1 ]]; then
  hr "restore 10-selftest"
  "${LAB[@]}" restore 10-selftest 2>&1 | grep -v '%' || true
fi
"${LAB[@]}" push >/dev/null

# one VM-side script: send N numbered lines from www and the host in parallel, disturb logmon
# after line 50, then wait (up to 120 s) until every number is on logmon; print a summary
VMS=$(mktemp)
trap 'rm -f "$VMS"; testlib_exit' EXIT
cat > "$VMS" <<'VM'
#!/usr/bin/env bash
set -uo pipefail
case_=$1 N=$2 LM=$3 RD=$4 HOST=$5
rid=r$case_-$(date +%s)
send() { # WHERE: www or host
  local i
  for ((i = 1; i <= N; i++)); do
    if [[ $1 == host ]]; then logger -p auth.info -t vh-losstest "seq=$i run=$rid from=host"
    else incus exec www -- logger -p auth.info -t vh-losstest "seq=$i run=$rid from=www"; fi
    if [[ $i -eq 50 && $1 == host ]]; then disturb & fi
    sleep 0.05
  done
  wait   # the disturbance (started by the host sender) finishes before the counting
}
disturb() {
  case $case_ in
    2) incus exec "$LM" -- systemctl restart rsyslog.service; echo "disturb: logmon rsyslog restarted" ;;
    3) incus restart "$LM"; echo "disturb: logmon container restarted" ;;
    4) date -s "+120 seconds" >/dev/null; echo "disturb: host clock +120 s"; sleep 20; date -s "-120 seconds" >/dev/null; echo "disturb: host clock back" ;;
  esac
}
t0=$(date +%s)
send www & a=$!
send host & b=$!
wait "$a" "$b"
sent=$(date +%s)
count() { # FROM: distinct seqs and total lines for this run from that sender
  incus exec "$LM" -- sh -c "cat '$RD'/*/vh-losstest.log 2>/dev/null" | grep -F "run=$rid from=$1" |
    sed -n 's/.*seq=\([0-9]*\) .*/\1/p' | sort -n | awk 'BEGIN{u=0;t=0} {t++; if (!s[$1]++) u++} END{print u, t}'
}
for ((w = 0; w < 60; w++)); do
  read -r uw tw < <(count www); read -r uh th < <(count host)
  [[ $uw -ge $N && $uh -ge $N ]] && break
  sleep 2
done
echo "RESULT www $uw $tw host $uh $th after $(( $(date +%s) - sent )) s (run $rid, $((sent - t0)) s sending)"
for f in www host; do
  incus exec "$LM" -- sh -c "cat '$RD'/*/vh-losstest.log 2>/dev/null" | grep -F "run=$rid from=$f" |
    sed -n 's/.*seq=\([0-9]*\) .*/\1/p' | sort -n -u > "/tmp/got-$f"
  missing=$(seq 1 "$N" | comm -23 - "/tmp/got-$f" | tr '\n' ' ' | cut -c1-200)
  [[ -n $missing ]] && echo "MISSING $f: $missing"
done
# where the lines are filed: the sender's real name, never another's
incus exec "$LM" -- sh -c "grep -l 'run=$rid' '$RD'/*/vh-losstest.log" | sed "s|$RD/||" | tr '\n' ' ' | sed 's/^/FILED /'; echo
VM
"$ROOT/lab/lab-put.sh" "$VMS" /root/vh-losstest.sh >/dev/null

desc=([1]="baseline" [2]="logmon's rsyslog restarted" [3]="logmon container restarted" [4]="host clock stepped +120 s and back")
for c in "${CASES[@]}"; do
  CASE=$c; case_begin
  hr "case $c: ${desc[$c]}"
  out=$(run bash /root/vh-losstest.sh "$c" "$N" "$LM" "$RD" "$HOSTNAME" 2>&1) || true
  printf '%s\n' "$out" | sed 's/^/    /'
  res=$(grep '^RESULT' <<<"$out" || true)
  nonempty "case $c result" "$res" || { case_end; continue; }
  read -r _ _ uw tw _ uh th _ secs _ <<<"$res"
  [[ $uw -eq $N ]] && ok "www: all $N lines arrived (${secs} s after the last was sent)" || bad "www: $uw of $N lines arrived"
  [[ $uh -eq $N ]] && ok "host: all $N lines arrived" || bad "host: $uh of $N lines arrived"
  [[ $tw -eq $uw && $th -eq $uh ]] && ok "no line arrived twice" || bad "duplicates: www $tw lines for $uw numbers, host $th for $uh"
  grep -q "^FILED .*www/vh-losstest.log" <<<"$out" && grep -q "^FILED .*$HOSTNAME/vh-losstest.log" <<<"$out" &&
    ! grep -qE "^FILED .*(^| )(honey|canary|ns|znc)/" <<<"$out" &&
    ok "filed under the senders' own names (www, $HOSTNAME)" || bad "filed wrongly: $(grep '^FILED' <<<"$out")"
  case_end
done
finish "test-log-loss"
