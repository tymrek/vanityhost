#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# idempotency-check.sh: run a phase in the lab VM and prove the run changed nothing.
#
# usage: lab/idempotency-check.sh PHASE [ARGS...]     e.g. lab/idempotency-check.sh 01-base
#        lab/idempotency-check.sh install [ARGS...]   the whole ./install.sh (every phase)
#
# Runs (as root, in the VM, via lab/vbox-lab.sh run):
#   before: a marker file, the InvocationID and start timestamps of ssh, systemd-timesyncd,
#           rsyslog, nftables, wg-quick@wg0 and incus
#   then:   phases/PHASE.sh -c lab/lab.toml ARGS...   (VH_LAB_CFG=lab/gen-a.toml: another config in the VM)
#   after:  every file under /etc, /var/lib/vanityhost and /usr/local newer than the
#           marker; the same unit data; ssh's journal since the marker
# Every probe must answer (an empty answer from a probe that failed is a FAIL, not "nothing
# changed"). Passes when the phase reports "0 changed", no file is newer than the marker, no unit
# was restarted, ssh logged no reload, and (once Incus is installed) incus-user.socket and
# incus-user.service are masked and inactive before and after the run.
#
# Exit: 0 idempotent · 1 something changed · 2 usage.

# shellcheck disable=SC2016,SC2001  # single quotes expand in the VM, not here; sed indents multi-line output
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $# -ge 1 ]] || { sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2; exit 2; }
P=$1; shift
LAB=("$HERE/vbox-lab.sh")

units() {
  "${LAB[@]}" run bash -c 'for u in ssh systemd-timesyncd rsyslog nftables wg-quick@wg0 incus; do
    printf "%s %s %s\n" "$u" "$(systemctl show -p InvocationID --value "$u")" \
      "$(systemctl show -p ExecMainStartTimestampMonotonic --value "$u")"; done'
}

# settle first: a reload done by the run before this one (same second) isn't this run's
"${LAB[@]}" run bash -c 'sleep 2; rm -f /run/vh-marker && touch /run/vh-marker && date +%s > /run/vh-marker-ts'
masks() {
  "${LAB[@]}" run bash -c 'command -v incus >/dev/null || { echo "no incus"; exit 0; }
    for u in incus-user.socket incus-user.service; do echo "$u $(systemctl is-enabled "$u" 2>/dev/null || true) $(systemctl is-active "$u" 2>/dev/null || true)"; done'
}
masks_before=$(masks)
before=$(units)
sleep 2
if [[ $P == install ]]; then   # the whole install: ./install.sh, every phase must report "done: 0 changed"
  out=$("${LAB[@]}" run ./install.sh -c "${VH_LAB_CFG:-lab/lab.toml}" "$@") || { echo "$out"; echo "idempotency: install.sh failed" >&2; exit 1; }
else
  out=$("${LAB[@]}" run "phases/$P.sh" -c "${VH_LAB_CFG:-lab/lab.toml}" "$@") || { echo "$out"; echo "idempotency: $P failed" >&2; exit 1; }
fi
echo "$out"
after=$(units)
masks_after=$(masks)
# each probe ends with a sentinel: an empty answer from a probe that didn't run is not "nothing"
newer=$("${LAB[@]}" run bash -c 'test -e /run/vh-marker && find /etc /var/lib/vanityhost /usr/local -xdev -newer /run/vh-marker -print 2>/dev/null; echo "VH-END=$?"')
reloads=$("${LAB[@]}" run bash -c 'j=$(journalctl -u ssh --since "@$(cat /run/vh-marker-ts)" -o cat --no-pager) || exit 1; grep -ciE "reload|restart|stopp|start" <<<"$j" || true')

ok=1
echo; echo "--- idempotency evidence for $P"
if grep -E "  done: " <<<"$out" | grep -qvE "done: 0 changed"; then
  echo "phase summary:      CHANGES REPORTED"; grep -E "  done: " <<<"$out" | grep -vE "done: 0 changed" | sed 's/^/  /'; ok=0
elif grep -qE "done: 0 changed" <<<"$out"; then echo "phase summary:      0 changed$([[ $P == install ]] && echo " (every phase)")"
else echo "phase summary:      no summary line"; ok=0; fi
if [[ $(tail -n 1 <<<"$newer") != VH-END=0 ]]; then echo "files newer than marker: COULDN'T LOOK (no marker, or find failed)"; ok=0
elif [[ $(wc -l <<<"$newer") -eq 1 ]]; then echo "files newer than marker under /etc /var/lib/vanityhost /usr/local: none"
else echo "files newer than marker:"; sed '$d; s/^/  /' <<<"$newer"; ok=0; fi
if ! grep -qE '^ssh [0-9a-f]{32} [0-9]+$' <<<"$before" || ! grep -qE '^ssh [0-9a-f]{32} [0-9]+$' <<<"$after"; then
  echo "units: COULDN'T READ ssh's InvocationID (before: '$(head -n 1 <<<"$before")')"; ok=0
elif [[ $before == "$after" ]]; then echo "units (InvocationID, main start): unchanged"; sed 's/^/  /' <<<"$after"
else echo "units CHANGED:"; diff <(echo "$before") <(echo "$after") || true; ok=0; fi
echo "ssh journal since marker (reload/restart/start/stop lines): ${reloads:-UNREADABLE}"
[[ $reloads =~ ^[0-9]+$ && $reloads -eq 0 ]] || ok=0
if [[ $masks_after == "no incus" ]]; then echo "incus-user units: Incus not installed"
else
  echo "incus-user units (enabled, active), before -> after:"
  paste -d'|' <(echo "$masks_before") <(echo "$masks_after") | sed 's/|/  ->  /; s/^/  /'
  # masked and inactive both before and after: the phase keeps them masked and doesn't
  # touch them on a second run
  bad_mask=$(printf '%s\n%s\n' "$masks_before" "$masks_after" | awk '$2 != "masked" || $3 == "active"')
  [[ -z $bad_mask ]] || { echo "incus-user units NOT masked/inactive"; ok=0; }
fi
[[ $ok -eq 1 ]] && { echo "RESULT: $P is idempotent"; exit 0; }
echo "RESULT: $P changed something on the second run"; exit 1
