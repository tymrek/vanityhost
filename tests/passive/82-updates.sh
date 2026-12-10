#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 82-updates: container security updates (12-updates), once it has run: the host timer, a
# check in the last 36 h, the containers' own apt timers masked in every container, the
# security-only drop-in in www/ns/znc/logmon, the digest's copy in logmon. Pending updates
# and a pending host reboot are reported (defcon alerts on their age), not failed here.
# Skipped when 12-updates hasn't run yet (or [updates].enabled = false).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
S=/var/lib/vanityhost/updates/updates.json
if ! grep -q '^12-updates ok' /var/lib/vanityhost/state 2>/dev/null || [[ ${VH_UPDATES_ENABLED:-1} != 1 ]]; then
  skip "12-updates hasn't run yet (or [updates].enabled = false)"; done_
fi
mark
# expected, from the config alone: timer, age, logmon's copy; per role the masks; per
# auto-updated role the drop-in
want=3
for r in $VH_ROLES; do want=$((want + 1)); case $r in www | ns | znc | logmon) want=$((want + 1)) ;; esac; done
[[ $(systemctl is-enabled vh-ct-update.timer 2>/dev/null) == enabled && $(systemctl is-active vh-ct-update.timer 2>/dev/null) == active ]] &&
  ok "vh-ct-update.timer enabled and active" || bad "vh-ct-update.timer not enabled/active"
age=$(python3 -I -c 'import json, sys, time; print(int((time.time() - json.load(open(sys.argv[1]))["checked_at"]) / 3600))' "$S" 2>/dev/null || echo "")
[[ -n $age && $age -le 36 ]] && ok "the last check is ${age} h old" || bad "no check in the last 36 h (${age:-none}): docs/runbook.md#updates-check-overdue"
for r in $VH_ROLES; do
  v="VH_CT_${r^^}"; c=${!v}
  m=$(for t in apt-daily.timer apt-daily-upgrade.timer; do incus exec "$c" -- systemctl is-enabled "$t" 2>/dev/null || true; done | tr '\n' ' ')
  [[ $m == "masked masked " ]] && ok "$r: the container's apt timers are masked" || bad "$r: apt timers: $m(the host drives updates: phases/12-updates.sh apply)"
  case $r in www | ns | znc | logmon)
    incus exec "$c" -- grep -q 'label=Debian-Security' /etc/apt/apt.conf.d/52security-only 2>/dev/null &&
      incus exec "$c" -- grep -q 'Automatic-Reboot "false"' /etc/apt/apt.conf.d/52security-only 2>/dev/null &&
      ok "$r: security-only, no-reboot drop-in" || bad "$r: no security-only drop-in"
    ;;
  esac
done
r=$(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
p = {k: v["pending_security"] for k, v in d["roles"].items() if v["pending_security"]}
print(", ".join(f"{k} {v}" for k, v in p.items()) or "none", "|", "yes" if d["host"]["reboot_required"] else "no")' "$S" 2>/dev/null || echo "? | ?")
echo "      $AREA: pending security updates: ${r%% |*}; host reboot required: ${r##*| }"
ct logmon test -f "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/updates.json" && ok "the digest's copy is in logmon" || bad "no updates.json in logmon's out_dir"
expect "$want" "82-updates"
done_
