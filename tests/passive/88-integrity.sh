#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 88-integrity: file watches and AIDE (14-integrity), when it has run: auditd active, the
# rules locked (-e 2) and the loaded watches equal to the installed rules file (else a
# reboot is pending: docs/sysop.md#changing-the-audit-rules), every tree in the rules, the
# syslog plugin on, nothing lost, the AIDE timer and database, a recent AIDE run, the
# digest's copy in logmon. Skipped when 14-integrity hasn't run yet.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
RULES=/etc/audit/rules.d/50-vanityhost.rules
if ! grep -q '^14-integrity ok' /var/lib/vanityhost/state 2>/dev/null; then skip "14-integrity hasn't run yet (or [integrity].enabled = false)"; done_; fi
mark
[[ $(systemctl is-active auditd 2>/dev/null) == active ]] && ok "auditd active" || bad "auditd not active (docs/runbook.md#auditd-stopped)"
st=$(auditctl -s 2>/dev/null)
grep -qx 'enabled 2' <<<"$st" && ok "audit rules locked (enabled 2)" || bad "audit rules not locked: $(grep '^enabled' <<<"$st") (docs/runbook.md#audit-locked-change)"
lost=$(awk '$1 == "lost" {print $2}' <<<"$st")
[[ ${lost:-x} == 0 ]] && ok "no audit records lost" || bad "audit records lost: ${lost:-unknown} (backlog too small or auditd stalled)"
loaded=$(auditctl -l 2>/dev/null | grep -c '^-w ' || true)
if [[ $loaded -gt 0 && $(auditctl -l | grep '^-w ' | sort) == "$(grep '^-w ' "$RULES" | sort)" ]]; then ok "$loaded watches loaded = $RULES"
else bad "the loaded watches ($loaded) differ from $RULES: a reboot is pending (docs/sysop.md#changing-the-audit-rules)"; fi
n=0; miss=""
for r in host $VH_ROLES canary; do
  c=$([[ $r == host ]] && echo host || ctname "$r")
  grep -q -- "-k vh-accounts:$c\$" "$RULES" && n=$((n + 1)) || miss+=" $c"
done
[[ -z $miss ]] && ok "every tree is watched ($n: host and each container)" || bad "trees without watches:$miss"
grep -qx 'active = yes' /etc/audit/plugins.d/syslog.conf && ok "the syslog plugin is on (records reach logmon)" || bad "audispd's syslog plugin is off: nothing reaches defcon"
[[ $(systemctl is-enabled vh-aide.timer 2>/dev/null) == enabled && $(systemctl is-active vh-aide.timer 2>/dev/null) == active ]] &&
  ok "vh-aide.timer enabled and active" || bad "vh-aide.timer not enabled/active (docs/runbook.md#aide-overdue)"
[[ -f /var/lib/aide/vh-aide.db && $(stat -c '%a %U' /var/lib/aide/vh-aide.db) == "600 root" ]] && ok "the AIDE database exists (0600 root)" || bad "no AIDE database, or not 0600 root"
age=$(( ( $(date +%s) - $(stat -c %Y /var/lib/aide/vh-aide.db 2>/dev/null || echo 0) ) / 3600 ))
[[ $age -le 26 ]] && ok "AIDE baseline ${age} h old" || bad "AIDE baseline ${age} h old: no run for over a day (docs/runbook.md#aide-overdue)"
ct logmon test -f "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/aide.json" && ok "the digest's copy is in logmon" ||
  { [[ -f /var/lib/vanityhost/aide.json ]] && bad "no aide.json in logmon's out_dir" || ok "no AIDE run yet beyond the first database (aide.json comes with it)"; }
expect 10 "88-integrity"
done_
