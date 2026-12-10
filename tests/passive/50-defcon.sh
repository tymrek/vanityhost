#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 50-defcon: defcon runs the pinned binary with a configuration it accepts, and its
# heartbeat (what crash's dead-man switch reads) is fresh.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
ct logmon systemctl is-active --quiet defcon && ok "defcon running" || bad "defcon not running"
[[ $(ct logmon sh -c 'sha256sum < /usr/local/bin/defcon' | cut -d' ' -f1) == "${VH_DEFCON_BINARY_SHA256:-x}" ]] &&
  ok "defcon binary = the pinned sha256" || bad "defcon binary isn't the pinned one"
ct logmon runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /dev/null >/dev/null 2>&1 &&
  ok "defcon accepts /etc/defcon/defcon.toml" || bad "defcon rejects its configuration"
lvl=$(ct logmon cat "$VH_DEFCON_STATE_DIR/level" 2>/dev/null)
[[ $lvl =~ ^[1-5]$ ]] && ok "current DEFCON level: $lvl" || bad "no DEFCON level file"
ct logmon systemctl start defcon-heartbeat.service >/dev/null 2>&1 || true
age=$(( $(date +%s) - $(ct logmon stat -c %Y "$VH_DEFCON_OUT_DIR/heartbeat" 2>/dev/null || echo 0) ))
[[ $age -lt 300 ]] && ok "defcon heartbeat fresh (${age}s)" || bad "defcon heartbeat ${age}s old"
# SR-17: the pull user reads the summaries (positive control: the heartbeat) and nothing of
# defcon's: not the alerts file (webhook, ntfy topic), and it is in no group but its own
pu=${VH_DEFCON_PULL_USER:-spool}
if [[ -z ${VH_DEFCON_PULL_AUTHORIZED_KEYS_FILE:-} ]]; then skip "no defcon pull user configured"
elif ! ct logmon id -u "$pu" >/dev/null 2>&1; then bad "pull user $pu missing"
else
  ct logmon runuser -u "$pu" -- test -r "$VH_DEFCON_OUT_DIR/heartbeat" &&
    ok "$pu reads $VH_DEFCON_OUT_DIR/heartbeat" || bad "$pu can't read the summaries in $VH_DEFCON_OUT_DIR"
  ct logmon test -f "$VH_SECRETS_ALERTS_FILE" || bad "alerts file $VH_SECRETS_ALERTS_FILE missing: the next check would prove nothing"
  if ct logmon runuser -u "$pu" -- cat "$VH_SECRETS_ALERTS_FILE" >/dev/null 2>&1; then bad "$pu can read the alerts file (SR-17)"
  else ok "$pu can't read the alerts file"; fi
  g=$(ct logmon id -Gn "$pu" 2>/dev/null)
  [[ $g == "$pu" ]] && ok "$pu is in group $pu only" || bad "$pu groups: '$g' (expected '$pu' only)"
fi
# SR-15, the rename guard: every program that logged into logmon in the last 24 h is handled
# by a defcon rule or in ignore_programs (else defcon raises unknown-log-program)
plist=$(ct logmon runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --programs 2>/dev/null)
known=$(awk '$1 != "bound" {print $2}' <<<"$plist")
# file names are program names, except the honeypot's quarantine file honey/untrusted.log,
# whose lines carry the program honey-untrusted (10-receive.conf's Quarantine template)
# defcon >= 0.7.1 (SR-33): an ignore entry is "program" (every host) or "host:program"; each
# file is checked as host:program against both forms
progs=$(ct logmon find "$VH_LOGGING_REMOTE_DIR" -mindepth 2 -maxdepth 2 -name '*.log' -mmin -1440 -printf '%P\n' 2>/dev/null |
  sed 's|^\([^/]*\)/untrusted\.log$|\1/honey-untrusted.log|; s|/|:|; s/\.log$//' | sort -u)
if [[ $(wc -l <<<"$known") -lt 10 ]]; then bad "defcon --programs gave $(grep -c . <<<"$known") names (a defcon < 0.6.0?): the rename guard can't be checked"
elif [[ -z $progs ]]; then bad "no program logged into $VH_LOGGING_REMOTE_DIR in 24 h: nothing to check"
else
  unk=$(while IFS= read -r hp; do
      grep -qxF -e "${hp#*:}" -e "$hp" <<<"$known" || printf '%s ' "$hp"; done <<<"$progs")
  [[ -z $unk ]] && ok "rename guard: all $(wc -l <<<"$progs") programs logging to logmon are known to defcon" ||
    bad "programs no defcon rule handles and not in ignore_programs: $unk(docs/runbook.md#unknown-log-program)"
fi
# defcon >= 0.8.1: a trusted program name (named, opencanary, kernel, vh-*, ...) logged from a
# sender it isn't bound to: forged lines (defcon >= 0.8.2 raised log-forgery, DEFCON 2, for each)
bound=$(awk '$1 == "bound"' <<<"$plist")
if [[ -z $bound ]]; then bad "defcon --programs lists no bound program (a defcon < 0.8.1?): forged trusted names can't be checked"
elif [[ -n $progs ]]; then
  forged=$(while IFS= read -r hp; do
      b=$(awk -v p="${hp#*:}" '$2 == p {$1 = ""; $2 = ""; print}' <<<"$bound")
      [[ -n $b && " $b " != *" ${hp%%:*} "* ]] && printf '%s ' "$hp"; done <<<"$progs")
  [[ -z $forged ]] && ok "source binding: no trusted program name logged by a sender it isn't bound to ($(grep -c . <<<"$bound") bound)" ||
    bad "trusted program names from the wrong sender (forged lines?): $forged(docs/runbook.md#log-forgery)"
fi
es=$(ct logmon systemctl show -p ExecStart --value defcon 2>/dev/null)
if [[ $es != *defcon* ]]; then bad "can't read defcon's ExecStart"
elif [[ $es == *--dry-run* ]]; then skip "defcon runs with --dry-run (alerts are not sent: the lab)"
else ok "defcon sends alerts (no --dry-run)"; fi
done_
