#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 85-disk: disk alerting (13-disk), when [disk].enabled: the timer, a fresh check covering /
# and the storage pool's filesystem, the digest's copy in logmon, no filesystem over its
# critical threshold. The projected steady state (live use + K snapshots per container)
# over warn_pct is reported as a WARNING (an undersized disk: docs/runbook.md#disk-steady-state),
# not a failure. Skipped when 13-disk hasn't run yet (install.sh runs 10 first).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
S=/var/lib/vanityhost/disk.json
if ! grep -q '^13-disk ok' /var/lib/vanityhost/state 2>/dev/null; then skip "13-disk hasn't run yet (or [disk].enabled = false)"; done_; fi
mark
[[ $(systemctl is-enabled vh-diskcheck.timer 2>/dev/null) == enabled && $(systemctl is-active vh-diskcheck.timer 2>/dev/null) == active ]] &&
  ok "vh-diskcheck.timer enabled and active" || bad "vh-diskcheck.timer not enabled/active"
r=$(python3 -I - "$S" /etc/vanityhost/disk.json <<'PY' 2>&1
import json, os, sys, time
d, s = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
age = int((time.time() - d["checked_at"]) / 60)
pool = d["pool"] or "-"
over = [m for m, v in d["mounts"].items() if v["bytes_pct"] >= s["crit_pct"] or v["inodes_pct"] >= s["inode_crit_pct"]]
steady = d["mounts"].get(pool, {}).get("steady_pct", 0)
print(age, "/" in d["mounts"], pool in d["mounts"], ",".join(over) or "-", steady, s["warn_pct"], len(d["roles"]))
PY
) || r=""
read -r age root poolok over steady warn nroles <<<"$r"
if [[ -z ${nroles:-} ]]; then bad "no readable $S: $r"
else
  [[ $age -le 60 ]] && ok "the last check is ${age} min old" || bad "the last check is ${age} min old (docs/runbook.md#disk-check-overdue)"
  [[ $root == True && $poolok == True ]] && ok "it covers / and the storage pool's filesystem" || bad "it misses / or the pool's filesystem"
  [[ $over == - ]] && ok "no filesystem at its critical threshold" || bad "at the critical threshold: $over (docs/runbook.md#disk-space)"
  [[ $nroles -gt 0 ]] && ok "per-container sizes measured ($nroles)" || bad "no per-container sizes"
  if [[ $steady -ge $warn ]]; then echo "WARN  $AREA: projected steady state ${steady}% >= ${warn}%: undersized for the snapshot retention (docs/runbook.md#disk-steady-state)"
  else echo "      $AREA: projected steady state ${steady}% (< ${warn}%)"; fi
fi
ct logmon test -f "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}/disk.json" && ok "the digest's copy is in logmon" || bad "no disk.json in logmon's out_dir"
expect 6 "85-disk"
done_
