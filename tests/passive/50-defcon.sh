#!/usr/bin/env bash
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
[[ $(ct logmon systemctl show -p ExecStart --value defcon) == *--dry-run* ]] &&
  skip "defcon runs with --dry-run (alerts are not sent: the lab)" || ok "defcon sends alerts (no --dry-run)"
done_
