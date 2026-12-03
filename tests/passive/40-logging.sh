#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 40-logging: the log pipeline end to end (heartbeats arrive, named by source address) and
# the local caps (Incus snapshots copy whole containers: logs must stay small).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
R=$VH_LOGGING_REMOTE_DIR
ct logmon ss -Hltn "sport = :$VH_LOGGING_PORT" | grep -q . && ok "logmon listens on $VH_LOGGING_PORT" || bad "logmon isn't listening on $VH_LOGGING_PORT"
SJ=$(ct logmon cat /etc/rsyslog.d/srchost.json 2>/dev/null)
for h in "$VH_HOST_HOSTNAME" $(containers); do
  grep -q "\"value\": \"$h\"" <<<"$SJ" && ok "srchost.json names $h" || bad "srchost.json lacks $h"
done
# a heartbeat from every sender, now (heartbeat.service is the same one-shot its timer runs)
t0=$(date +%s)
systemctl start heartbeat.service
for c in $(senders); do ct "$c" systemctl start heartbeat.service >/dev/null 2>&1 || true; done
for h in "$VH_HOST_HOSTNAME" $(senders); do
  got=""
  for _ in $(seq 15); do
    m=$(ct logmon stat -c %Y "$R/$h/heartbeat.log" 2>/dev/null || echo 0)
    [[ $m -ge $t0 ]] && { got=1; break; }
    sleep 2
  done
  [[ -n $got ]] && ok "heartbeat from $h reached logmon ($R/$h/heartbeat.log)" || bad "no fresh heartbeat from $h at logmon"
done
# caps
grep -qs '^SystemMaxUse=' /etc/systemd/journald.conf.d/size.conf && ok "host: journald capped" || bad "host: no journald cap"
for c in $(containers); do
  ct "$c" grep -qs '^SystemMaxUse=' /etc/systemd/journald.conf.d/size.conf && ok "$c: journald capped" || bad "$c: no journald cap"
  ct "$c" test -f /etc/systemd/system/logrotate.timer.d/hourly.conf && ok "$c: logrotate hourly" || bad "$c: logrotate not hourly"
  ct "$c" grep -qs '^LLMNR=no' /etc/systemd/resolved.conf.d/vanityhost.conf && ok "$c: no LLMNR/mDNS" || bad "$c: LLMNR/mDNS not off"
done
done_
