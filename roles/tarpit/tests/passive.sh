#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/tarpit/tests/passive.sh: tarpit's own passive checks, run by 10-selftest after
# tests/passive/65-roles.sh. Safe on production: read-only.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../../../tests/lib.sh"
mark

ct "tarpit" systemctl is-active -q "tarpit.service" && ok "tarpit.service active" || bad "tarpit.service not active"

# Every port declared in /etc/tarpit/ports.json (fixed + rotating) must be listening.
if runs "tarpit"; then
  # shellcheck disable=SC2016  # $1 is awk's inside the container shell
  ports=$(ct "tarpit" sh -c 'awk "/\"all_ports\"/{f=1} f{print} f && /]/{exit}" /etc/tarpit/ports.json | tr -cs "0-9" "\n" | awk "\$1>=1 && \$1<=65535"' || true)
  listening=$(ct "tarpit" ss -Hltn | awk '{print $4}' || true)
  missing=""
  count=0
  for p in $ports; do
    count=$((count + 1))
    grep -qE ":${p}$" <<<"$listening" || missing="${missing} ${p}"
  done
  [[ $count -ge 3 && -z $missing ]] && ok "all $count ports from /etc/tarpit/ports.json listening" ||
    bad "tarpit ports mismatch (count=$count, missing:${missing:- none})"

  # Process sandbox verification: tarssh running as tarpit with NoNewPrivileges=1 and Seccomp=2 (filter).
  pid=$(ct "tarpit" systemctl show -p MainPID --value tarpit.service 2>/dev/null || true)
  if [[ -n $pid && $pid -gt 1 ]]; then
    # shellcheck disable=SC2016  # $1/$2 are awk's
    st=$(ct "tarpit" awk '/^(Uid|NoNewPrivs|Seccomp):/{printf "%s=%s ", $1, $2}' "/proc/${pid}/status" 2>/dev/null || true)
    [[ $st == *"NoNewPrivs:=1"* && $st == *"Seccomp:=2"* && $st != *"Uid:=0 "* ]] &&
      ok "tarssh sandboxed (non-root, NoNewPrivs=1, Seccomp=2)" ||
      bad "tarssh sandbox state unexpected: ${st:-unreadable}"
  else
    bad "tarssh MainPID missing ($pid)"
  fi

  # No database ports listening anywhere in tarpit (65-roles DB list).
  dbhit=$(grep -E ':(5432|3306|6379|27017|11211|9200|5984|1433|1521|9042)$' <<<"$listening" || true)
  [[ -z $dbhit ]] && ok "no database port listening in tarpit" || bad "database port listening in tarpit: $dbhit"
else
  bad "tarpit container not running (skipping port, sandbox, and db-port checks)"
  bad "tarpit container not running (sandbox check skipped)"
  bad "tarpit container not running (db-port check skipped)"
fi

expect 4 "tarpit passive checks"
done_
