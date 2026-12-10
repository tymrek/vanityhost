#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/@@{role}/tests/passive.sh: @@{role}'s own passive checks, run by 10-selftest after the
# generated ones (tests/passive/65-roles.sh). Safe on production: reads only.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../../../tests/lib.sh"
mark
ct "@@{role}" systemctl is-active -q "@@{role}.service" && ok "@@{role}.service active" || bad "@@{role}.service not active"
ct "@@{role}" test -d "/var/lib/@@{role}" && ok "/var/lib/@@{role} exists" || bad "no /var/lib/@@{role}"
# an absence check: prove the container answered first (runs), then look
runs "@@{role}" && { ct "@@{role}" sh -c '! ss -Hltn | grep -vE "127\.0\.0\.1|\[::1\]" | grep -q .' &&
  ok "no TCP listener beyond loopback" || bad "a TCP listener beyond loopback"; }
expect 3 "@@{role} passive checks"
done_
