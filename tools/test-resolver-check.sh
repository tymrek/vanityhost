#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# tools/test-resolver-check.sh: offline unit tests for lib/resolver_check.sh (65-roles resolver row).
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=lib/resolver_check.sh
. "$ROOT/lib/resolver_check.sh"

pass=0
fail=0
ok()  { echo "PASS  $*"; pass=$((pass + 1)); }
bad() { echo "FAIL  $*"; fail=$((fail + 1)); }

# --- allow_dns_host = false (0): must have ZERO nameserver lines ---
check_resolv_conf 0 "" "" &&
  ok "allow_dns=0: empty resolv.conf passes" || bad "allow_dns=0: empty failed"

comments_only=$'# vanityhost 07-roles: static\n# no nameserver: egress.allow_dns_host = false\n; semicolon comment\n\n   # indented comment'
check_resolv_conf 0 "" "$comments_only" &&
  ok "allow_dns=0: comments-only resolv.conf passes" || bad "allow_dns=0: comments-only failed"

! check_resolv_conf 0 "" $'# comment\nnameserver 10.10.10.218\n' &&
  ok "allow_dns=0: single nameserver rejected" || bad "allow_dns=0: single nameserver accepted"

! check_resolv_conf 0 "" $'# comment\n   nameserver 8.8.8.8\n' &&
  ok "allow_dns=0: nameserver behind spaces rejected" || bad "allow_dns=0: nameserver behind spaces accepted"

! check_resolv_conf 0 "" $'\tnameserver\t1.1.1.1\n' &&
  ok "allow_dns=0: nameserver behind tab rejected" || bad "allow_dns=0: nameserver behind tab accepted"

! check_resolv_conf 0 "" $'  nameserver\n' &&
  ok "allow_dns=0: bare nameserver behind whitespace rejected" || bad "allow_dns=0: bare nameserver accepted"

# --- allow_dns_host = true (1): must have EXACTLY ONE nameserver matching expected IP ---
good_resolv=$'# vanityhost 07-roles: static\nnameserver 10.10.30.1\n'
check_resolv_conf 1 "10.10.30.1" "$good_resolv" &&
  ok "allow_dns=1: exact nameserver 10.10.30.1 passes" || bad "allow_dns=1: exact nameserver failed"

! check_resolv_conf 1 "10.10.30.1" "" &&
  ok "allow_dns=1: empty resolv.conf rejected" || bad "allow_dns=1: empty accepted"

! check_resolv_conf 1 "10.10.30.1" "$comments_only" &&
  ok "allow_dns=1: comments-only rejected" || bad "allow_dns=1: comments-only accepted"

! check_resolv_conf 1 "10.10.30.1" $'nameserver 8.8.8.8\n' &&
  ok "allow_dns=1: wrong nameserver IP rejected" || bad "allow_dns=1: wrong IP accepted"

! check_resolv_conf 1 "10.10.30.1" $'nameserver 10.10.30.1\n  nameserver 8.8.8.8\n' &&
  ok "allow_dns=1: second nameserver behind whitespace rejected" || bad "allow_dns=1: second indented nameserver accepted"

! check_resolv_conf 1 "" "$good_resolv" &&
  ok "allow_dns=1: missing expected bridge IP rejected" || bad "allow_dns=1: empty expected IP accepted"

! check_resolv_conf 1 "10.10.30.1" $'nameserver 10.10.30.1 extra\n' &&
  ok "allow_dns=1: trailing token on nameserver line rejected" || bad "allow_dns=1: trailing token accepted"

# --- CRLF (\r\n) line endings ---
check_resolv_conf 0 "" $'# comment\r\n; another\r\n' &&
  ok "allow_dns=0: CRLF comments-only passes" || bad "allow_dns=0: CRLF comments-only failed"

! check_resolv_conf 0 "" $'# comment\r\nnameserver 10.10.30.1\r\n' &&
  ok "allow_dns=0: CRLF nameserver rejected" || bad "allow_dns=0: CRLF nameserver accepted"

check_resolv_conf 1 "10.10.30.1" $'# header\r\nnameserver 10.10.30.1\r\n' &&
  ok "allow_dns=1: CRLF exact nameserver passes" || bad "allow_dns=1: CRLF exact nameserver failed"

! check_resolv_conf 1 "10.10.30.1" $'nameserver 8.8.8.8\r\n' &&
  ok "allow_dns=1: CRLF wrong nameserver rejected" || bad "allow_dns=1: CRLF wrong nameserver accepted"

echo "Summary: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
