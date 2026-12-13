#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# lib/resolver_check.sh: offline-testable /etc/resolv.conf assertion helper used by
# tests/passive/65-roles.sh (and tested by tools/test-resolver-check.sh).
#
# Usage: check_resolv_conf ALLOW_DNS(0|1) EXPECTED_NS RESOLV_TEXT
#   ALLOW_DNS=0: succeeds iff RESOLV_TEXT has ZERO nameserver directives (including
#                directives preceded by spaces or tabs — kept strict to fail closed across
#                non-glibc stub resolvers; verified on Debian 13 glibc 2.41 that glibc
#                itself only matches `nameserver` at column 0 and ignores indented lines).
#   ALLOW_DNS=1: succeeds iff EXPECTED_NS is non-empty and RESOLV_TEXT has EXACTLY ONE
#                nameserver directive matching "nameserver <EXPECTED_NS>" (and no extra
#                nameserver lines, indented or otherwise).

[[ -n ${_VH_LIB_RESOLVER_CHECK_LOADED:-} ]] && return 0
_VH_LIB_RESOLVER_CHECK_LOADED=1

check_resolv_conf() {
  local allow_dns="$1" expected_ns="$2" text="$3"
  local clean ns_lines count trimmed
  # Strip CR so CRLF line endings do not corrupt token comparison.
  clean=$(printf '%s\n' "$text" | tr -d '\r')
  # Match any line whose first non-whitespace token is "nameserver" (spaces or tabs).
  ns_lines=$(printf '%s\n' "$clean" | grep -E '^[[:space:]]*nameserver([[:space:]]|$)' || true)

  if [[ $allow_dns == "0" ]]; then
    [[ -z $ns_lines ]]
    return $?
  fi

  if [[ $allow_dns == "1" ]]; then
    [[ -n $expected_ns && -n $ns_lines ]] || return 1
    count=$(printf '%s\n' "$ns_lines" | grep -c .)
    [[ $count -eq 1 ]] || return 1
    # Collapse leading/trailing/internal whitespace and compare strictly against "nameserver <ip>"
    trimmed=$(printf '%s\n' "$ns_lines" | awk '{$1=$1; print}')
    [[ $trimmed == "nameserver $expected_ns" ]]
    return $?
  fi

  return 2
}
