#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/@@{role}/hooks/configure.sh CONTAINER: run by 07-roles after the role's files are
# pushed. Idempotent; print "changed ..." / "unchanged ..." lines like the phases. Delete this
# file if the role needs no post-install step. No curl/wget/pip without pin verification
# (tools/security-gate.sh refuses them).
set -euo pipefail
c=${1:?usage: configure.sh CONTAINER}
incus exec "$c" -- systemctl is-active -q "@@{role}.service" && echo "unchanged  @@{role}.service active" ||
  { incus exec "$c" -- systemctl restart "@@{role}.service"; echo "changed    @@{role}.service restarted"; }
