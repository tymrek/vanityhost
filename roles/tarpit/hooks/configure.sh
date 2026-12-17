#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/tarpit/hooks/configure.sh CONTAINER: ensure /etc/tarpit/ports.json is readable and
# tarpit.service is active. Idempotent; prints changed/unchanged lines like the phases.
set -euo pipefail
c=${1:?usage: configure.sh CONTAINER}

incus exec "$c" -- chmod 0755 /usr/local/bin/tarpit-run /usr/local/bin/tarssh
# this period's ports: the host's rotation (it pushes /etc/tarpit/ports.json, restarts tarssh
# and refills the firewall's port set, in that order; nothing when already current)
if [[ -x /usr/local/sbin/vh-tarpit-rotate ]]; then
  /usr/local/sbin/vh-tarpit-rotate
else
  echo "unchanged  no /usr/local/sbin/vh-tarpit-rotate (03-firewall installs it): the fixed ports only"
fi

incus exec "$c" -- systemctl is-active -q "tarpit.service" && echo "unchanged  tarpit.service active" ||
  { incus exec "$c" -- systemctl restart "tarpit.service"; echo "changed    tarpit.service restarted"; }
