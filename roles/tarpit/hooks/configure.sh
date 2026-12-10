#!/usr/bin/env bash
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/tarpit/hooks/configure.sh CONTAINER: ensure /etc/tarpit/ports.json is readable and
# tarpit.service is active. Idempotent; prints changed/unchanged lines like the phases.
set -euo pipefail
c=${1:?usage: configure.sh CONTAINER}

incus exec "$c" -- chmod 0755 /usr/local/bin/tarpit-run /usr/local/bin/tarssh
incus exec "$c" -- chmod 0644 /etc/tarpit/ports.json

incus exec "$c" -- systemctl is-active -q "tarpit.service" && echo "unchanged  tarpit.service active" ||
  { incus exec "$c" -- systemctl restart "tarpit.service"; echo "changed    tarpit.service restarted"; }
