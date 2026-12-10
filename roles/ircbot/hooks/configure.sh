#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/ircbot/hooks/configure.sh CONTAINER: idempotent post-push validation & reload hook
# invoked by 07-roles for each container of the ircbot role (primary and -fetch).
set -euo pipefail
c=${1:?usage: configure.sh CONTAINER}

if incus exec "$c" -- test -x /usr/local/bin/ircbot-fetch; then
  incus exec "$c" -- /usr/local/bin/ircbot-fetch --config /etc/ircbot-fetch/fetch.toml --check-config >/dev/null
  incus exec "$c" -- systemctl is-active -q ircbot-fetch.service &&
    echo "unchanged  $c: ircbot-fetch.service active" ||
    { incus exec "$c" -- systemctl restart ircbot-fetch.service; echo "changed    $c: ircbot-fetch.service restarted"; }
elif incus exec "$c" -- test -x /usr/local/bin/ircbot; then
  incus exec "$c" -- /usr/local/bin/ircbot --config /etc/ircbot/ircbot.toml --check-config >/dev/null
  incus exec "$c" -- install -d -m 0700 -o ircbot -g ircbot /var/lib/ircbot
  incus exec "$c" -- systemctl is-active -q ircbot.service &&
    echo "unchanged  $c: ircbot.service active" ||
    { incus exec "$c" -- systemctl restart ircbot.service; echo "changed    $c: ircbot.service restarted"; }
else
  echo "unchanged  $c: no ircbot binary installed"
fi
