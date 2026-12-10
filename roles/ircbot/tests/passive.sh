#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# roles/ircbot/tests/passive.sh: passive checks for ircbot + ircbot-fetch (safe on production).
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../../../tests/lib.sh"

bot=$(ctname ircbot)
fetch="${bot}-fetch"

mark
incus exec "$bot" -- systemctl is-active -q ircbot.service &&
  ok "$bot: ircbot.service active" || bad "$bot: ircbot.service not active"
incus exec "$fetch" -- systemctl is-active -q ircbot-fetch.service &&
  ok "$fetch: ircbot-fetch.service active" || bad "$fetch: ircbot-fetch.service not active"

perm=$(incus exec "$bot" -- stat -c '%a %U %G' /etc/ircbot/auth.toml 2>/dev/null || true)
[[ $perm == "600 ircbot ircbot" ]] &&
  ok "$bot: /etc/ircbot/auth.toml 0600 ircbot:ircbot" ||
  bad "$bot: /etc/ircbot/auth.toml permissions '${perm:-missing}' (expected 600 ircbot ircbot)"

incus exec "$fetch" -- test ! -e /etc/ircbot/auth.toml && incus exec "$fetch" -- test ! -e /var/lib/ircbot/bot.db &&
  ok "$fetch: holds no ZNC auth or SQLite database" ||
  bad "$fetch: unexpected bot secrets or database present"

# Primary bot listens on zero TCP sockets (inside-container sentinel proves ss ran)
bot_l=$(incus exec "$bot" -- sh -c 'ss -Hltn && echo END' 2>/dev/null || true)
[[ $bot_l == END ]] &&
  ok "$bot: zero listening TCP sockets" ||
  bad "$bot: unexpected TCP listener or ss failed: ${bot_l:-empty}"

# Fetcher listens on its private IP:9100 only (never 0.0.0.0)
fetch_l=$(incus exec "$fetch" -- sh -c 'ss -Hltn && echo END' 2>/dev/null || true)
[[ $fetch_l == *END && $fetch_l == *":9100"* && $fetch_l != *"0.0.0.0:9100"* && $fetch_l != *"*:9100"* ]] &&
  ok "$fetch: listens on private IP:9100 only (not wildcard)" ||
  bad "$fetch: unexpected listeners: ${fetch_l:-empty}"

expect 6 "ircbot passive checks"
done_
