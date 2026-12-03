#!/usr/bin/env bash
# 08-defcon: defcon (0.4.1) in logmon, with an explicit defcon.toml and a capped unit.
#
# usage: phases/08-defcon.sh [-c CONFIG] [apply|status]     (as root)
#
# apply (default)
#   1. The binary: [defcon].binary_file on the host, built from defcon's source; its
#      sha256 must be [defcon].binary_sha256 (refused otherwise, nothing changes).
#      Installed in logmon as /usr/local/bin/defcon via defcon.new + mv (a running binary
#      can't be overwritten: "text file busy").
#   2. System user defcon (groups defcon, adm: it reads the received logs), [defcon].out_dir
#      (defcon:defcon 0750: the hourly summaries and the heartbeat file crash pulls).
#   3. The secrets file ([secrets].alerts_file inside logmon): kept as it is if present;
#      if absent, created with placeholder values (0640 root:defcon) and reported: alerts
#      can't be delivered until it's filled in. Never printed.
#   4. /etc/defcon/defcon.toml (every key explicit; trusted, internal and containers from
#      the host config), defcon.service (resource caps; `--dry-run` when [defcon].dry_run,
#      the lab), defcon-heartbeat + its service and timer.
#   5. `defcon --config /etc/defcon/defcon.toml --replay /dev/null` must load the new
#      configuration before defcon restarts; on failure the previous files go back.
#      Restarts defcon only when the binary, defcon.toml or the unit changed.
#   Idempotent: a second run changes nothing and restarts nothing.
# status
#   the unit, the current level, the newest heartbeat.
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=08-defcon
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=phases/ct.sh
. "$PHASES_DIR/ct.sh"
phase_init "$@"

C=$VH_CT_LOGMON
BIN=$VH_DEFCON_BINARY_FILE
SHA=${VH_DEFCON_BINARY_SHA256:-}
SECRETS=$VH_SECRETS_ALERTS_FILE
OUT=$VH_DEFCON_OUT_DIR

do_apply() {
  [[ $(incus list "$C" -f csv -c s 2>/dev/null) == RUNNING ]] || fail "logmon is not running (06-logmon first)"
  [[ -n $SHA ]] || fail "[defcon].binary_sha256 is empty: pin the binary you built (sha256sum)"
  [[ -f $BIN ]] || fail "[defcon].binary_file $BIN not found on the host: build defcon 0.4.1 and place it there"
  local have
  have=$(sha256sum < "$BIN" | cut -d' ' -f1)
  [[ $have == "$SHA" ]] || fail "$BIN has sha256 $have, not [defcon].binary_sha256 $SHA: refusing"
  say "binary $BIN: sha256 matches"

  # user, groups, out_dir
  if ct_x "$C" id -u defcon >/dev/null 2>&1; then unchanged "$C: user defcon"
  else ct_x "$C" useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --user-group defcon
       changed "$C: system user defcon"; fi
  if ct_x "$C" id -nG defcon | grep -qw adm; then unchanged "$C: defcon in group adm"
  else ct_x "$C" usermod -aG adm defcon; changed "$C: defcon in group adm (reads the received logs)"; fi
  if [[ $(ct_x "$C" stat -c '%U %G %a' "$OUT" 2>/dev/null || true) == "defcon defcon 750" ]]; then unchanged "$C:$OUT defcon:defcon 0750"
  else ct_x "$C" install -d -o defcon -g defcon -m 0750 "$OUT"; changed "$C:$OUT defcon:defcon 0750"; fi

  # secrets: never printed; a placeholder only if absent
  if ct_x "$C" test -f "$SECRETS"; then
    unchanged "$C:$SECRETS present (not read, not printed)"
  else
    ct_x "$C" install -d -m 0755 "$(dirname "$SECRETS")"
    ct_x "$C" sh -c "umask 027; cat > '$SECRETS' <<'EOF'
# defcon secrets: PLACEHOLDERS written by vanityhost 08-defcon. Fill these in.
discord_token   = \"REPLACE_ME\"
discord_channel = \"REPLACE_ME\"
discord_user    = \"REPLACE_ME\"
ntfy_url        = \"https://ntfy.sh/REPLACE_ME\"
EOF
chown root:defcon '$SECRETS'; chmod 0640 '$SECRETS'"
    changed "$C:$SECRETS created with PLACEHOLDERS (0640 root:defcon): alerts can't be delivered until it is filled in"
  fi
  [[ $(ct_x "$C" stat -c '%U %G %a' "$SECRETS") == "root defcon 640" ]] ||
    { ct_x "$C" chown root:defcon "$SECRETS"; ct_x "$C" chmod 0640 "$SECRETS"; changed "$C:$SECRETS 0640 root:defcon"; }

  # the binary
  local restart=0 units=0
  if [[ $(ct_x "$C" sh -c 'sha256sum < /usr/local/bin/defcon 2>/dev/null' | cut -d' ' -f1) == "$SHA" ]]; then
    unchanged "$C:/usr/local/bin/defcon (sha256 pinned)"
  else
    incus file push -q --uid 0 --gid 0 --mode 0755 "$BIN" "$C/usr/local/bin/defcon.new" || fail "push defcon"
    [[ $(ct_x "$C" sh -c 'sha256sum < /usr/local/bin/defcon.new' | cut -d' ' -f1) == "$SHA" ]] || fail "$C: defcon.new sha256 mismatch after the push"
    ct_x "$C" cp -p /usr/local/bin/defcon /usr/local/bin/defcon.prev 2>/dev/null || true
    ct_x "$C" mv -f /usr/local/bin/defcon.new /usr/local/bin/defcon
    changed "$C:/usr/local/bin/defcon installed (sha256 $SHA)"
    restart=1
  fi

  ct_install_file "$C" logmon /etc/defcon/defcon.toml && restart=1
  ct_install_file "$C" logmon /etc/systemd/system/defcon.service && { units=1; restart=1; }
  ct_install_file "$C" logmon /usr/local/bin/defcon-heartbeat 0755 || true
  ct_install_file "$C" logmon /etc/systemd/system/defcon-heartbeat.service && units=1
  ct_install_file "$C" logmon /etc/systemd/system/defcon-heartbeat.timer && units=1

  if [[ $restart -eq 1 ]]; then
    if ! ct_x "$C" runuser -u defcon -- /usr/local/bin/defcon --config /etc/defcon/defcon.toml --replay /dev/null >"$WORK/replay" 2>&1; then
      sed 's/^/    /' "$WORK/replay" >&2
      ct_restore "$C" /etc/defcon/defcon.toml
      ct_restore "$C" /etc/systemd/system/defcon.service
      ct_x "$C" sh -c '[ -x /usr/local/bin/defcon.prev ] && mv -f /usr/local/bin/defcon.prev /usr/local/bin/defcon' || true
      fail "defcon rejected the new configuration (--replay /dev/null): previous files put back, defcon not restarted"
    fi
    say "defcon --replay /dev/null: configuration loads"
  fi
  [[ $units -eq 0 ]] || { ct_x "$C" systemctl daemon-reload; changed "$C: systemd daemon-reload"; }
  if ! ct_unit_enable_now "$C" defcon.service && [[ $restart -eq 1 ]]; then
    ct_x "$C" systemctl restart defcon.service
    changed "$C: defcon restarted"
  fi
  ct_unit_enable_now "$C" defcon-heartbeat.timer || true
  ct_x "$C" rm -f /usr/local/bin/defcon.prev

  local i
  for ((i = 0; i < 15; i++)); do
    ct_x "$C" systemctl is-active --quiet defcon.service && break
    sleep 1
  done
  ct_x "$C" systemctl is-active --quiet defcon.service ||
    { ct_x "$C" journalctl -u defcon.service -n 10 --no-pager >&2 || true; fail "defcon is not running"; }
  [[ ${VH_DEFCON_DRY_RUN:-0} == 1 ]] && say "defcon runs with --dry-run ([defcon].dry_run): alerts go to its journal, nothing is sent"
  phase_done
}

do_status() {
  incus info "$C" >/dev/null 2>&1 || { say "logmon absent"; return; }
  say "defcon: $(ct_x "$C" systemctl is-active defcon.service 2>/dev/null || true), level $(ct_x "$C" cat /var/lib/defcon/level 2>/dev/null || echo '?')"
  ct_x "$C" cat "$OUT/heartbeat" 2>/dev/null | sed "s/^/$PHASE  heartbeat: /"
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, status)" >&2; exit 2 ;;
esac
