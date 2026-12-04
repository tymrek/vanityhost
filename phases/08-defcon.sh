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
#   6. Pull access for the operator's digest (components/digest, tools/install-digest.sh):
#      openssh-server and rsync in logmon, user [defcon].pull_user (default "spool", primary
#      group defcon: reads out_dir, nothing else), its keys from
#      [defcon].pull_authorized_keys_file on the host, each forced to
#      `restrict,command="/usr/bin/rrsync -ro <out_dir>"` (read-only, nothing else; root-owned
#      /etc/ssh/authorized_keys/<user>), and an sshd drop-in that admits only that user, by
#      key (`sshd -t` before it's used). Reachable over WireGuard only
#      ([wireguard.forward].logmon_ssh; the backnet's bridge isolation blocks :22). No keys
#      file: skipped with a warning. The digest's remote: <pull_user>@<logmon backnet_ip>:./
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
PU=${VH_DEFCON_PULL_USER:-spool}
PKEYS=${VH_DEFCON_PULL_AUTHORIZED_KEYS_FILE:-}

pull_access() {
  if [[ -z $PKEYS ]]; then
    say "WARNING: [defcon].pull_authorized_keys_file not set: no pull access, the digest can't fetch the summaries (docs/digest.md)"
    return
  fi
  [[ -f $PKEYS ]] || fail "[defcon].pull_authorized_keys_file $PKEYS not found on the host"
  [[ $PU =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || fail "[defcon].pull_user '$PU': not a valid user name"
  python3 -I - "$PKEYS" "$WORK/pull_keys" "$OUT" <<'PY' || fail "$PKEYS: not usable (see above)"
import re, sys
src, out, root = sys.argv[1:4]
keys, bad = [], 0
for n, line in enumerate(open(src), 1):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    m = re.match(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]+)(\s+.*)?$", line)
    if not m:
        print(f"line {n}: not a bare public key (options are added here, not taken from the file)", file=sys.stderr)
        bad += 1
        continue
    if m.group(1) == "ssh-rsa":   # SR-26: no short RSA keys (ed25519 or a security key preferred)
        import base64, struct
        b, parts = base64.b64decode(m.group(2) + "=="), []
        while b and len(parts) < 3:
            (k,), b = struct.unpack(">I", b[:4]), b[4:]
            parts.append(b[:k]); b = b[k:]
        bits = len(parts[2].lstrip(b"\0")) * 8 if len(parts) == 3 else 0
        if bits < 3072:
            print(f"line {n}: an RSA key of {bits} bits: use ed25519 (or RSA >= 3072)", file=sys.stderr)
            bad += 1
            continue
    keys.append(f'restrict,command="/usr/bin/rrsync -ro {root}" {m.group(1)} {m.group(2)}{m.group(3) or ""}')
if bad or not keys:
    print("no usable key" if not bad else "", file=sys.stderr)
    sys.exit(1)
open(out, "w").write("".join(k + "\n" for k in keys))
PY
  # rrsync is a Python script and Debian's rsync only suggests python3: without it the forced
  # command fails ("/usr/bin/rrsync: not found") and every pull with it
  ct_pkg "$C" openssh-server rsync python3 || true
  ct_x "$C" /usr/bin/rrsync -h >/dev/null 2>&1 || fail "$C: /usr/bin/rrsync doesn't run (missing, or python3 missing)"
  # home = the spool (read-only to it): sshd chdirs there, no "Could not chdir" on every pull
  # its own group (SR-17): out_dir is defcon:$PU 2750, so it reads the summaries and nothing
  # of defcon's (the alerts file is root:defcon 0640)
  if ct_x "$C" getent group "$PU" >/dev/null 2>&1; then unchanged "$C: group $PU"
  else ct_x "$C" groupadd --system "$PU"; changed "$C: group $PU"; fi
  if ! ct_x "$C" id -u "$PU" >/dev/null 2>&1; then
    ct_x "$C" useradd --system --no-create-home --home-dir "$OUT" --shell /bin/sh --gid "$PU" "$PU"
    changed "$C: system user $PU (group $PU: reads $OUT, nothing else)"
  else
    if [[ $(ct_x "$C" getent passwd "$PU" | cut -d: -f6) != "$OUT" ]]; then
      ct_x "$C" usermod --home "$OUT" "$PU"; changed "$C: $PU's home is $OUT"
    else unchanged "$C: user $PU"; fi
    if [[ $(ct_x "$C" id -gn "$PU") != "$PU" ]] || ct_x "$C" id -Gn "$PU" | tr ' ' '\n' | grep -qvx "$PU"; then
      ct_x "$C" usermod -g "$PU" -G "" "$PU"; changed "$C: $PU's only group is $PU (was in defcon: SR-17)"
    else unchanged "$C: $PU in group $PU only"; fi
  fi
  if [[ $(ct_x "$C" stat -c '%U %G %a' "$OUT" 2>/dev/null || true) == "defcon $PU 2750" ]]; then unchanged "$C:$OUT defcon:$PU 2750"
  else
    ct_x "$C" chown -R "defcon:$PU" "$OUT"
    ct_x "$C" chmod 2750 "$OUT"
    changed "$C:$OUT defcon:$PU 2750 (setgid: new summaries are $PU's to read)"
  fi
  ct_x "$C" install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
  ct_install_src "$C" "$WORK/pull_keys" "/etc/ssh/authorized_keys/$PU" 0644 || true
  cat > "$WORK/pull_sshd" <<SSHD
# 08-defcon: only the read-only pull user, by key; nothing forwarded
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
AllowUsers $PU
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTunnel no
AuthenticationMethods publickey
LogLevel VERBOSE
SSHD
  # 05-: sshd takes the first value it reads, so this file must sort before any other drop-in
  # (SR-21; it was 50-local.conf until 2026-12-04)
  local dropin=/etc/ssh/sshd_config.d/05-vanityhost.conf reload=0
  if ct_install_src "$C" "$WORK/pull_sshd" "$dropin" 0644; then reload=1; fi
  if ct_x "$C" test -e /etc/ssh/sshd_config.d/50-local.conf; then
    ct_x "$C" rm -f /etc/ssh/sshd_config.d/50-local.conf; changed "$C: old drop-in 50-local.conf removed"; reload=1
  fi
  if [[ $reload -eq 1 ]]; then
    if ! ct_x "$C" sshd -t; then
      ct_restore "$C" "$dropin"
      fail "$C: sshd -t rejected the drop-in: previous one put back"
    fi
    ct_x "$C" systemctl reload-or-restart ssh.service
    changed "$C: ssh reloaded"
  fi
  # what sshd really does (another drop-in could win): verify, don't assume
  local t
  t=$(ct_x "$C" sshd -T 2>/dev/null | awk '$1 ~ /^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|allowusers|allowtcpforwarding|allowagentforwarding|allowstreamlocalforwarding|permittunnel)$/ {print $1"="$2}' | sort | tr '\n' ' ')
  [[ $t == "allowagentforwarding=no allowstreamlocalforwarding=no allowtcpforwarding=no allowusers=$PU kbdinteractiveauthentication=no passwordauthentication=no permitrootlogin=no permittunnel=no " ]] ||
    fail "$C: effective sshd settings are '$t', not the drop-in's (another sshd_config.d file wins?)"
  unchanged "$C: sshd effective settings verified (sshd -T)"
  ct_unit_enable_now "$C" ssh.service || true
  say "pull access: $PU@${VH_ROLES_LOGMON_BACKNET_IP:-<logmon backnet_ip>}:./ (rrsync -ro $OUT), over WireGuard"
}

do_apply() {
  [[ $(incus list "$C" -f csv -c s 2>/dev/null) == RUNNING ]] || fail "logmon is not running (06-logmon first)"
  [[ -n $SHA ]] || fail "[defcon].binary_sha256 is empty: pin the binary you built (sha256sum)"
  [[ -f $BIN ]] || fail "[defcon].binary_file $BIN not found on the host: build defcon (tools/build-defcon.sh) and place it there"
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
  # out_dir: defcon:defcon 0750 without a pull user; pull_access makes it defcon:<pull user> 2750
  if ! ct_x "$C" test -d "$OUT"; then
    ct_x "$C" install -d -o defcon -g defcon -m 0750 "$OUT"; changed "$C:$OUT defcon:defcon 0750"
  elif [[ -z $PKEYS && $(ct_x "$C" stat -c '%U %G %a' "$OUT") != "defcon defcon 750" ]]; then
    ct_x "$C" chown -R defcon:defcon "$OUT"; ct_x "$C" chmod 0750 "$OUT"; changed "$C:$OUT defcon:defcon 0750"
  else unchanged "$C:$OUT"; fi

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
  pull_access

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
