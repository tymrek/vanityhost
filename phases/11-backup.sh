#!/usr/bin/env bash
# 11-backup: the host side of the off-box backup (docs/design/backup.md). The host only
# EXPORTS; the puller (vh-backup, the operator's home box or workstation) pulls the export
# read-only over WireGuard into its restic repository. No key that decrypts or writes a
# backup is ever on the host: secrets are sealed with age to PUBLIC recipients.
#
# usage: phases/11-backup.sh [-c CONFIG] [apply|status|export]     (as root)
#
# apply (default; [backup].enabled = false: the timer is stopped and disabled, nothing else)
#   1. Packages: age, rsync (rrsync), python3; libpcsclite1 when a recipient is a YubiKey.
#   2. [backup].recipients_file: one age recipient per line (age1…); refused if it holds a
#      secret key (AGE-SECRET-KEY-, AGE-PLUGIN-) or no recipient; a warning below two (the
#      design: YubiKey + paper recovery key). A test encryption to all of them must work.
#   3. YubiKey recipients (age1yubikey1…) need age-plugin-yubikey to ENCRYPT (not the
#      YubiKey): [backup].yubikey_plugin_file, checked against yubikey_plugin_sha256, goes
#      to /usr/local/bin/age-plugin-yubikey.
#   4. outbox_dir root:<pull_user> 0750; the pull user (system, no password, root-owned
#      home), its authorized_keys built from [backup].pull_authorized_keys_file with
#      restrict,command="/usr/local/sbin/vh-backup-serve <outbox_dir>" (rrsync -ro, then one
#      vh-backup-pull line with rrsync's exit status: SR-11); rrsync must run.
#   5. /etc/vanityhost/backup/config.toml (the config this phase ran with: what a rebuild
#      needs), /etc/vanityhost/backup.env, vh-backup-export and its timer (enabled).
#   6. sshd: 10-hardening.conf with AllowUsers + the pull user; `sshd -t` before a reload,
#      the previous file back on failure (as 09-viewers).
#   7. No export yet: one runs now, and must succeed.
#   Idempotent: a second run changes nothing (and exports nothing).
# status   the timer, the current export (manifest summary), recipients and keys (counts)
# export   run vh-backup-export now
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=11-backup
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
phase_init "$@"

OUTBOX=${VH_BACKUP_OUTBOX_DIR:-/var/backups/vanityhost}
PU=${VH_BACKUP_PULL_USER:-vhbackup}
RCP=${VH_BACKUP_RECIPIENTS_FILE:-}
PKEYS=${VH_BACKUP_PULL_AUTHORIZED_KEYS_FILE:-}
ENVF=/etc/vanityhost/backup.env
CONFIG_COPY=/etc/vanityhost/backup/config.toml
SSHD_CONF=/etc/ssh/sshd_config.d/10-hardening.conf
UNITS=(vh-backup-export.service vh-backup-export.timer)

recipients() { # validate the recipients file; prints "N YUBIKEY(0|1)"
  [[ -n $RCP && -f $RCP ]] || fail "[backup].recipients_file ${RCP:-(unset)} not found on the host"
  python3 -I - "$RCP" <<'PY' || fail "$RCP: not usable (see above)"
import re, sys
n = yk = bad = 0
for i, line in enumerate(open(sys.argv[1]), 1):
    s = line.strip()
    if not s or s.startswith("#"):
        continue
    if "AGE-SECRET-KEY-" in s.upper() or s.upper().startswith("AGE-PLUGIN-"):
        print(f"line {i}: a SECRET key: it must never be on the host (only public recipients)", file=sys.stderr)
        sys.exit(1)
    if not re.fullmatch(r"age1[0-9a-z]{20,}", s):
        print(f"line {i}: not an age recipient (age1...)", file=sys.stderr)
        bad += 1
        continue
    n += 1
    yk += s.startswith("age1yubikey1")
if bad or not n:
    print("no recipient" if not n else "", file=sys.stderr)
    sys.exit(1)
print(n, 1 if yk else 0)
PY
}

yubikey_plugin() {
  local src=${VH_BACKUP_YUBIKEY_PLUGIN_FILE:-} want=${VH_BACKUP_YUBIKEY_PLUGIN_SHA256:-} have
  [[ -n $src && -f $src ]] || fail "a YubiKey recipient needs age-plugin-yubikey to encrypt: [backup].yubikey_plugin_file ${src:-(unset)} not found"
  [[ -n $want ]] || fail "[backup].yubikey_plugin_sha256 is empty: pin the plugin you placed"
  have=$(sha256sum < "$src" | cut -d' ' -f1)
  [[ $have == "$want" ]] || fail "$src has sha256 $have, not [backup].yubikey_plugin_sha256 $want: refusing"
  _install "$src" /usr/local/bin/age-plugin-yubikey 0755 root root || true
}

pull_user() {
  if id -u "$PU" >/dev/null 2>&1; then unchanged "user $PU"
  else useradd --system --home-dir "/var/lib/$PU" --no-create-home --shell /bin/sh --user-group "$PU"
       changed "system user $PU (reads $OUTBOX only)"; fi
  [[ $(getent shadow "$PU" | cut -d: -f2) == '*' || $(getent shadow "$PU" | cut -d: -f2) == '!'* ]] ||
    { usermod -p '*' "$PU"; changed "$PU: no password (key logins only)"; }
  local d
  for d in "/var/lib/$PU" "/var/lib/$PU/.ssh"; do
    if [[ $(stat -c '%U %G %a' "$d" 2>/dev/null || true) == "root root 755" ]]; then unchanged "$d root:root 0755"
    else install -d -o root -g root -m 0755 "$d"; changed "$d root:root 0755 ($PU can't write to it)"; fi
  done
  if [[ $(stat -c '%U %G %a' "$OUTBOX" 2>/dev/null || true) == "root $PU 750" ]]; then unchanged "$OUTBOX root:$PU 0750"
  else install -d -o root -g "$PU" -m 0750 "$OUTBOX"; changed "$OUTBOX root:$PU 0750"; fi
  [[ -n $PKEYS && -f $PKEYS ]] || fail "[backup].pull_authorized_keys_file ${PKEYS:-(unset)} not found on the host"
  python3 -I - "$PKEYS" "$WORK/pull_keys" "$OUTBOX" <<'PY' || fail "$PKEYS: not usable (see above)"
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
    keys.append(f'restrict,command="/usr/local/sbin/vh-backup-serve {root}" {m.group(1)} {m.group(2)}{m.group(3) or ""}')
if bad or not keys:
    print("no usable key" if not bad else "", file=sys.stderr)
    sys.exit(1)
open(out, "w").write("".join(k + "\n" for k in keys))
PY
  _install "$WORK/pull_keys" "/var/lib/$PU/.ssh/authorized_keys" 0644 root root || true
  /usr/bin/rrsync -h >/dev/null 2>&1 || fail "/usr/bin/rrsync doesn't run (rsync or python3 missing)"
}

sshd_conf() {
  local backup=$WORK/10-hardening.conf.prev err
  [[ -f $SSHD_CONF ]] && cp -p "$SSHD_CONF" "$backup"
  if install_file host "$SSHD_CONF" 0644; then
    if ! err=$(sshd -t 2>&1); then
      if [[ -f $backup ]]; then cp -p "$backup" "$SSHD_CONF"; else rm -f "$SSHD_CONF"; fi
      fail "sshd -t rejected the new config, previous one restored: $err"
    fi
    systemctl reload ssh
    changed "ssh reloaded"
  fi
  local allowed
  allowed=$(sshd -T 2>/dev/null | awk '$1 == "allowusers" {print $2}' | tr '\n' ' ')
  [[ " $allowed" == *" $VH_HOST_ADMIN_USER "* ]] || fail "sshd doesn't allow $VH_HOST_ADMIN_USER: '$allowed'"
  # $PU alone, or $PU@<WireGuard network> ([host.sshd].service_users_wireguard_only, SR-21)
  [[ " $allowed" == *" $PU "* || " $allowed" == *" $PU@"* ]] || fail "sshd doesn't allow $PU: '$allowed' (another sshd_config.d file wins?)"
  say "sshd allowusers: ${allowed% }"
}

env_file() {
  local ver defv
  ver=$(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo unknown)
  defv=$(basename "${VH_DEFCON_BINARY_FILE:-defcon-?}")
  q() { printf '%s=%q\n' "$1" "$2"; }
  install_content "$ENVF" 0640 < <({
    echo "# 11-backup: read by /usr/local/sbin/vh-backup-export. Paths only, no secrets."
    q OUTBOX "$OUTBOX"; q GROUP "$PU"; q RECIPIENTS "$RCP"; q HOSTNAME_ "$VH_HOST_HOSTNAME"
    q VERSION "$ver"; q DEFCON_VERSION "${defv#defcon-}"; q DEFCON_SHA256 "${VH_DEFCON_BINARY_SHA256:-}"
    q CONFIG_COPY "$CONFIG_COPY"
    q CONFIG_FILES "$CONFIG_COPY /etc/wireguard/$VH_WIREGUARD_INTERFACE.conf ${VH_VIEWERS_AUTHORIZED_KEYS_FILE:-} ${VH_DEFCON_PULL_AUTHORIZED_KEYS_FILE:-} $PKEYS $RCP"
    q HOST_SECRETS "$VH_WIREGUARD_PRIVATE_KEY_FILE ${VH_SECRETS_ZNC_CONFIG_FILE:-} ${VH_SECRETS_HONEY_CREDS_FILE:-}"
    q CT_WWW "$([[ " $VH_ROLES " == *" www "* ]] && echo "$VH_CT_WWW")"
    q CT_NS "$([[ " $VH_ROLES " == *" ns "* ]] && echo "$VH_CT_NS")"
    q CT_ZNC "$([[ " $VH_ROLES " == *" znc "* ]] && echo "$VH_CT_ZNC")"
    q CT_LOGMON "$VH_CT_LOGMON"
    q WEB_ROOT "${VH_SITE_WEB_ROOT:-/srv/www}"
    q CADDY_DATA /var/lib/caddy/.local/share/caddy
    q ZONE_FILE "/var/lib/bind/db.$VH_SITE_DOMAIN"
    q ZNC_DATADIR "${VH_ROLES_ZNC_DATADIR:-/var/lib/znc}"
    q DEFCON_OUT "${VH_DEFCON_OUT_DIR:-/var/spool/logmon/defcon}"
    q DEFCON_STATE "${VH_DEFCON_STATE_DIR:-/var/lib/defcon}"
    q ALERTS_FILE "$VH_SECRETS_ALERTS_FILE"
  }) || true
}

do_apply() {
  if [[ ${VH_BACKUP_ENABLED:-0} != 1 ]]; then
    if systemctl is-enabled vh-backup-export.timer >/dev/null 2>&1; then
      systemctl disable --now vh-backup-export.timer >/dev/null 2>&1
      changed "[backup].enabled = false: vh-backup-export.timer stopped and disabled"
    else say "[backup].enabled = false: nothing to do"; fi
    phase_done
    return
  fi
  local n yk out
  pkg_install age rsync python3 || true
  out=$(recipients) || exit 1      # recipients() already said why
  read -r n yk <<<"$out"
  [[ $n =~ ^[0-9]+$ && $n -gt 0 ]] || fail "no recipient read from $RCP" 
  if [[ $yk -eq 1 ]]; then pkg_install libpcsclite1 || true; yubikey_plugin; fi
  [[ $n -ge 2 ]] || say "WARNING: only $n recipient in $RCP: the design wants two (YubiKey + paper recovery key), so losing one key doesn't lose the secrets"
  age -R "$RCP" -o /dev/null < /dev/null 2>"$WORK/age.err" ||
    { sed 's/^/    /' "$WORK/age.err" >&2; fail "a test encryption to $RCP failed"; }
  say "recipients: $n (YubiKey: $([[ $yk -eq 1 ]] && echo yes || echo no)); a test encryption works"

  pull_user
  install -d -m 0750 "$(dirname "$CONFIG_COPY")"
  _install "$CONFIG" "$CONFIG_COPY" 0640 root root || true
  env_file
  local u=0 f
  install_file host /usr/local/sbin/vh-backup-export 0755 || true
  install_file host /usr/local/sbin/vh-backup-serve 0755 || true
  for f in "${UNITS[@]}"; do install_file host "/etc/systemd/system/$f" 0644 && u=1; done
  [[ $u -eq 0 ]] || { systemctl daemon-reload; changed "systemd daemon-reload (vh-backup-export)"; }
  unit_enable_now vh-backup-export.timer || true
  sshd_conf

  if [[ ! -f $OUTBOX/current/manifest.json ]]; then
    say "no export yet: running vh-backup-export once"
    systemctl start vh-backup-export.service || fail "the first export failed: journalctl -u vh-backup-export"
    [[ -f $OUTBOX/current/manifest.json ]] || fail "the first export wrote no manifest"
    changed "first export: $(python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(m["bytes"], "bytes,", len(m["files"]), "files, parts", ",".join(m["parts"]))' "$OUTBOX/current/manifest.json")"
  fi
  phase_done
}

do_status() {
  [[ ${VH_BACKUP_ENABLED:-0} == 1 ]] || { say "[backup].enabled = false"; return; }
  say "timer: $(systemctl is-enabled vh-backup-export.timer 2>/dev/null || true)/$(systemctl is-active vh-backup-export.timer 2>/dev/null || true), next $(systemctl show -p NextElapseUSecRealtime --value vh-backup-export.timer 2>/dev/null)"
  say "last run: $(systemctl show -p Result --value vh-backup-export.service 2>/dev/null) ($(systemctl show -p ExecMainExitTimestamp --value vh-backup-export.service 2>/dev/null))"
  if [[ -f $OUTBOX/current/manifest.json ]]; then
    say "current export: $(python3 -I -c 'import json,sys,time; m=json.load(open(sys.argv[1])); print(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(m["exported"])), m["bytes"], "bytes, parts", ",".join(m["parts"]))' "$OUTBOX/current/manifest.json")"
  else say "current export: none"; fi
  say "recipients: $(grep -c '^age1' "$RCP" 2>/dev/null || echo 0); pull keys: $(grep -c . "/var/lib/$PU/.ssh/authorized_keys" 2>/dev/null || echo 0)"
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  export) systemctl start vh-backup-export.service && say "exported" ;;
  *) echo "$PHASE: unknown action $ACTION (apply|status|export)" >&2; exit 2 ;;
esac
