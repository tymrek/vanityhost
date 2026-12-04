#!/usr/bin/env bash
# 09-viewers: the read-only log viewers on the host, their sudoers rules, and the restricted
# viewer user clusterwatch connects as.
#
# usage: phases/09-viewers.sh [-c CONFIG] [apply|status]     (as root)
#
# apply (default)
#   1. The viewers in /usr/local/bin (root:root 0755), as rendered from the snapshot's:
#      weblog (www), scopelog, honeylog (honey), attackcheck, defconlog, dnscheck (ns) and
#      dnscheck's timer (enabled). Only the viewers of enabled roles.
#   2. /etc/sudoers.d/viewers (0440): [host].admin_user (if [viewers].passwordless_sudo)
#      and the viewer user may run exactly those, as root, without a password. Checked with
#      `visudo -cf` before it is installed; a rejected file never reaches /etc/sudoers.d.
#   3. The viewer user ([viewers].user): a plain account, no password ("*": key logins
#      only), shell /bin/sh, no groups, a root-owned home it can't write to. Its
#      ~/.ssh/authorized_keys is root-owned (0644), built from [viewers].authorized_keys_file
#      on the host: every key gets restrict,command="/usr/local/bin/vh-view" (no shell, no
#      pty, no forwarding; vh-view runs only the viewers, with validated arguments). No keys
#      file: the user exists, nobody can log in, and the phase says so.
#   4. sshd: 10-hardening.conf with AllowUsers admin + viewer user; `sshd -t` before ssh is
#      reloaded, the previous file back on failure (as 01-base).
#   Idempotent: a second run changes nothing and reloads nothing.
# status
#   the viewers, the user, its keys (count), sudo -l for it.
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=09-viewers
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
phase_init "$@"

VU=${VH_VIEWERS_USER:-}
KEYS_SRC=${VH_VIEWERS_AUTHORIZED_KEYS_FILE:-}
SUDOERS=/etc/sudoers.d/viewers
SSHD_CONF=/etc/ssh/sshd_config.d/10-hardening.conf

viewers() { # the rendered viewer scripts (one name per line)
  awk -F'\t' '$1 == "host" && $2 ~ "^/usr/local/bin/" {sub("^/usr/local/bin/", "", $2); print $2}' "$RENDER/MANIFEST.tsv" |
    grep -vx -e ctinit -e vh-view || true
}

do_apply() {
  [[ ${VH_VIEWERS_INSTALL:-1} == 1 ]] || { say "[viewers].install = false: nothing to do"; phase_done; return; }
  local n names=()
  mapfile -t names < <(viewers)
  [[ ${#names[@]} -gt 0 ]] || fail "no viewers rendered"
  for n in "${names[@]}"; do install_file host "/usr/local/bin/$n" 0755 || true; done
  [[ -z $VU ]] || install_file host /usr/local/bin/vh-view 0755 || true

  # dnscheck's timer (only when ns is on)
  if [[ -f $RENDER/host/etc/systemd/system/dnscheck.timer ]]; then
    local u=0
    install_file host /etc/systemd/system/dnscheck.service 0644 && u=1
    install_file host /etc/systemd/system/dnscheck.timer 0644 && u=1
    [[ $u -eq 0 ]] || { systemctl daemon-reload; changed "systemd daemon-reload (dnscheck)"; }
    unit_enable_now dnscheck.timer || true
  fi

  # sudoers: visudo -cf on the candidate before it goes in
  if [[ -f $RENDER/host$SUDOERS ]]; then
    visudo -cf "$RENDER/host$SUDOERS" >/dev/null 2>"$WORK/visudo" ||
      { sed 's/^/    /' "$WORK/visudo" >&2; fail "visudo rejected the rendered $SUDOERS: not installed"; }
    install_file host "$SUDOERS" 0440 || true
  fi

  [[ -n $VU ]] && viewer_user
  sshd_conf
  phase_done
}

viewer_user() {
  local home=/home/$VU
  if id -u "$VU" >/dev/null 2>&1; then
    unchanged "user $VU"
  else
    useradd --home-dir "$home" --no-create-home --shell /bin/sh --user-group "$VU"
    changed "user $VU created"
  fi
  [[ $(getent passwd "$VU" | cut -d: -f7) == /bin/sh ]] || { usermod --shell /bin/sh "$VU"; changed "$VU: shell /bin/sh"; }
  [[ $(getent shadow "$VU" | cut -d: -f2) == '*' ]] || { usermod -p '*' "$VU"; changed "$VU: no password (key logins only)"; }
  local g
  g=$(id -nG "$VU")
  [[ $g == "$VU" ]] || { usermod -G "" "$VU"; changed "$VU: no supplementary groups (was: $g)"; }
  local d
  for d in "$home" "$home/.ssh"; do
    if [[ $(stat -c '%U %G %a' "$d" 2>/dev/null || true) == "root root 755" ]]; then unchanged "$d root:root 0755"
    else install -d -o root -g root -m 0755 "$d"; changed "$d root:root 0755 (the viewer can't write to it)"; fi
  done

  # authorized_keys: every key forced to vh-view
  if [[ -z $KEYS_SRC || ! -f $KEYS_SRC ]]; then
    say "WARNING: no ${KEYS_SRC:-[viewers].authorized_keys_file}: $VU exists but nobody can log in as it"
    : > "$WORK/authorized_keys"
  else
    python3 -I - "$KEYS_SRC" "$WORK/authorized_keys" <<'PY' || fail "$KEYS_SRC: not usable (see above)"
import re, sys
src, out = sys.argv[1:3]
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
    keys.append(f'restrict,command="/usr/local/bin/vh-view" {m.group(1)} {m.group(2)}{m.group(3) or ""}')
if bad:
    sys.exit(1)
open(out, "w").write("".join(k + "\n" for k in keys))
PY
  fi
  local ak=$home/.ssh/authorized_keys
  if [[ -f $ak ]] && cmp -s "$WORK/authorized_keys" "$ak" && [[ $(stat -c '%U %G %a' "$ak") == "root root 644" ]]; then
    unchanged "$ak ($(grep -c . "$ak" || true) key(s), forced to vh-view)"
  else
    install -o root -g root -m 0644 "$WORK/authorized_keys" "$ak"
    changed "$ak: $(grep -c . "$ak" || true) key(s), each restrict,command=\"/usr/local/bin/vh-view\""
  fi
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
  # $VU alone, or $VU@<WireGuard network> ([host.sshd].service_users_wireguard_only, SR-21)
  [[ -z $VU || " $allowed" == *" $VU "* || " $allowed" == *" $VU@"* ]] || fail "sshd doesn't allow $VU: '$allowed' (another sshd_config.d file wins?)"
  say "sshd allowusers: ${allowed% }"
}

do_status() {
  local n
  for n in $(viewers) vh-view; do
    if [[ -f /usr/local/bin/$n ]]; then say "viewer: /usr/local/bin/$n"; else say "viewer: /usr/local/bin/$n MISSING"; fi
  done
  [[ -n $VU ]] || { say "no viewer user configured"; return; }
  if id -u "$VU" >/dev/null 2>&1; then
    say "user $VU: shell $(getent passwd "$VU" | cut -d: -f7), keys $(grep -c . "/home/$VU/.ssh/authorized_keys" 2>/dev/null || echo 0)"
    sudo -l -U "$VU" 2>/dev/null | sed "s/^/$PHASE  sudo: /" | tail -n 3
  else
    say "user $VU: absent"
  fi
}

case $ACTION in
  apply) do_apply ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, status)" >&2; exit 2 ;;
esac
