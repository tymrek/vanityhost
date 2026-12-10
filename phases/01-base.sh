#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 01-base: hostname, packages, admin user, sshd hardening, sysctl, unattended-upgrades,
# time sync.
#
# usage: phases/01-base.sh [-c CONFIG]        (as root; default config ./config.toml)
#
# Lockout guards, checked before anything changes:
#   - [host].admin_user exists and has at least one SSH public key in authorized_keys
#     (this phase sets PasswordAuthentication no and AllowUsers <admin_user>)
#   - if this run comes over SSH, it comes as admin_user (AllowUsers would lock anyone
#     else out of the next login); see lib/session.sh
# The new sshd config is checked with `sshd -t` before ssh is reloaded; on error the
# previous file is put back. Existing sessions survive a reload.
#
# Hostname: [host].hostname via hostnamectl, and one /etc/hosts line
# "<[uplink].host_ip> <hostname>.<[site].domain> <hostname>". Lines that name the old or new
# host (or 127.0.1.1, Debian's installer default) are replaced; localhost lines stay.
#
# Time: systemd-timesyncd is enabled (unless another NTP daemon is active) and the phase
# waits up to NTP_WAIT_S (default 180) for NTPSynchronized=yes, else it fails.
#
# Exit: 0 ok · 1 failed (or refused by a guard) · 2 usage or config error.

PHASE=01-base
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=lib/session.sh
. "$ROOT/lib/session.sh"
phase_init "$@"
[[ $ACTION == apply ]] || { echo "$PHASE: no action '$ACTION' (only apply)" >&2; exit 2; }

NTP_WAIT_S=${NTP_WAIT_S:-180}
# Host packages for every later phase that runs on the host itself (Incus comes in 04).
HOST_PACKAGES=(ca-certificates curl jq gawk nftables wireguard-tools rsyslog
               unattended-upgrades bind9-dnsutils systemd-timesyncd sudo openssh-server)
AK_KEY='^[[:space:]]*([a-z0-9,=" -]+[[:space:]]+)?(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9]+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+AAAA'
U=$VH_HOST_ADMIN_USER

# ---------------------------------------------------------------- guards
pw=$(getent passwd "$U") || fail "admin user $U does not exist: create it with an SSH key first"
home=$(cut -d: -f6 <<<"$pw")
ak=$home/.ssh/authorized_keys
if ! [[ -r $ak ]] || ! grep -qE "$AK_KEY" "$ak"; then
  fail "no SSH public key in $ak: refusing to disable password login (lockout guard)"
fi
# SR-26: a short RSA key in the admin's own file is a warning, not a refusal (refusing here
# could lock the admin out; the service accounts' key files refuse them: 08, 09, 11)
re_rsa='^([0-9]+) [^ ]+ (.*) \(RSA\)$'
while read -r line; do
  if [[ $line =~ $re_rsa ]] && (( BASH_REMATCH[1] < 3072 )); then
    say "WARNING: $ak has an RSA key of ${BASH_REMATCH[1]} bits (${BASH_REMATCH[2]}): replace it with ed25519 (or RSA >= 3072) (SR-26)"
  fi
done < <(ssh-keygen -l -f "$ak" 2>/dev/null || true)
vh_session
if [[ $VH_SESSION_KIND == ssh ]]; then
  login=${SUDO_USER:-$(id -un)}
  [[ $login == "$U" ]] ||
    fail "this SSH session is $login, but AllowUsers will admit only $U: log in as $U (lockout guard)"
  say "session: SSH from ${VH_SESSION_SOURCE:-?} as $login (via $VH_SESSION_METHOD)"
else
  say "session: console"
fi

# ---------------------------------------------------------------- hostname
H=$VH_HOST_HOSTNAME
FQDN=$H.$VH_SITE_DOMAIN
old=$(hostnamectl --static 2>/dev/null || hostname)
[[ $old == localhost ]] && old=$H
# /etc/hosts first, so sudo and others resolve the new name the moment it's set
awk -v ip="$VH_UPLINK_HOST_IP" -v fq="$FQDN" -v h="$H" -v old="$old" '
  function ours(i) { return $i == h || $i == fq || $i == old || index($i, old ".") == 1 }
  /^[[:space:]]*(#|$)/ { print; next }
  {
    drop = ($1 == ip || $1 == "127.0.1.1")
    if ($1 != "127.0.0.1" && $1 != "::1") for (i = 2; i <= NF; i++) if (ours(i)) drop = 1
    if (!drop) { print; next }
    if (!done) { printf "%s\t%s %s\n", ip, fq, h; done = 1 }
  }
  END { if (!done) printf "%s\t%s %s\n", ip, fq, h }' /etc/hosts > "$WORK/hosts"
# not through a pipe: install_content must run in this shell so the change is counted
install_content /etc/hosts 0644 < "$WORK/hosts" || true
if [[ $(hostnamectl --static 2>/dev/null) == "$H" && $(hostname) == "$H" ]]; then
  unchanged "hostname $H"
else
  hostnamectl set-hostname "$H"
  changed "hostname: $old -> $H"
fi

# ---------------------------------------------------------------- packages
pkg_install "${HOST_PACKAGES[@]}" || true

# ---------------------------------------------------------------- admin user
if id -nG "$U" | tr ' ' '\n' | grep -qx sudo; then
  unchanged "$U in group sudo"
else
  usermod -aG sudo "$U"
  changed "$U added to group sudo"
fi

# ---------------------------------------------------------------- sshd
SSHD_CONF=/etc/ssh/sshd_config.d/10-hardening.conf
backup=$WORK/10-hardening.conf.prev
[[ -f $SSHD_CONF ]] && cp -p "$SSHD_CONF" "$backup"
if install_file host "$SSHD_CONF" 0644; then
  if ! err=$(sshd -t 2>&1); then
    if [[ -f $backup ]]; then cp -p "$backup" "$SSHD_CONF"; else rm -f "$SSHD_CONF"; fi
    fail "sshd -t rejected the new config, previous one restored: $err"
  fi
  systemctl reload ssh
  changed "ssh reloaded"
fi
T=$(sshd -T 2>/dev/null)
want_pw=$([[ $VH_HOST_SSHD_PASSWORD_AUTHENTICATION == 1 ]] && echo yes || echo no)
want_root=$([[ $VH_HOST_SSHD_PERMIT_ROOT_LOGIN == 1 ]] && echo yes || echo no)
got=$(awk '$1=="passwordauthentication"{a=$2} $1=="permitrootlogin"{b=$2} END{print a, b}' <<<"$T")
allowed=$(awk '$1=="allowusers"{print $2}' <<<"$T" | tr '\n' ' ')   # one line per user (09 adds the viewer user)
[[ $got == "$want_pw $want_root" && " $allowed" == *" $U "* ]] ||
  fail "effective sshd settings are '$got', allowusers '$allowed'; expected '$want_pw $want_root' and $U allowed (another sshd_config.d file wins?)"
say "sshd effective: passwordauthentication $want_pw, permitrootlogin $want_root, allowusers ${allowed% }"

# ---------------------------------------------------------------- sysctl
SYSCTL_CONF=/etc/sysctl.d/90-quic.conf
if [[ -f $RENDER/host$SYSCTL_CONF ]]; then
  install_file host "$SYSCTL_CONF" 0644 || true
  while IFS='=' read -r k v; do
    [[ -n $k && $k != \#* ]] || continue
    cur=$(sysctl -n "$k")
    if [[ $cur == "$v" ]]; then
      unchanged "sysctl $k = $v"
    else
      sysctl -qw "$k=$v"
      changed "sysctl $k: $cur -> $v"
    fi
  done < "$SYSCTL_CONF"
fi

# ---------------------------------------------------------------- unattended-upgrades
install_file host /etc/apt/apt.conf.d/20auto-upgrades 0644 || true
uu=$(apt-config shell X APT::Periodic::Unattended-Upgrade | sed -n "s/^X='\(.*\)'$/\1/p")
want_uu=$([[ ${VH_HOST_UNATTENDED_UPGRADES:-1} == 1 ]] && echo 1 || echo 0)
[[ $uu == "$want_uu" ]] || fail "APT::Periodic::Unattended-Upgrade is '$uu', expected '$want_uu'"
if [[ $want_uu == 1 ]]; then
  unit_enable_now apt-daily-upgrade.timer || true
fi

# ---------------------------------------------------------------- time
other=""
for u in chrony ntpsec ntp openntpd; do
  [[ $(systemctl is-active "$u" 2>/dev/null || true) == active ]] && other=$u
done
if [[ -n $other ]]; then
  say "time: $other is active; leaving it in charge (systemd-timesyncd not enabled)"
else
  unit_enable_now systemd-timesyncd.service || true
  if [[ $(timedatectl show -p NTP --value 2>/dev/null) != yes ]]; then
    timedatectl set-ntp true
    changed "timedatectl set-ntp true"
  fi
fi
waited=0
until [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]]; do
  [[ $waited -lt $NTP_WAIT_S ]] || fail "clock not synchronised after ${NTP_WAIT_S}s (timedatectl timesync-status)"
  sleep 5; waited=$((waited + 5))
done
say "time: synchronised$([[ $waited -gt 0 ]] && echo " after ${waited}s")"

phase_done
