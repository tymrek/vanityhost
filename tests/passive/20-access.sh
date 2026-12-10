#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck disable=SC2015  # "A && ok || bad": ok always succeeds
# 20-access: SSH, WireGuard and the viewer user: the ways in, and that they're narrow.
# shellcheck source=tests/lib.sh
. "$(dirname "$0")/../lib.sh"
S=$(sshd -T 2>/dev/null)
[[ -n $S ]] || bad "sshd -T printed nothing"
grep -qx 'passwordauthentication no' <<<"$S" && ok "sshd: no passwords" || bad "sshd allows passwords"
grep -qx 'permitrootlogin no' <<<"$S" && ok "sshd: no root login" || bad "sshd allows root login"
allowed=$(awk '$1 == "allowusers" {print $2}' <<<"$S" | sort | tr '\n' ' ')
# 11-backup adds its pull user (it runs after 10: only once it has)
pu=""
# the render (lib/render.py) lists the pull user whenever [backup].enabled, so 01-base and
# 09-viewers already install it, before 11-backup creates the account (an AllowUsers entry
# for a user that doesn't exist admits no one): follow the config, not the phase state
[[ ${VH_BACKUP_ENABLED:-0} == 1 ]] && pu=${VH_BACKUP_PULL_USER:-vhbackup}
# the viewer and pull users only from the WireGuard network unless
# [host.sshd].service_users_wireguard_only = false (SR-21)
sfx=""
if [[ ${VH_HOST_SSHD_SERVICE_USERS_WIREGUARD_ONLY:-1} == 1 ]]; then
  sfx=@$(python3 -I -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$VH_WIREGUARD_ADDRESS")
fi
svc=$(printf '%s\n' "${VH_VIEWERS_USER:-}" "$pu" | grep . | sed "s|\$|$sfx|" || true)
want=$(printf '%s\n' "$VH_HOST_ADMIN_USER" "$svc" | grep . | sort | tr '\n' ' ')
[[ $allowed == "$want" ]] && ok "sshd AllowUsers: $allowed" || bad "sshd AllowUsers is '$allowed', expected '$want'"
IF=$VH_WIREGUARD_INTERFACE
if ip link show dev "$IF" >/dev/null 2>&1; then
  ok "$IF up"
  [[ $(wg show "$IF" listen-port) == "$VH_WIREGUARD_LISTEN_PORT" ]] && ok "$IF listens on $VH_WIREGUARD_LISTEN_PORT" || bad "$IF listen port"
  n=$(wg show "$IF" peers | wc -l); w=$(wc -w <<<"$VH_PEER_NAMES")
  [[ $n -eq $w ]] && ok "$IF: $n peer(s) as configured" || bad "$IF has $n peers, config $w"
  if [[ ! -r /etc/wireguard/$IF.conf ]]; then bad "/etc/wireguard/$IF.conf missing"
  elif grep -qi privatekey "/etc/wireguard/$IF.conf"; then bad "a private key in $IF.conf"
  else ok "no private key in $IF.conf (PostUp loads it)"; fi
else bad "$IF is down"; fi
if [[ -n ${VH_VIEWERS_USER:-} ]]; then
  U=$VH_VIEWERS_USER
  [[ $(getent shadow "$U" | cut -d: -f2) == '*' ]] && ok "$U: no password" || bad "$U has a password"
  [[ $(id -nG "$U") == "$U" ]] && ok "$U: no groups" || bad "$U is in groups: $(id -nG "$U")"
  got=$(sudo -l -U "$U" 2>/dev/null | grep -o '/usr/local/bin/[a-z]*' | sort -u | tr '\n' ' ')
  want=$(awk -F'\t' '$1 == "host" && $2 ~ "^/usr/local/bin/" {sub("^/usr/local/bin/", "", $2); print "/usr/local/bin/" $2}' "$RENDER/MANIFEST.tsv" | grep -vx -e /usr/local/bin/ctinit -e /usr/local/bin/vh-view | sort | tr '\n' ' ')
  [[ -n $want && $got == "$want" ]] && ok "sudo for $U: exactly the viewers" || bad "sudo for $U: '$got' (expected '$want'; an empty expectation is a FAIL)"
  ak=/home/$U/.ssh/authorized_keys
  if [[ -s $ak ]]; then
    [[ $(grep -vc '^restrict,command="/usr/local/bin/vh-view" ' "$ak") -eq 0 ]] && ok "every $U key forced to vh-view" || bad "a $U key without the forced command"
  else skip "$U has no keys"; fi
  out=$(cd / && runuser -u "$U" -- env SSH_ORIGINAL_COMMAND="id" SSH_CLIENT="selftest 0 0" /usr/local/bin/vh-view 2>&1) &&
    bad "vh-view ran 'id' for $U" || { grep -q 'not allowed' <<<"$out" && ok "vh-view refuses a non-viewer command" || bad "vh-view: $out"; }
else skip "no viewer user configured"; fi
done_
