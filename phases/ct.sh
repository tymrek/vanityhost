# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# phases/ct.sh: Incus container helpers for the phases that build containers (06-logmon,
# 07-roles). Sourced after phases/lib.sh; uses its say/changed/unchanged/fail and $RENDER.
#
#   ct_ensure NAME NETWORK IP   create the container from [incus].image (default profile)
#                               with eth0 on NETWORK at IP (static DHCP lease), start it,
#                               wait for its network. An existing container on another
#                               network or address is refused, never renumbered.
#   ct_pkg NAME PKG...          apt-get install --no-install-recommends what's missing
#   ct_install_file NAME TARGET PATH [MODE]
#                               $RENDER/TARGET/PATH -> NAME:PATH (root:root, MODE, default
#                               0644) when content, mode or owner differ. The previous file
#                               is kept in $WORK/ct-prev/NAME/PATH (or noted as absent) so
#                               ct_restore can put it back. Returns 0 changed, 1 unchanged.
#   ct_install_src NAME SRC PATH MODE
#                               the same from a prepared local file (e.g. one with a secret
#                               filled in; its content is never printed)
#   ct_restore NAME PATH        put back what ct_install_file/ct_install_src replaced
#   ct_baseline NAME TARGET     what every container gets whatever its role: global
#                               service.d/zzzz-nnp.conf (NoNewPrivileges=yes for every
#                               service, restarting the container once on change) and the
#                               resolved drop-in (LLMNR=no, MulticastDNS=no; a neutral
#                               file name, the old vanityhost.conf is removed). Restarts
#                               systemd-resolved only when the drop-in changed.
#   ct_unit_enable_now NAME UNIT
#   ct_x NAME CMD...            incus exec NAME -- CMD...

ct_x() { local c=$1; shift; incus exec "$c" -- "$@"; }
# NAME -> its status (RUNNING, STOPPED, ...), empty if none. Not `incus list NAME`: that matches
# every instance whose name starts with NAME (vcpair -> vcpair, vcpair-fetch, vcpair-spare)
ct_state() { incus list -f csv -c ns 2>/dev/null | awk -F, -v n="$1" '$1 == n {print $2}'; }

ct_ensure() {
  local c=$1 net=$2 ip=$3 cur_net cur_ip i
  if ! incus info "$c" >/dev/null 2>&1; then
    incus init "$VH_INCUS_IMAGE" "$c" >/dev/null || fail "incus init $VH_INCUS_IMAGE $c"
    incus config device override "$c" eth0 "network=$net" "ipv4.address=$ip" >/dev/null ||
      fail "eth0 for $c ($net, $ip)"
    changed "container $c created from $VH_INCUS_IMAGE: eth0 $net $ip"
  else
    cur_net=$(incus config device get "$c" eth0 network 2>/dev/null || true)
    cur_ip=$(incus config device get "$c" eth0 ipv4.address 2>/dev/null || true)
    [[ $cur_net == "$net" && $cur_ip == "$ip" ]] ||
      fail "container $c exists with eth0 '${cur_net:-?}' '${cur_ip:-?}', not $net $ip: refusing to renumber it"
    unchanged "container $c: eth0 $net $ip"
  fi
  ct_nic_filter "$c" eth0
  if [[ $(ct_state "$c") != RUNNING ]]; then
    incus start "$c" || fail "incus start $c"
    changed "container $c started"
  fi
  for ((i = 0; i < 60; i++)); do
    ct_x "$c" sh -c "ip -4 -o addr show dev eth0 | grep -q ' $ip/' && ip -4 route | grep -q '^default'" 2>/dev/null && break
    sleep 1
  done
  ct_x "$c" sh -c "ip -4 -o addr show dev eth0 | grep -q ' $ip/'" 2>/dev/null ||
    fail "container $c has no $ip on eth0 after 60 s"
  ct_x "$c" systemctl is-system-running --wait >/dev/null 2>&1 || true
}

# C DEV: anti-spoofing on a container NIC (operator decision 2026-12-11): Incus drops what the
# container sends from any MAC but the NIC's own (mac_filtering) and any IPv4 source but its
# ipv4.address (ipv4_filtering; also its ARP). Every NIC has a fixed ipv4.address, which
# ipv4_filtering needs. IPv6: Incus's ipv6_filtering needs br_netfilter (it would send bridged
# traffic through the inet chains), so bridge isolate drops every IPv6 frame between containers
# instead (templates/host/etc/nftables-isolate.nft). Set live (Incus re-applies its filter).
# docs/security.md#anti-spoofing; checked by 30-containers and 65-roles, lab/test-antispoof.sh.
ct_nic_filter() {
  local c=$1 dev=$2 k cur
  for k in security.mac_filtering security.ipv4_filtering; do
    cur=$(incus config device get "$c" "$dev" "$k" 2>/dev/null || true)
    if [[ $cur == true ]]; then unchanged "$c: $dev $k"
    else incus config device set "$c" "$dev" "$k=true" >/dev/null || fail "$c: $dev $k=true"; changed "$c: $dev $k=true"; fi
  done
}

# C MEMORY: fail closed if the running container's live cgroup memory.max does not match MEMORY
ct_verify_memory_limit() {
  local c=$1 want_str=$2 want_bytes have_bytes cg="/sys/fs/cgroup/lxc.payload.$1/memory.max"
  [[ $(ct_state "$c") == RUNNING ]] || return 0
  want_bytes=$(python3 -I -c '
import re, sys
m = re.fullmatch(r"(\d+)\s*([KMGTP]i?B|[KMGTP]?B)?", sys.argv[1].strip())
if not m: sys.exit(1)
n = int(m.group(1))
u = {"": 1, "B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4,
     "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "TiB": 1024**4}[m.group(2) or ""]
print(n * u)
' "$want_str" 2>/dev/null) || fail "$c: cannot parse limits.memory '$want_str'"
  have_bytes=$(cat "$cg" 2>/dev/null || true)
  [[ $have_bytes == "$want_bytes" ]] ||
    fail "$c: live cgroup $cg is '${have_bytes:-missing}', want $want_bytes ($want_str)"
}

# C MEMORY CPU PROCESSES: Incus resource limits (SR-29: the decoys run code any internet
# client can feed; one of them must not take the host's memory, CPU or PIDs). Set live.
ct_limits() {
  local c=$1 kv k v cur
  for kv in "limits.memory=$2" "limits.cpu=$3" "limits.processes=$4"; do
    k=${kv%%=*} v=${kv#*=}
    cur=$(incus config get "$c" "$k" 2>/dev/null || true)
    if [[ $cur == "$v" ]]; then unchanged "$c: $k=$v"
    else incus config set "$c" "$k=$v" || fail "$c: incus config set $k=$v"; changed "$c: $k '${cur}' -> '$v'"; fi
  done
  ct_verify_memory_limit "$c" "$2"
}

ct_pkg() {
  local c=$1; shift
  local p missing=()
  for p in "$@"; do
    # shellcheck disable=SC2016  # ${Status} is dpkg-query's format, not a shell variable
    ct_x "$c" dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
  done
  if [[ ${#missing[@]} -eq 0 ]]; then unchanged "$c: packages: $*"; return 1; fi
  local err
  err=$(ct_x "$c" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 update -qq 2>&1 >/dev/null) ||
    fail "$c: apt-get update: $(grep -E '^(E|W|Err):' <<<"$err" | tail -n 3 | tr '\n' ' ')"
  ct_x "$c" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends -o DPkg::Lock::Timeout=600 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "${missing[@]}" >/dev/null ||
    fail "$c: apt-get install ${missing[*]}"
  changed "$c: packages installed: ${missing[*]}"
  return 0
}

ct_install_file() {
  local src=$RENDER/$2$3
  [[ -f $src ]] || fail "not rendered: $2$3"
  ct_install_src "$1" "$src" "$3" "${4:-0644}"
}

ct_install_src() { # NAME SRC PATH MODE: like ct_install_file, from any local file
  local c=$1 src=$2 path=$3 mode=$4 have want prev
  want="$(sha256sum < "$src" | cut -d' ' -f1) ${mode#0} root root"
  have=$(ct_x "$c" sh -c "[ -f '$path' ] && echo \"\$(sha256sum < '$path' | cut -d' ' -f1) \$(stat -c '%a %U %G' '$path')\"" 2>/dev/null || true)
  if [[ $have == "$want" ]]; then unchanged "$c:$path"; return 1; fi
  prev=$WORK/ct-prev/$c$path
  mkdir -p "$(dirname "$prev")"
  if [[ -n $have ]]; then
    incus file pull "$c$path" "$prev" >/dev/null && echo "${have#* }" > "$prev.meta"
  else
    : > "$prev.absent"
  fi
  incus file push --create-dirs --uid 0 --gid 0 --mode "$mode" "$src" "$c$path" >/dev/null ||
    fail "push $c:$path"
  changed "$c:$path"
  return 0
}

ct_restore() {
  local c=$1 path=$2 prev=$WORK/ct-prev/$1$2
  if [[ -f $prev.absent ]]; then ct_x "$c" rm -f "$path"
  elif [[ -f $prev ]]; then
    local mode own grp
    read -r mode own grp < "$prev.meta"
    incus file push --mode "0$mode" "$prev" "$c$path" >/dev/null && ct_x "$c" chown "$own:$grp" "$path"
  fi
}

ct_unit_enable_now() {
  local c=$1 u=$2 en ac
  en=$(ct_x "$c" systemctl is-enabled "$u" 2>/dev/null || true)
  ac=$(ct_x "$c" systemctl is-active "$u" 2>/dev/null || true)
  if [[ $en == enabled && $ac == active ]]; then unchanged "$c: $u enabled and active"; return 1; fi
  ct_x "$c" systemctl enable --now "$u" >/dev/null 2>&1 || fail "$c: systemctl enable --now $u"
  changed "$c: $u enabled and started (was: $en/$ac)"
  return 0
}

ct_baseline() {
  local c=$1 t=$2 ch=0
  # Decision 59 (2026-12-13, Option B): global service.d/zzzz-nnp.conf sorting after
  # /run/systemd/system/service.d/zzz-lxc-service.conf restores NoNewPrivileges=yes for
  # every systemd service in every container. Restart the container once on change so
  # early-boot daemons (dbus, networkd, resolved, journald, logind, polkit, udevd,
  # console-getty) inherit NoNewPrivs=1 from PID 1.
  if ct_install_file "$c" "$t" /etc/systemd/system/service.d/zzzz-nnp.conf; then
    incus restart "$c" >/dev/null || fail "$c: restart after installing service.d/zzzz-nnp.conf"
    local i
    for ((i = 0; i < 60; i++)); do
      ct_x "$c" sh -c "ip -4 -o addr show dev eth0 | grep -q 'inet '" 2>/dev/null && break
      sleep 1
    done
    ct_x "$c" sh -c "ip -4 -o addr show dev eth0 | grep -q 'inet '" 2>/dev/null ||
      fail "$c: eth0 has no IPv4 address 60 s after Option B restart"
    ct_x "$c" systemctl is-system-running --wait >/dev/null 2>&1 || true
    changed "$c: restarted (global NoNewPrivileges=yes active)"
  fi
  ct_install_file "$c" "$t" /etc/systemd/resolved.conf.d/50-local.conf && ch=1
  if ct_x "$c" test -e /etc/systemd/resolved.conf.d/vanityhost.conf; then
    ct_x "$c" rm -f /etc/systemd/resolved.conf.d/vanityhost.conf
    changed "$c: old resolved drop-in vanityhost.conf removed (now 50-local.conf)"; ch=1
  fi
  if [[ $ch -eq 1 ]]; then
    ct_x "$c" systemctl try-restart systemd-resolved.service
    changed "$c: systemd-resolved restarted (LLMNR and mDNS off)"
  fi
}
