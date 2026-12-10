#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# preflight.sh: read-only readiness check for a vanityhost install.
#
# usage: preflight.sh [-c CONFIG] [--no-network] [--no-color]
#   -c CONFIG      config file (default: ./config.toml)
#   --no-network   skip checks that send packets (ping, HTTPS, DNS, TCP connects)
#
# HTTPS checks use curl, or Python urllib (same timeout, certificate and host name
# verification) when curl is absent. The SSH session and its source address come from
# lib/session.sh, which also works under sudo.
#
# Prerequisite: python3 >= 3.11 (reads the TOML config). Checked first, in plain sh.
# Changes nothing: no package installs, no writes outside the terminal, no service or
# firewall changes. Run it as root for the full set. Without root, the checks that need
# it (other users' authorized_keys, sshd -T, the nftables ruleset) are reported as SKIP.
#
# Exit: 0 no FAIL rows · 1 at least one FAIL · 2 usage error, unreadable config, or a
# missing prerequisite.

# ---- POSIX sh preamble: must run under any /bin/sh, before bash is known to exist ----
if ! command -v python3 >/dev/null 2>&1 ||
   ! python3 -I -c 'import sys, tomllib; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
  found=$(python3 -I -c 'import platform; print(platform.python_version())' 2>/dev/null || echo none)
  echo "preflight: python3 >= 3.11 is a prerequisite (found: $found)." >&2
  echo "  install it first, as root:  apt-get install python3" >&2
  exit 2
fi
if [ -z "${BASH_VERSION:-}" ]; then
  if ! command -v bash >/dev/null 2>&1; then
    echo "preflight: bash is a prerequisite. Install it first, as root: apt-get install bash" >&2
    exit 2
  fi
  exec bash "$0" "$@"
fi
# ---- end of sh preamble; bash from here on ----

set -euo pipefail
export LC_ALL=C

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CONFIG=./config.toml
NETWORK=1
COLOR=1
[[ -t 1 ]] || COLOR=0

usage() { sed -n '3,/^$/s/^# \{0,1\}//p' "$0"; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--config) [[ $# -ge 2 ]] || usage; CONFIG=$2; shift 2 ;;
    --no-network) NETWORK=0; shift ;;
    --no-color) COLOR=0; shift ;;
    -h|--help) usage ;;
    *) echo "preflight: unknown argument: $1" >&2; usage ;;
  esac
done

# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------
declare -A COUNT=([PASS]=0 [WARN]=0 [FAIL]=0 [INFO]=0 [SKIP]=0)
color_of() {
  [[ $COLOR -eq 1 ]] || return 0
  case "$1" in
    PASS) printf '\033[32m' ;; WARN) printf '\033[33m' ;; FAIL) printf '\033[1;31m' ;;
    INFO) printf '\033[36m' ;; SKIP) printf '\033[2m' ;;
  esac
}
reset() { if [[ $COLOR -eq 1 ]]; then printf '\033[0m'; fi; }

section() {
  printf '\n%s\n' "== $1"
}

# row LEVEL CHECK DETAIL
row() {
  local level=$1 name=$2 detail=${3:-}
  COUNT[$level]=$(( ${COUNT[$level]} + 1 ))
  printf '%s%-4s%s  %-26s %s\n' "$(color_of "$level")" "$level" "$(reset)" "$name" "$detail"
}

have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [[ $(id -u) -eq 0 ]]; }

# ---------------------------------------------------------------------------
# 0. bootstrap (python3 >= 3.11 was checked by the sh preamble)
# ---------------------------------------------------------------------------
printf 'vanityhost preflight · %s · %s\n' "$(hostname)" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
printf 'config: %s · network checks: %s · root: %s\n' "$CONFIG" \
  "$([[ $NETWORK -eq 1 ]] && echo on || echo off)" "$(is_root && echo yes || echo no)"

section "bootstrap"
row PASS python3 "$(python3 -I -c 'import platform; print(platform.python_version())')"

if [[ ! -r $CONFIG ]]; then
  row FAIL config "cannot read $CONFIG (copy config.example.toml and edit it)"
  exit 2
fi
if ! ENV_OUT=$(python3 -I -B "$HERE/lib/config.py" env "$CONFIG" 2>&1); then
  row FAIL config "$ENV_OUT"
  exit 2
fi
eval "$ENV_OUT"
row PASS config "$CONFIG parsed"

# ---------------------------------------------------------------------------
# 1. config consistency (pure, no system access)
# ---------------------------------------------------------------------------
section "config"
while IFS=$'\t' read -r level name detail; do
  [[ -n $level ]] && row "$level" "${name#config.}" "$detail"
done < <(python3 -I -B "$HERE/lib/config.py" check "$CONFIG")

# ---------------------------------------------------------------------------
# 2. operating system
# ---------------------------------------------------------------------------
section "os"
OS_ID=unknown OS_VER=unknown OS_NAME=unknown
if [[ -r /etc/os-release ]]; then
  # shellcheck source=/dev/null
  OS_ID=$(. /etc/os-release && echo "${ID:-unknown}")
  # shellcheck source=/dev/null
  OS_VER=$(. /etc/os-release && echo "${VERSION_ID:-unknown}")
  # shellcheck source=/dev/null
  OS_NAME=$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")
fi
if [[ $OS_ID == debian && $OS_VER == 13 ]]; then
  row PASS os "$OS_NAME"
else
  row FAIL os "$OS_NAME: v1 supports Debian 13 only"
fi
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|aarch64) row PASS arch "$ARCH" ;;
  *) row FAIL arch "$ARCH: supported are x86_64 and aarch64" ;;
esac
VIRT=$(systemd-detect-virt 2>/dev/null || true)
if [[ -n $VIRT && $VIRT != none ]]; then
  if systemd-detect-virt --container >/dev/null 2>&1; then
    row FAIL virt "$VIRT container: the host must be a VM or bare metal (needs its own kernel)"
  else
    row INFO virt "$VIRT VM"
  fi
else
  row INFO virt "bare metal"
fi

# ---------------------------------------------------------------------------
# 3. kernel features
# ---------------------------------------------------------------------------
section "kernel"
KREL=$(uname -r)
row INFO kernel "$KREL"

# mod_available NAME: built in, loaded, or loadable (no loading is attempted)
mod_available() {
  local m=$1
  [[ -d /sys/module/$m ]] && return 0
  grep -qE "/${m}\.ko(\.[a-z]+)?$" "/lib/modules/$KREL/modules.builtin" 2>/dev/null && return 0
  modinfo -k "$KREL" "$m" >/dev/null 2>&1 && return 0
  return 1
}
# name : why
MODULES=(
  "nf_tables:nftables"
  "nf_conntrack:ct state"
  "nf_nat:Incus forwards (DNAT) and the NOTIFY SNAT"
  "nf_conntrack_bridge:ct state in the bridge isolate table"
  "nft_meta_bridge:meta ibrname in the bridge isolate table"
  "nf_log_syslog:TELESCOPE / FWD-DROP / HONEY-OUT log rules"
  "bridge:Incus bridges"
  "veth:container NICs"
  "wireguard:admin tunnel"
)
missing=()
for entry in "${MODULES[@]}"; do
  m=${entry%%:*}
  mod_available "$m" || missing+=("$m (${entry#*:})")
done
if [[ ${#missing[@]} -eq 0 ]]; then
  row PASS modules "${#MODULES[@]} required modules available"
else
  row FAIL modules "missing: $(IFS=';'; echo "${missing[*]}")"
fi

if [[ -r /sys/fs/cgroup/cgroup.controllers ]]; then
  row PASS cgroup2 "unified hierarchy: $(tr '\n' ' ' < /sys/fs/cgroup/cgroup.controllers)"
else
  row FAIL cgroup2 "no cgroup v2 unified hierarchy (Incus needs it)"
fi
userns=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 0)
if [[ $userns -gt 0 ]]; then
  row PASS userns "max_user_namespaces = $userns"
else
  row FAIL userns "user namespaces disabled (unprivileged Incus containers need them)"
fi

# ---------------------------------------------------------------------------
# 4. tools already present (installer adds what's missing; info only)
# ---------------------------------------------------------------------------
section "tools"
present=() absent=()
for t in nft incus wg ip ss curl jq gawk rsyslogd sshd; do
  if have "$t" || [[ -x /usr/sbin/$t ]]; then present+=("$t"); else absent+=("$t"); fi
done
row INFO present "${present[*]:-none}"
[[ ${#absent[@]} -gt 0 ]] && row INFO "to install" "${absent[*]}"

# ---------------------------------------------------------------------------
# 5. network
# ---------------------------------------------------------------------------
section "network"
IF=$VH_UPLINK_INTERFACE
if [[ -d /sys/class/net/$IF ]]; then
  state=$(cat "/sys/class/net/$IF/operstate" 2>/dev/null || echo unknown)
  if [[ $state == up ]]; then
    row PASS uplink "$IF is up"
  else
    row WARN uplink "$IF is $state"
  fi
else
  all=(/sys/class/net/*)
  row WARN uplink "$IF does not exist (interfaces: ${all[*]##*/})"
fi

# extra physical NICs: info only
extra=()
for d in /sys/class/net/*; do
  n=${d##*/}
  [[ $n == "$IF" || ! -e $d/device ]] && continue
  extra+=("$n($(cat "$d/operstate" 2>/dev/null || echo ?))")
done
[[ ${#extra[@]} -gt 0 ]] && row INFO "other NICs" "${extra[*]} (not used)"

# addresses on the uplink
ifaddrs=$(ip -4 -o addr show dev "$IF" 2>/dev/null || true)
if grep -qE "inet ${VH_UPLINK_HOST_IP//./\\.}/[0-9]+ " <<<"$ifaddrs"; then
  row PASS host_ip "$VH_UPLINK_HOST_IP is on $IF"
else
  row FAIL host_ip "$VH_UPLINK_HOST_IP is not on $IF: the install would cut this host off"
fi

defgw=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++){if($i=="via")g=$(i+1);if($i=="dev")d=$(i+1)}} {print g" "d; exit}')
if [[ $defgw == "$VH_UPLINK_GATEWAY $IF" ]]; then
  row PASS gateway "default route via $VH_UPLINK_GATEWAY dev $IF"
else
  row FAIL gateway "default route is '${defgw:-none}', config says $VH_UPLINK_GATEWAY dev $IF"
fi

if [[ $NETWORK -eq 1 ]] && have ping; then
  if ping -n -c 1 -W "$VH_PREFLIGHT_NET_TIMEOUT_S" "$VH_UPLINK_GATEWAY" >/dev/null 2>&1; then
    row PASS gateway.ping "$VH_UPLINK_GATEWAY answers"
  else
    row WARN gateway.ping "$VH_UPLINK_GATEWAY does not answer ping (may be filtered)"
  fi
fi

# the other public addresses: already local (re-run), free, or used by someone else
local_ips=$(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
for a in $VH_PUBLIC_IPS; do
  [[ $a == "$VH_UPLINK_HOST_IP" ]] && continue
  if grep -qxF "$a" <<<"$local_ips"; then
    row INFO "public $a" "already configured on this host"
  elif [[ $NETWORK -eq 1 ]] && have ping && ping -n -c 1 -W 1 "$a" >/dev/null 2>&1; then
    row WARN "public $a" "answers ping but is not on this host: is it in use elsewhere?"
  else
    row PASS "public $a" "free"
  fi
done

# private ranges must not collide with existing routes (except our own bridges on re-run)
check_range() { # NAME CIDR OWN_DEV
  local name=$1 cidr=$2 own=$3 hits
  hits=$(python3 -I - "$cidr" "$own" <<'PY'
import ipaddress, subprocess, sys
want, own = ipaddress.ip_network(sys.argv[1]), sys.argv[2]
out = subprocess.run(["ip", "-4", "-o", "route", "show", "table", "all"],
                     capture_output=True, text=True).stdout
for line in out.splitlines():
    f = line.split()
    dst = f[0] if f[0] not in ("local", "broadcast", "unicast") else f[1]
    if dst == "default":
        continue
    try:
        n = ipaddress.ip_network(dst, strict=False)
    except ValueError:
        continue
    dev = f[f.index("dev") + 1] if "dev" in f else "?"
    if n.overlaps(want) and dev != own and n.prefixlen > 0:
        print(f"{n} dev {dev}")
PY
)
  if [[ -z $hits ]]; then
    row PASS "range $name" "$cidr does not collide with existing routes"
  else
    row FAIL "range $name" "$cidr overlaps: $(sort -u <<<"$hits" | tr '\n' ' ')"
  fi
}
check_range backnet "$VH_BACKNET_CIDR" "$VH_BACKNET_BRIDGE"
[[ " $VH_ROLES " == *" honey "* ]] && check_range honeynet "$VH_HONEYNET_CIDR" "$VH_HONEYNET_BRIDGE"
check_range wireguard "$VH_WG_NET" "$VH_WIREGUARD_INTERFACE"

# ---------------------------------------------------------------------------
# 6. ports
# ---------------------------------------------------------------------------
section "ports"
# listeners: proto local-addr:port
LISTEN=$(ss -H -lntu 2>/dev/null | awk '{print $1" "$5}')
listeners_on() { # PROTO PORT -> matching local addresses
  awk -v p="$1" -v port="$2" '$1==p { n=split($2,a,":"); if (a[n]==port) print $2 }' <<<"$LISTEN"
}
wild() { grep -E '^(0\.0\.0\.0|\*|\[::\]):' || true; }

if [[ -n $(listeners_on tcp 22) ]]; then
  row PASS ssh "something listens on 22/tcp ($(listeners_on tcp 22 | tr '\n' ' '))"
else
  row FAIL ssh "nothing listens on 22/tcp"
fi
for spec in udp:53 tcp:53 tcp:80 tcp:443 udp:443; do
  p=${spec%%:*} n=${spec#*:}
  w=$(listeners_on "$p" "$n" | wild)
  blk=$(listeners_on "$p" "$n" | grep -F -e "$(tr ' ' '\n' <<<"$VH_PUBLIC_IPS")" || true)
  if [[ -n $w || -n $blk ]]; then
    row WARN "$n/$p" "host already listens on $(tr '\n' ' ' <<<"$w $blk"): conflicts with Incus forwards/dnsmasq"
  else
    row PASS "$n/$p" "free on the host"
  fi
done
if [[ -n $(listeners_on udp "$VH_WIREGUARD_LISTEN_PORT") ]]; then
  row WARN "$VH_WIREGUARD_LISTEN_PORT/udp" "a userspace listener holds the WireGuard port"
elif [[ -d /sys/class/net/$VH_WIREGUARD_INTERFACE ]]; then
  row INFO "$VH_WIREGUARD_LISTEN_PORT/udp" "$VH_WIREGUARD_INTERFACE already exists (re-run)"
else
  row PASS "$VH_WIREGUARD_LISTEN_PORT/udp" "free"
fi

# ---------------------------------------------------------------------------
# 7. admin access: an SSH key must be in place before lockdown
# ---------------------------------------------------------------------------
section "access"
U=$VH_HOST_ADMIN_USER
if pw=$(getent passwd "$U"); then
  home=$(cut -d: -f6 <<<"$pw")
  row PASS user "$U exists (home $home)"
  ak=$home/.ssh/authorized_keys
  if [[ -r $ak ]]; then
    nkeys=$(grep -cE '^[[:space:]]*([a-z0-9,=" -]+[[:space:]]+)?(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9]+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+AAAA' "$ak" || true)
    if [[ $nkeys -gt 0 ]]; then
      row PASS ssh_key "$nkeys key(s) in $ak"
    else
      row FAIL ssh_key "no public keys in $ak: password login is disabled at lockdown"
    fi
  elif [[ -e $ak ]]; then
    row SKIP ssh_key "$ak not readable (run as root)"
  elif is_root || [[ $(id -un) == "$U" ]]; then
    row FAIL ssh_key "$ak does not exist: password login is disabled at lockdown"
  else
    row SKIP ssh_key "cannot see $ak (run as root)"
  fi
else
  row FAIL user "$U does not exist (create it and install its SSH key first)"
fi

if is_root && have sshd; then
  T=$(sshd -T 2>/dev/null || true)
  pk=$(awk '$1=="pubkeyauthentication"{print $2}' <<<"$T")
  pa=$(awk '$1=="passwordauthentication"{print $2}' <<<"$T")
  if [[ $pk == yes ]]; then
    row PASS sshd "pubkeyauthentication yes (passwordauthentication ${pa:-?}, set to no at lockdown)"
  else
    row FAIL sshd "pubkeyauthentication ${pk:-unknown}: key login would not work"
  fi
else
  row SKIP sshd "sshd -T needs root"
fi

# where is this session coming from, and will it survive lockdown?
# lib/session.sh walks the process ancestry to sshd (sudo drops SSH_CONNECTION), with
# loginctl as the fallback. VH_SESSION_* stay set for anything that sources this later.
# shellcheck source=lib/session.sh
. "$HERE/lib/session.sh"
vh_session
how="via $VH_SESSION_METHOD${VH_SESSION_SSHD_PID:+, sshd pid $VH_SESSION_SSHD_PID}"
if [[ $VH_SESSION_KIND == ssh && -z $VH_SESSION_SOURCE ]]; then
  row WARN session "SSH session ($how) but its source address is unknown: can't tell whether it survives lockdown"
elif [[ $VH_SESSION_KIND == ssh ]]; then
  src=$VH_SESSION_SOURCE
  if [[ $VH_ADMIN_HOME_SSH_FALLBACK == 1 && $src == "$VH_ADMIN_HOME_IP" ]]; then
    row PASS session "SSH from $src = home_ip, break-glass rule keeps it ($how)"
  elif python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]) not in ipaddress.ip_network(sys.argv[2]))' "$src" "$VH_WG_NET" 2>/dev/null; then
    row PASS session "SSH from $src over WireGuard ($how)"
  else
    row WARN session "SSH from $src ($how): after lockdown only WireGuard$([[ $VH_ADMIN_HOME_SSH_FALLBACK == 1 ]] && echo " and $VH_ADMIN_HOME_IP") can reach sshd; bring the tunnel up first"
  fi
else
  row INFO session "not an SSH session (console)"
fi

# ---------------------------------------------------------------------------
# 8. resources
# ---------------------------------------------------------------------------
section "resources"
dpath=/var/lib/incus
[[ -d $dpath ]] || dpath=/var/lib
[[ -d $dpath ]] || dpath=/
free_gb=$(df -P -BG "$dpath" | awk 'NR==2{gsub("G","",$4); print $4}')
fs=$(df -P "$dpath" | awk 'NR==2{print $6}')
if [[ $free_gb -lt $VH_PREFLIGHT_MIN_DISK_FREE_GB ]]; then
  row FAIL disk "${free_gb} GiB free on $fs (minimum $VH_PREFLIGHT_MIN_DISK_FREE_GB)"
elif [[ $free_gb -lt $VH_PREFLIGHT_WARN_DISK_FREE_GB ]]; then
  row WARN disk "${free_gb} GiB free on $fs (recommended $VH_PREFLIGHT_WARN_DISK_FREE_GB)"
else
  row PASS disk "${free_gb} GiB free on $fs"
fi
# 13-disk's day-1 steady-state warning (docs/design/disk-alerting.md, decision 2): live use
# plus K snapshots of every container (K = snapshot_expiry in days, daily snapshots) at or
# over [disk].warn_pct: the disk is too small for the retention. From the last disk check if
# there is one, else estimated from the pool's containers; nothing to project before 05/07.
if [[ ${VH_DISK_ENABLED:-1} == 1 ]]; then
  sp=$(python3 -I - "/var/lib/incus/storage-pools/${VH_INCUS_STORAGE_POOL:-default}" "${VH_INCUS_SNAPSHOT_EXPIRY:-7d}" <<'PY' 2>/dev/null || true
import json, os, re, subprocess, sys
pool, exp = sys.argv[1], sys.argv[2]
try:
    d = json.load(open("/var/lib/vanityhost/disk.json"))
    print(d["mounts"][d["pool"]]["steady_pct"], "last-check")
    sys.exit(0)
except (OSError, ValueError, KeyError, TypeError):
    pass
cts = os.path.join(pool, "containers")
if not os.path.isdir(cts) or not os.listdir(cts):
    sys.exit(0)
m = re.fullmatch(r"(\d+)d", exp.strip())
k = int(m.group(1)) if m else 7
du = lambda p: int(subprocess.run(["du", "-sxB1", p], capture_output=True, text=True).stdout.split()[0] or 0) if os.path.isdir(p) else 0
live, snaps = du(cts), du(os.path.join(pool, "containers-snapshots"))
v = os.statvfs(pool)
total, used = v.f_blocks * v.f_frsize, (v.f_blocks - v.f_bfree) * v.f_frsize
print(round(100 * (used - snaps + max(snaps, k * live)) / total), "estimate")
PY
)
  if [[ -n $sp ]]; then
    read -r spct how <<<"$sp"
    if [[ $spct -ge ${VH_DISK_WARN_PCT:-80} ]]; then
      row WARN disk-steady "projected steady state ${spct}% (${how}) >= ${VH_DISK_WARN_PCT:-80}%: too small for the snapshot retention (docs/runbook.md#disk-steady-state)"
    else
      row PASS disk-steady "projected steady state ${spct}% (${how})"
    fi
  fi
fi
ram_mb=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
if [[ $ram_mb -lt $VH_PREFLIGHT_MIN_RAM_MB ]]; then
  row FAIL ram "${ram_mb} MiB (minimum $VH_PREFLIGHT_MIN_RAM_MB)"
elif [[ $ram_mb -lt $VH_PREFLIGHT_WARN_RAM_MB ]]; then
  row WARN ram "${ram_mb} MiB (recommended $VH_PREFLIGHT_WARN_RAM_MB)"
else
  row PASS ram "${ram_mb} MiB"
fi

# ---------------------------------------------------------------------------
# 9. clock
# ---------------------------------------------------------------------------
section "clock"
if have timedatectl; then
  sync=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)
  if [[ $sync == yes ]]; then
    row PASS ntp "synchronized"
  else
    row WARN ntp "NTPSynchronized=$sync (TLS, ACME and log timestamps need a correct clock)"
  fi
else
  row SKIP ntp "no timedatectl"
fi

# ---------------------------------------------------------------------------
# 10. reachability
# ---------------------------------------------------------------------------
section "reachability"
if [[ $NETWORK -eq 0 ]]; then
  row SKIP network "--no-network"
else
  # http_head URL: status line + headers on stdout, like `curl -sS -I`; non-zero exit on
  # connection/TLS errors only (an HTTP error status is still an answer). curl if present,
  # else Python urllib with the same timeout and certificate + hostname verification.
  if have curl; then
    client=curl
    http_head() { curl -sS -I -m "$VH_PREFLIGHT_NET_TIMEOUT_S" "$1" 2>&1; }
  else
    client=urllib
    http_head() {
      python3 -I - "$1" "$VH_PREFLIGHT_NET_TIMEOUT_S" <<'PY' 2>&1
import ssl, sys, urllib.error, urllib.request
url, timeout = sys.argv[1], float(sys.argv[2])
ctx = ssl.create_default_context()          # verifies the chain and the host name
req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "vanityhost-preflight"})
try:
    r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
except urllib.error.HTTPError as e:         # 4xx/5xx: the server answered
    r = e
except Exception as e:
    print(f"urllib: {getattr(e, 'reason', e)}")
    sys.exit(1)
print(f"HTTP/{r.version / 10:g} {r.status}")
for k, v in r.headers.items():
    print(f"{k}: {v}")
PY
    }
  fi
  first=1
  for url in $VH_PREFLIGHT_REACHABILITY_URLS; do
    hdr=$(http_head "$url") && rc=0 || rc=$?
    if [[ $rc -eq 0 ]]; then
      code=$(awk 'NR==1{print $2}' <<<"$hdr")
      row PASS "https" "$url → HTTP $code ($client)"
      if [[ $first -eq 1 ]]; then
        first=0
        d=$(awk -F': ' 'tolower($1)=="date"{print $2}' <<<"$hdr" | tr -d '\r')
        if [[ -n $d ]] && remote=$(date -u -d "$d" +%s 2>/dev/null); then
          skew=$(( $(date -u +%s) - remote )); skew=${skew#-}
          if [[ $skew -gt $VH_PREFLIGHT_MAX_CLOCK_SKEW_S ]]; then
            row FAIL clock.skew "${skew}s vs $url (FAIL above $VH_PREFLIGHT_MAX_CLOCK_SKEW_S s)"
          elif [[ $skew -gt $VH_PREFLIGHT_WARN_CLOCK_SKEW_S ]]; then
            row WARN clock.skew "${skew}s vs $url (WARN above $VH_PREFLIGHT_WARN_CLOCK_SKEW_S s)"
          else
            row PASS clock.skew "${skew}s vs $url"
          fi
        fi
      fi
    else
      row FAIL "https" "$url: $(tail -n1 <<<"$hdr")"
    fi
  done
  if [[ $VH_ALERTS_DISCORD == 1 ]]; then
    if http_head https://discord.com/api/v10/gateway >/dev/null; then
      row PASS discord "discord.com API reachable"
    else
      row WARN discord "discord.com unreachable: DEFCON alerts would not arrive"
    fi
  fi
  if [[ " $VH_ROLES " == *" ns "* ]]; then
    for a in $VH_DNS_NOTIFY_TO; do
      if timeout "$VH_PREFLIGHT_NET_TIMEOUT_S" bash -c "exec 3<>/dev/tcp/$a/53" 2>/dev/null; then
        row PASS "notify $a" "53/tcp reachable"
      else
        row WARN "notify $a" "53/tcp not reachable from here"
      fi
    done
  fi
fi

# ---------------------------------------------------------------------------
# 11. existing state (re-run / adoption): info only
# ---------------------------------------------------------------------------
section "existing state"
if have incus && incus list -f csv -c n >/dev/null 2>&1; then
  inst=$(incus list -f csv -c n 2>/dev/null | tr '\n' ' ')
  row INFO incus "instances: ${inst:-none}"
else
  row INFO incus "not installed or not accessible"
fi
if is_root && have nft; then
  tabs=$(nft list tables 2>/dev/null | awk '{print $2"/"$3}' | tr '\n' ' ')
  row INFO nftables "tables: ${tabs:-none}"
else
  row SKIP nftables "listing tables needs root"
fi
for k in ALERTS_FILE ZNC_CONFIG_FILE HONEY_CREDS_FILE; do
  v="VH_SECRETS_$k"; f=${!v:-}
  [[ -z $f ]] && continue
  if [[ -e $f ]]; then
    perm=$(stat -c '%a %U' "$f" 2>/dev/null || echo '?')
    if [[ $perm == "600 root" ]]; then
      row PASS "secret ${f##*/}" "$f present, 0600 root"
    else
      row WARN "secret ${f##*/}" "$f is $perm (want 600 root)"
    fi
  else
    row INFO "secret ${f##*/}" "$f absent (installer creates it with placeholders)"
  fi
done

# ---------------------------------------------------------------------------
printf '\n%s\n' "== summary"
printf 'PASS %d · WARN %d · FAIL %d · INFO %d · SKIP %d\n' \
  "${COUNT[PASS]}" "${COUNT[WARN]}" "${COUNT[FAIL]}" "${COUNT[INFO]}" "${COUNT[SKIP]}"
if [[ ${COUNT[FAIL]} -gt 0 ]]; then
  echo "NOT READY: fix every FAIL before installing."
  exit 1
fi
echo "READY$([[ ${COUNT[WARN]} -gt 0 ]] && echo ' (read the WARN rows)')."
exit 0
