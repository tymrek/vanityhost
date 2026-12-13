#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# vbox-lab.sh: the vanityhost lab as a VirtualBox VM on crash, driven by lab/lab.toml.
#
# usage: lab/vbox-lab.sh [-c LAB_CONFIG] COMMAND
#
# As your own user (VirtualBox VMs are per user):
#   plan        read-only: values, steps, and the exact root changes (range-show, nat-show)
#   net         host-only network for [uplink].block, crash at [uplink].gateway, DHCP off
#   iso         download + verify the Debian 13 netinst ISO into ~/.cache/vanityhost/iso
#   create      VM vanityhost-lab: unattended install, wait for SSH, power off, snapshot "clean"
#   up          net, iso, create (each step is skipped when already done)
#   restore [NAME]   power off, restore snapshot NAME (default "clean"), start, wait for SSH
#   snapshot NAME    take snapshot NAME of the VM's current state (refuses an existing NAME)
#   push        copy install.sh, preflight.sh, lib/, phases/, templates/, roles/, tests/, tools/tarpit-ports and lab/lab.toml to ~/vanityhost
#               (and generated lab configs, lab/vbox/build/gen-*.toml, to ~/vanityhost/lab/)
#               in the VM (replaces the previous copy)
#   run CMD...  run CMD as root in the VM's ~/vanityhost (sudo; the password comes from
#               lab/vbox/build/credentials on stdin and is never printed); exit status is CMD's.
#               With VH_LAB_VIA=ADDR it connects to ADDR instead (the VM's tunnel address,
#               over crash's wg-lab), after lab/route-guard.sh accepts ADDR
#   start | stop | status
#
# As root (sudo), the crash-side changes. Each one prints exactly what it does first:
#   range-up / range-down   allow [uplink].block in /etc/vbox/networks.conf (VirtualBox
#                           refuses host-only ranges outside 192.168.56.0/21 without it)
#   nat-up / nat-down       forwarding + masquerade for [uplink].block only (nat-down = undo)
#   range-show, nat-show    print them without changing anything (no root needed)
#
# The NAT is runtime state: after a reboot of crash, run `sudo lab/vbox-lab.sh nat-up` again.
# Nothing here touches the production WireGuard interface: the lab block must not overlap
# a production range, and lab/route-guard.sh must accept the VM's address before any step.
#
# Exit: 0 ok · 1 failed · 2 usage or config error · 3 refused by the route guard.

set -euo pipefail
export LC_ALL=C

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(dirname -- "$HERE")
CFG=$HERE/lab.toml
VM=vanityhost-lab
VM_HOSTNAME=vanityhost-lab.internal
CPUS=${VH_LAB_CPUS:-4}
MEM_MB=${VH_LAB_MEM_MB:-8192}
DISK_MB=${VH_LAB_DISK_MB:-40960}
SNAP=clean
ISO_DIR=${XDG_CACHE_HOME:-$HOME/.cache}/vanityhost/iso
ISO_URL=https://cdimage.debian.org/debian-cd/current/amd64/iso-cd
BUILD=$HERE/vbox/build                      # git-ignored: rendered preseed, credentials
NFT_FILE=/etc/nftables-vanityhost-lab.nft
NFT_TABLE=vanityhost_lab
NET_CONF=/etc/vbox/networks.conf
NET_MARK="# vanityhost-lab (lab/vbox-lab.sh range-up)"
FWD_STATE=/run/vanityhost-lab.forwarding    # forwarding values before nat-up
INSTALL_TIMEOUT_MIN=${VH_LAB_INSTALL_TIMEOUT_MIN:-90}

die() { echo "vbox-lab: $*" >&2; exit 1; }
say() { echo "vbox-lab: $*"; }
usage() { sed -n '2,/^# Exit/s/^# \{0,1\}//p' "$0" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c) [[ $# -ge 2 ]] || usage; CFG=$2; shift 2 ;;
    -h|--help) usage ;;
    -*) echo "vbox-lab: unknown option $1" >&2; usage ;;
    *) break ;;
  esac
done
[[ $# -ge 1 ]] || usage
CMD=$1
shift

need_user() { [[ $EUID -ne 0 ]] || die "$CMD: run as your own user, not root"; }
need_root() { [[ $EUID -eq 0 ]] || die "$CMD: needs root: sudo $0 $CMD"; }

# ---------------------------------------------------------------- config
load_config() {
  if [[ $EUID -ne 0 && $CFG == "$HERE/lab.toml" ]]; then
    # regenerate lab.toml when it's missing or older than its sources
    if [[ ! -e $CFG || $ROOT/private.toml -nt $CFG || $HERE/lab.override.toml -nt $CFG ]]; then
      (cd "$ROOT" && python3 -I lab/mkconfig.py) >/dev/null || die "lab/mkconfig.py failed"
    fi
  fi
  [[ -r $CFG ]] || { echo "vbox-lab: $CFG not readable" >&2; exit 2; }
  local env
  env=$(python3 -I "$ROOT/lib/config.py" env "$CFG") || exit 2
  eval "$env"
  BLOCK=$VH_UPLINK_BLOCK GW=$VH_UPLINK_GATEWAY IP=$VH_UPLINK_HOST_IP
  DNS=${VH_UPLINK_RESOLVERS%% *} ADMIN=$VH_HOST_ADMIN_USER
  read -r NETMASK PREFIX < <(python3 -I -c '
import ipaddress, sys
n = ipaddress.ip_network(sys.argv[1])
gw, ip = ipaddress.ip_address(sys.argv[2]), ipaddress.ip_address(sys.argv[3])
if gw not in n or ip not in n or gw == ip:
    sys.exit(f"gateway {gw} and host {ip} must be distinct addresses inside {n}")
print(n.netmask, n.prefixlen)' "$BLOCK" "$GW" "$IP") || exit 2
  PROD_RANGES=$(prod_ranges) || exit 2
  WAN=${VH_LAB_WAN:-$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')}
  [[ -n $WAN ]] || die "no default route on crash: set VH_LAB_WAN"
}

prod_ranges() { # the production ranges from private.toml, comma-separated (fail closed)
  local p=$ROOT/private.toml
  [[ -r $p ]] || { echo "vbox-lab: $p not readable: can't tell the lab from production" >&2; return 2; }
  ( eval "$(python3 -I "$ROOT/lib/config.py" env "$p")" || exit 2
    python3 -I -c '
import ipaddress, sys
lab = ipaddress.ip_network(sys.argv[1])
prod = [ipaddress.ip_network(r) for r in sys.argv[2:] if r]
bad = [str(p) for p in prod if p.overlaps(lab)]
if bad:
    sys.exit("vbox-lab: lab block %s overlaps production %s: refusing" % (lab, ", ".join(bad)))
print(", ".join(str(p) for p in prod))' "$BLOCK" "$VH_UPLINK_BLOCK" "$VH_BACKNET_CIDR" "${VH_HONEYNET_CIDR:-}" "$VH_WG_NET" )
}

guard() { "$HERE/route-guard.sh" "$IP" >/dev/null || { echo "vbox-lab: route guard refused $IP" >&2; exit 3; }; }

lab_if() { # interface that carries the gateway address, if any
  ip -o -4 addr show | awk -v a="$GW/$PREFIX" '$4 == a {print $2; exit}'
}

# ---------------------------------------------------------------- networks.conf
range_allowed() {
  python3 -I -c '
import ipaddress, sys
lab = ipaddress.ip_network(sys.argv[1])
try:
    lines = open(sys.argv[2]).read().splitlines()
    nets = [t for l in lines if l.strip().startswith("*") for t in l.split()[1:]]
except FileNotFoundError:
    nets = ["192.168.56.0/21"]          # VirtualBox default when the file is absent
sys.exit(0 if any(lab.subnet_of(ipaddress.ip_network(n, strict=False)) for n in nets) else 1)
' "$BLOCK" "$NET_CONF"
}

range_show() {
  if range_allowed; then echo "# $NET_CONF already allows $BLOCK: nothing to change"; return; fi
  if [[ -e $NET_CONF ]]; then
    echo "# append to $NET_CONF:"
  else
    echo "# create $NET_CONF (0644). The file replaces VirtualBox's built-in default range,"
    echo "# so 192.168.56.0/21 is listed again to keep it:"
    echo "# created by lab/vbox-lab.sh range-up; range-down deletes this file"
    echo "* 192.168.56.0/21"
  fi
  echo "$NET_MARK"
  echo "* $BLOCK"
  echo "# undo: sudo $0 range-down"
}

range_up() {
  need_root
  if range_allowed; then say "$NET_CONF already allows $BLOCK"; return; fi
  install -d -m 0755 /etc/vbox
  if [[ -e $NET_CONF ]]; then
    printf '%s\n* %s\n' "$NET_MARK" "$BLOCK" >> "$NET_CONF"
  else
    printf '%s\n* 192.168.56.0/21\n%s\n* %s\n' \
      "# created by lab/vbox-lab.sh range-up; range-down deletes this file" "$NET_MARK" "$BLOCK" > "$NET_CONF"
    chmod 0644 "$NET_CONF"
  fi
  say "allowed $BLOCK in $NET_CONF"
}

range_down() {
  need_root
  [[ -e $NET_CONF ]] || { say "$NET_CONF absent: nothing to undo"; return; }
  if head -n1 "$NET_CONF" | grep -qF "created by lab/vbox-lab.sh range-up"; then
    rm -f -- "$NET_CONF"; say "removed $NET_CONF"
  else
    local tmp; tmp=$(mktemp)
    awk -v m="$NET_MARK" '$0 == m {skip=1; next} skip {skip=0; next} {print}' "$NET_CONF" > "$tmp"
    cat "$tmp" > "$NET_CONF"; rm -f -- "$tmp"; say "removed the lab range from $NET_CONF"
  fi
}

# ---------------------------------------------------------------- NAT on crash
nft_rules() { # $1 = lab interface
  cat <<EOF
#!/usr/sbin/nft -f
# $NFT_FILE: written by lab/vbox-lab.sh nat-up; removed by nat-down.
# Forwarding and masquerade for the vanityhost lab block $BLOCK only:
# the lab ($1) may reach the internet via $WAN and nothing else. Never production.
table ip $NFT_TABLE
delete table ip $NFT_TABLE
table ip $NFT_TABLE {
  set production { type ipv4_addr; flags interval; elements = { $PROD_RANGES } }

  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "$1" ip daddr @production drop
    iifname "$1" oifname != "$WAN" drop
    oifname "$1" iifname != "$WAN" drop
    iifname "$WAN" oifname != "$1" drop
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $BLOCK oifname "$WAN" masquerade
  }
}
EOF
}

ufw_active() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; }

nat_show() {
  local ifn; ifn=$(lab_if); ifn=${ifn:-vboxnetN}
  cat <<EOF
# --- nat-up, as root. Lab interface: $ifn (carries $GW/$PREFIX). Uplink: $WAN.
# 1. Forwarding on these two interfaces only (runtime; net.ipv4.ip_forward stays as it is).
#    The previous values are saved in $FWD_STATE for nat-down.
sysctl -w net.ipv4.conf.$ifn.forwarding=1
sysctl -w net.ipv4.conf.$WAN.forwarding=1
# 2. $NFT_FILE, loaded with: nft -f $NFT_FILE (not loaded at boot)
EOF
  nft_rules "$ifn" | sed 's/^/    /'
  cat <<EOF
# 3. Only if ufw is active (DEFAULT_FORWARD_POLICY="DROP" would drop the forwarded packets):
ufw route allow in on $ifn out on $WAN from $BLOCK
# --- nat-down (undo), as root:
nft delete table ip $NFT_TABLE
rm -f $NFT_FILE
ufw route delete allow in on $ifn out on $WAN from $BLOCK      # only if ufw is active
sysctl -w net.ipv4.conf.$ifn.forwarding=<saved value>
sysctl -w net.ipv4.conf.$WAN.forwarding=<saved value>
EOF
}

nat_up() {
  need_root
  guard
  local ifn; ifn=$(lab_if)
  [[ -n $ifn ]] || die "no interface carries $GW/$PREFIX: run '$0 net' as your user first"
  if [[ ! -e $FWD_STATE ]]; then
    printf '%s %s\n%s %s\n' "$ifn" "$(sysctl -n "net.ipv4.conf.$ifn.forwarding")" \
      "$WAN" "$(sysctl -n "net.ipv4.conf.$WAN.forwarding")" > "$FWD_STATE"
  fi
  local tmp; tmp=$(mktemp)
  nft_rules "$ifn" > "$tmp"
  nft -c -f "$tmp" || { rm -f -- "$tmp"; die "nft rejected the rules; nothing applied"; }
  install -m 0644 "$tmp" "$NFT_FILE"; rm -f -- "$tmp"
  nft -f "$NFT_FILE"
  if ufw_active; then
    ufw route allow in on "$ifn" out on "$WAN" from "$BLOCK" >/dev/null
  fi
  sysctl -qw "net.ipv4.conf.$ifn.forwarding=1" "net.ipv4.conf.$WAN.forwarding=1"
  say "NAT up: $BLOCK via $ifn -> $WAN (undo: sudo $0 nat-down)"
}

nat_down() {
  need_root
  local ifn; ifn=$(lab_if); ifn=${ifn:-}
  if [[ -e $FWD_STATE ]]; then
    while read -r i v; do sysctl -qw "net.ipv4.conf.$i.forwarding=$v" 2>/dev/null || true; done < "$FWD_STATE"
    rm -f -- "$FWD_STATE"
  fi
  nft delete table ip "$NFT_TABLE" 2>/dev/null || true
  rm -f -- "$NFT_FILE"
  if [[ -n $ifn ]] && ufw_active; then
    ufw route delete allow in on "$ifn" out on "$WAN" from "$BLOCK" >/dev/null 2>&1 || true
  fi
  say "NAT down"
}

# ---------------------------------------------------------------- host-only network
net_up() {
  need_user
  guard
  range_allowed || die "VirtualBox won't accept $BLOCK yet: run 'sudo $0 range-up' (see '$0 range-show')"
  local ifn; ifn=$(lab_if)
  if [[ -z $ifn ]]; then
    local out
    out=$(VBoxManage hostonlyif create 2>&1) || die "hostonlyif create: $out"
    ifn=$(sed -n "s/.*Interface '\([^']*\)' was successfully created.*/\1/p" <<<"$out")
    [[ -n $ifn ]] || die "hostonlyif create: unexpected output: $out"
    VBoxManage hostonlyif ipconfig "$ifn" --ip "$GW" --netmask "$NETMASK"
    say "created $ifn with $GW/$PREFIX"
  else
    say "$ifn already carries $GW/$PREFIX"
  fi
  # No VirtualBox DHCP on the lab network (a stale server for the same name may exist).
  if VBoxManage list dhcpservers | awk -v n="HostInterfaceNetworking-$ifn" '
       /^NetworkName:/ {cur=$2} /^Enabled:/ && cur==n && $2=="Yes" {f=1} END {exit !f}'; then
    VBoxManage dhcpserver modify --interface="$ifn" --disable
    say "disabled the VirtualBox DHCP server on $ifn"
  fi
  guard
}

# ---------------------------------------------------------------- ISO
iso_get() {
  need_user
  mkdir -p "$ISO_DIR"
  local sums=$ISO_DIR/SHA256SUMS name
  curl -fsSL --max-time 60 -o "$sums.new" "$ISO_URL/SHA256SUMS" && mv "$sums.new" "$sums" ||
    [[ -e $sums ]] || die "can't fetch $ISO_URL/SHA256SUMS"
  name=$(awk '$2 ~ /^debian-13\.[0-9.]+-amd64-netinst\.iso$/ {print $2; exit}' "$sums")
  [[ -n $name ]] || die "no Debian 13 netinst ISO listed in $sums"
  ISO=$ISO_DIR/$name
  if [[ ! -e $ISO ]]; then
    say "downloading $name"
    curl -fL -C - -o "$ISO.part" "$ISO_URL/$name" && mv "$ISO.part" "$ISO"
  fi
  (cd "$ISO_DIR" && grep " $name\$" SHA256SUMS | sha256sum -c --quiet -) || die "$name: checksum mismatch"
  say "ISO ok: $ISO"
}

# ---------------------------------------------------------------- VM
vm_exists() { VBoxManage showvminfo "$VM" --machinereadable >/dev/null 2>&1; }
vm_state() { VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"$/\1/p'; }
stage() { VBoxManage getextradata "$VM" vanityhost/stage 2>/dev/null | sed -n 's/^Value: //p'; }
set_stage() { VBoxManage setextradata "$VM" vanityhost/stage "$1"; }
has_snap() { VBoxManage snapshot "$VM" list --machinereadable 2>/dev/null | grep -q "=\"$SNAP\"\$"; }

ssh_key() {
  local k
  for k in "${VH_LAB_SSH_KEY:-}" "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/id_ecdsa.pub" "$HOME/.ssh/id_rsa.pub"; do
    [[ -n $k && -r $k ]] && { head -n1 "$k"; return; }
  done
  ssh-add -L 2>/dev/null | head -n1 | grep . || die "no SSH public key: set VH_LAB_SSH_KEY"
}

wait_off() { # $1 seconds
  local i
  for ((i = 0; i < $1; i += 5)); do
    [[ $(vm_state) == poweroff || $(vm_state) == aborted ]] && return 0
    sleep 5
  done
  return 1
}

vm_stop() {
  local s; s=$(vm_state)
  [[ $s == running || $s == paused ]] || return 0
  VBoxManage controlvm "$VM" acpipowerdown 2>/dev/null || true
  wait_off 120 || { VBoxManage controlvm "$VM" poweroff >/dev/null; wait_off 30; }
}

detach_dvds() {
  local key val ctl port dev
  while IFS='=' read -r key val; do
    key=${key//\"/}; val=${val//\"/}
    [[ $val == *.iso || $val == *.viso ]] || continue
    dev=${key##*-}; key=${key%-*}; port=${key##*-}; ctl=${key%-*}
    VBoxManage storageattach "$VM" --storagectl "$ctl" --port "$port" --device "$dev" --medium emptydrive
  done < <(VBoxManage showvminfo "$VM" --machinereadable)
}

vm_create() {
  need_user
  guard
  [[ -n $(lab_if) ]] || die "no host-only network yet: run '$0 net'"
  iso_get
  if has_snap; then say "$VM already has snapshot '$SNAP': nothing to do (restore: $0 restore)"; return; fi

  if ! vm_exists; then
    local dir ifn; ifn=$(lab_if)
    dir=$(VBoxManage list systemproperties | sed -n 's/^Default machine folder: *//p')/$VM
    VBoxManage createvm --name "$VM" --ostype Debian12_64 --register >/dev/null
    VBoxManage modifyvm "$VM" --cpus "$CPUS" --memory "$MEM_MB" --vram 16 \
      --graphicscontroller vmsvga --ioapic on --rtc-use-utc on --audio-driver none \
      --boot1 disk --boot2 dvd --boot3 none --boot4 none \
      --nic1 hostonly --host-only-adapter1 "$ifn" --cable-connected1 on \
      --nic2 none --nic3 none --nic4 none
    VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci --portcount 2
    VBoxManage createmedium disk --filename "$dir/$VM.vdi" --size "$DISK_MB" --format VDI >/dev/null
    VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$dir/$VM.vdi"
    set_stage created
    say "created $VM: $CPUS vCPU, $MEM_MB MB, $DISK_MB MB disk, NIC1 host-only $ifn"
  fi

  if [[ $(stage) == created ]]; then
    install -d -m 0700 "$BUILD"
    local cred=$BUILD/credentials key
    if [[ ! -s $cred ]]; then
      (umask 077; python3 -I -c 'import secrets; print(secrets.token_urlsafe(18))' > "$cred")
    fi
    key=$(ssh_key)
    [[ $key != *[\"\'\\]* ]] || die "SSH public key contains quotes or backslashes"
    sed -e "s|__IP__|$IP|g" -e "s|__NETMASK__|$NETMASK|g" -e "s|__GATEWAY__|$GW|g" \
        -e "s|__DNS__|$DNS|g" -e "s|__USER__|$ADMIN|g" -e "s|__SSH_KEY__|$key|g" \
        "$HERE/vbox/debian13-preseed.cfg" > "$BUILD/preseed.cfg"
    ! grep -q '__[A-Z_]*__' "$BUILD/preseed.cfg" || die "preseed: unfilled marker"
    VBoxManage unattended install "$VM" --iso="$ISO" --user="$ADMIN" --full-user-name="$ADMIN" \
      --password-file="$cred" --hostname="$VM_HOSTNAME" --locale=en_US --country=US \
      --time-zone=UTC --script-template="$BUILD/preseed.cfg" --start-vm=headless 2>&1 |
      grep -v -E '^[[:space:]]*password[[:space:]]*=' || true   # VBoxManage echoes the password
    [[ $(vm_state) == running ]] || die "unattended install did not start the VM"
    set_stage installing
    say "installing (headless). Admin password: $cred (0600)."
  fi

  if [[ $(stage) == installing ]]; then
    say "waiting up to $INSTALL_TIMEOUT_MIN min for SSH on $IP"
    local deadline=$((SECONDS + INSTALL_TIMEOUT_MIN * 60))
    until timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null; do
      [[ $SECONDS -lt $deadline ]] || die "no SSH on $IP after $INSTALL_TIMEOUT_MIN min (VM state: $(vm_state))"
      [[ $(vm_state) == running ]] || die "VM stopped during install (state: $(vm_state))"
      sleep 15
    done
    if ssh -o BatchMode=yes -o ConnectTimeout=10 -o UserKnownHostsFile="$BUILD/known_hosts" \
         -o StrictHostKeyChecking=accept-new "$ADMIN@$IP" true 2>/dev/null; then
      say "SSH key login to $ADMIN@$IP works"
    else
      say "warning: SSH port open, but key login as $ADMIN failed"
    fi
    vm_stop
    detach_dvds
    set_stage installed
  fi

  if [[ $(stage) == installed ]]; then
    VBoxManage snapshot "$VM" take "$SNAP" --description "Debian 13 base install (lab/vbox-lab.sh)" >/dev/null
    set_stage "$SNAP"
    say "snapshot '$SNAP' taken (restore: $0 restore)"
  fi
}

snap_exists() { VBoxManage snapshot "$VM" list --machinereadable 2>/dev/null | grep -q "=\"$1\"\$"; }

vm_restore() { # [NAME]
  need_user
  local name=${1:-$SNAP}
  snap_exists "$name" || die "$VM has no snapshot '$name'"
  vm_stop
  [[ $(vm_state) == poweroff || $(vm_state) == aborted || $(vm_state) == saved ]] ||
    VBoxManage controlvm "$VM" poweroff >/dev/null
  wait_off 30 || true
  VBoxManage snapshot "$VM" restore "$name" >/dev/null
  VBoxManage startvm "$VM" --type headless >/dev/null
  wait_ssh
  # A restored VM resumes with the snapshot's wall clock until timesyncd steps it (minutes
  # or hours later): set it from crash now, so logs and tests see the right time.
  printf '%s\n' "$(cat "$BUILD/credentials")" |
    vm_ssh "sudo -S -p '' date -u -s @$(date -u +%s) >/dev/null" || say "warning: could not set the VM clock"
  # Timers on monotonic time (OnUnitActiveSec=: vh-diskcheck) don't see the jump: their last
  # wall-clock result is hours old and 85-disk says so. Run them once now, like a real host
  # that never time-travelled would have.
  printf '%s\n' "$(cat "$BUILD/credentials")" |
    vm_ssh "sudo -S -p '' sh -c 'systemctl cat vh-diskcheck.service >/dev/null 2>&1 && systemctl start --no-block vh-diskcheck.service; true'" ||
    say "warning: could not run vh-diskcheck after the clock jump"
  # The jump fires timers systemd now thinks it missed (Persistent=, OnCalendar=: dpkg-db-backup,
  # apt-listchanges, ...). Let them finish before anyone measures anything.
  # shellcheck disable=SC2016  # runs in the VM
  vm_ssh 'sleep 3; for i in $(seq 1 60); do [ -z "$(systemctl list-jobs --no-legend 2>/dev/null)" ] && exit 0; sleep 2; done; exit 1' ||
    say "warning: systemd jobs still queued in the VM after 120 s"
  say "restored '$name' and started $VM (SSH up, clock set from crash)"
}

vm_snapshot() { # NAME
  need_user
  [[ -n ${1:-} ]] || usage
  ! snap_exists "$1" || die "snapshot '$1' exists (delete it first: VBoxManage snapshot $VM delete $1)"
  VBoxManage snapshot "$VM" take "$1" --description "lab/vbox-lab.sh snapshot, $(date -u +%FT%TZ)" >/dev/null
  say "snapshot '$1' taken (restore: $0 restore $1)"
}

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new)
vm_ssh() { ssh "${SSH_OPTS[@]}" -o UserKnownHostsFile="$BUILD/known_hosts" "$ADMIN@$IP" "$@"; }

wait_ssh() {
  local i
  for ((i = 0; i < 120; i += 3)); do
    timeout 3 bash -c "</dev/tcp/$IP/22" 2>/dev/null && return 0
    sleep 3
  done
  die "no SSH on $IP after 120 s"
}

vm_push() {
  need_user
  guard
  local p paths=()
  for p in install.sh preflight.sh lib phases templates roles tests tools/tarpit-ports lab/lab.toml; do
    [[ -e $ROOT/$p ]] && paths+=("$p")
  done
  # generated lab configs (lab/test-new-config.sh): lab/vbox/build/gen-*.toml -> ~/vanityhost/lab/
  for p in "$BUILD"/gen-*.toml; do [[ -e $p ]] && paths+=("lab/vbox/build/$(basename "$p")"); done
  # Root may have left files in the old copy (phases run there under sudo): remove it as root.
  [[ -s $BUILD/credentials ]] || die "no $BUILD/credentials"
  vm_ssh 'sudo -S -p "" rm -rf ~/vanityhost ~/vanityhost.new' < "$BUILD/credentials"
  # The VM's clock lags after a snapshot restore until timesyncd catches up: no mtime noise.
  # shellcheck disable=SC2016  # $f expands on the VM
  tar -C "$ROOT" --exclude=__pycache__ -cf - "${paths[@]}" |
    vm_ssh 'mkdir ~/vanityhost.new && tar xf - --warning=no-timestamp -C ~/vanityhost.new &&
            mv ~/vanityhost.new ~/vanityhost &&
            for f in ~/vanityhost/lab/vbox/build/gen-*.toml; do [ -e "$f" ] && mv "$f" ~/vanityhost/lab/; done; true'
  say "pushed ${paths[*]} to $ADMIN@$IP:~/vanityhost"
}

vm_run() { # CMD...
  need_user
  local IP=${VH_LAB_VIA:-$IP}   # guard and vm_ssh see this one
  guard
  [[ $# -ge 1 ]] || usage
  [[ -s $BUILD/credentials ]] || die "no $BUILD/credentials"
  local q; q=$(printf '%q ' "$@")
  vm_ssh "cd ~/vanityhost && sudo -S -p '' $q" < "$BUILD/credentials"
}

status() {
  local ifn; ifn=$(lab_if)
  echo "config:        $CFG"
  echo "lab block:     $BLOCK  crash $GW  VM $IP  (dns $DNS)"
  echo "host-only:     ${ifn:-none}   networks.conf allows block: $(range_allowed && echo yes || echo no)"
  if [[ -n $ifn ]]; then
    echo "forwarding:    $ifn=$(sysctl -n "net.ipv4.conf.$ifn.forwarding") $WAN=$(sysctl -n "net.ipv4.conf.$WAN.forwarding")"
  fi
  echo "nft file:      $([[ -e $NFT_FILE ]] && echo present || echo absent)"
  if [[ $EUID -ne 0 ]] && vm_exists; then
    echo "VM:            $VM $(vm_state), stage $(stage), snapshot '$SNAP': $(has_snap && echo yes || echo no)"
  else
    echo "VM:            $( [[ $EUID -ne 0 ]] && echo none || echo '(run as your user)')"
  fi
}

load_config
case "$CMD" in
  plan)
    status; echo
    echo "steps: net -> iso -> create (VM $VM: $CPUS vCPU, $MEM_MB MB RAM, $DISK_MB MB disk,"
    echo "       Debian 13 unattended, static $IP/$PREFIX gw $GW) -> snapshot '$SNAP'"
    echo; range_show; echo; nat_show ;;
  net) net_up ;;
  iso) need_user; iso_get ;;
  create) vm_create ;;
  up) net_up; vm_create ;;
  restore) vm_restore "$@" ;;
  snapshot) vm_snapshot "$@" ;;
  push) vm_push ;;
  run) vm_run "$@" ;;
  start) need_user; [[ $(vm_state) == running ]] || VBoxManage startvm "$VM" --type headless ;;
  stop) need_user; vm_stop ;;
  status) status ;;
  range-show) range_show ;;
  range-up) range_up ;;
  range-down) range_down ;;
  nat-show) nat_show ;;
  nat-up) nat_up ;;
  nat-down) nat_down ;;
  *) usage ;;
esac
