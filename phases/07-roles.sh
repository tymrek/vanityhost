#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 07-roles: the role containers, their Incus forwards, and log forwarding, caps and
# heartbeat on the host and in every role container.
#
# usage: phases/07-roles.sh [-c CONFIG] [apply|refresh-canary|status]     (as root)
#
# apply (default), in this order:
#   host    /etc/rsyslog.d/50-forward.conf (to logmon), heartbeat.service/.timer, the local
#           caps (journald SystemMaxUse, /etc/logrotate.d/rsyslog, logrotate hourly).
#           rsyslogd -N1 before rsyslog restarts; on failure the previous file goes back.
#   canary  (required) on the backnet at [roles.canary].backnet_ip: the same OpenCanary
#           environment as honey with fake SSH, SMB (Samba full_audit), MySQL and an HTTP
#           admin page ([canary]); a read-only decoy share; apt timers and nmbd masked.
#           Provisioning on a dynamic address (the firewall keys on its fixed one).
#   honey   (roles.honey) on [honeynet].bridge at [roles.honey].honeynet_ip. OpenCanary
#           [honey].version in a Python 3.13 venv at [honey].install_dir, installed with
#           `pip install --require-hashes --no-deps -r requirements.lock` (the lock next to
#           [honey].constraints: every file sha256-pinned, lib/lockhoney.py; SR-23) and the
#           venv's `pip freeze` verified against the constraints (see oc_venv). opencanary.conf with telnet.honeycreds from
#           [secrets].honey_creds_file (created with a random password if absent; never
#           printed), 0600. The honeynet has no egress, so only while packages must be
#           installed the container's eth0 is moved to the backnet (OpenCanary stopped),
#           and back to the honeynet at its fixed address before OpenCanary starts.
#   ns      (roles.ns) on the backnet: bind9, named.conf.local/.options, the zone.
#           named-checkconf and named-checkzone before anything is reloaded (on failure the
#           previous files go back); `rndc reconfig` for a config change, `rndc reload
#           <zone>` for a zone change; named never restarted on a re-run.
#   www     (roles.www) on the backnet: Debian's caddy package (production: 2.6.2 from
#           trixie, stock modules; not pinned to a revision, follows trixie-security);
#           `caddy version` must start with 2.6. or the role fails. 40-caddy.conf (the
#           access log into rsyslog), [site].web_root (root:root 0755; its content is
#           yours), the Caddyfile: `caddy validate` before a reload, previous file back on
#           failure.
#   znc     (roles.znc) on the backnet: Debian's znc, system user znc, [roles.znc].datadir
#           (0700), znc.conf from [secrets].znc_config_file (0600 znc:znc, never printed;
#           installed again only when the secret changes: ZNC rewrites its own copy), a
#           self-signed znc.pem if none, the unit. No forward: reachable over WireGuard.
#   forwards  Incus network forwards on the public addresses: honey (its enabled
#           services, tcp) on the honeynet; ns (53 tcp+udp) and www ([roles.www].tcp_ports /
#           udp_ports) on the backnet. Each is
#           replaced as a whole (one API PUT) only when it differs.
#   Every role container also gets 50-forward.conf, the heartbeat, the local caps and the
#   container baseline (phases/ct.sh: resolved without LLMNR/mDNS).
#   Idempotent: a second run changes nothing and restarts nothing.
# refresh-canary (monthly)
#   Security updates for the canary, which nothing else updates (no egress, apt timers
#   masked): a dynamic address, OpenCanary stopped, apt full-upgrade, back to its address,
#   then the canary role as in apply. Run it monthly: docs/STATUS.md decision 32. With
#   12-updates installed, the update status is refreshed afterwards (vh-ct-update --scan-only).
# status
#   containers, forwards, OpenCanary's version, named's serial.
#
# Exit: 0 ok · 1 failed or refused · 2 usage or config error.

PHASE=07-roles
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=phases/ct.sh
. "$PHASES_DIR/ct.sh"
phase_init "$@"

on() { [[ " $VH_ROLES " == *" $1 "* ]]; }

# ---------------------------------------------------------------------------
# common: forwarding to logmon, heartbeat, local caps (host and containers)
# ---------------------------------------------------------------------------
COMMON=(/etc/rsyslog.d/50-forward.conf /etc/systemd/system/heartbeat.service
        /etc/systemd/system/heartbeat.timer /etc/systemd/journald.conf.d/size.conf
        /etc/logrotate.d/rsyslog /etc/systemd/system/logrotate.timer.d/hourly.conf)

common_host() {
  pkg_install logrotate || true
  local f fwd=0 units=0 journal=0
  for f in "${COMMON[@]}"; do
    if install_file host "$f" 0644; then
      case $f in
        */50-forward.conf) fwd=1 ;;
        */size.conf) journal=1 ;;
        /etc/systemd/system/*) units=1 ;;
      esac
    fi
  done
  if [[ $fwd -eq 1 ]]; then
    if ! rsyslogd -N1 >"$WORK/n1" 2>&1; then
      sed 's/^/    /' "$WORK/n1" >&2
      fail "rsyslogd -N1 rejects /etc/rsyslog.d/50-forward.conf on the host (rsyslog not restarted; fix or remove the file)"
    fi
    systemctl restart rsyslog
    changed "host: rsyslog restarted (forwarding to logmon)"
  fi
  [[ $units -eq 0 ]] || { systemctl daemon-reload; changed "host: systemd daemon-reload"; }
  if [[ $journal -eq 1 ]]; then
    systemctl restart systemd-journald
    changed "host: systemd-journald restarted (cap $VH_LOGGING_LOCAL_JOURNAL_MAX_USE)"
  fi
  [[ $units -eq 0 ]] || systemctl restart logrotate.timer
  unit_enable_now heartbeat.timer || true
}

common_ct() { # NAME TARGET (the container; its render target = the role)
  local c=$1 t=$2 f fwd=0 units=0 journal=0
  ct_baseline "$c" "$t"
  ct_pkg "$c" rsyslog logrotate || true
  for f in "${COMMON[@]}"; do
    if ct_install_file "$c" "$t" "$f"; then
      case $f in
        */50-forward.conf) fwd=1 ;;
        */size.conf) journal=1 ;;
        /etc/systemd/system/*) units=1 ;;
      esac
    fi
  done
  # Debian's rsyslog.service sets NoNewPrivileges, the image's lxc generator turns it off: the
  # drop-in puts it back (2026-12-11); the caller's rsyslog restart makes it take effect
  ct_install_file "$c" "$t" /etc/systemd/system/rsyslog.service.d/zzzz-sandbox.conf && { units=1; fwd=1; }
  [[ $units -eq 0 ]] || { ct_x "$c" systemctl daemon-reload; changed "$c: systemd daemon-reload"; }
  [[ $journal -eq 0 ]] || { ct_x "$c" systemctl restart systemd-journald; changed "$c: systemd-journald restarted"; }
  [[ $units -eq 0 ]] || ct_x "$c" systemctl restart logrotate.timer
  ct_unit_enable_now "$c" heartbeat.timer || true
  RSYSLOG_CHANGED=$fwd
}

# rsyslogd -N1 in NAME, then restart rsyslog; on failure put back PATHS and stop
ct_rsyslog_apply() { # NAME PATH...
  local c=$1; shift
  if ! ct_x "$c" rsyslogd -N1 >"$WORK/n1" 2>&1; then
    sed 's/^/    /' "$WORK/n1" >&2
    local f; for f in "$@"; do ct_restore "$c" "$f"; done
    fail "$c: rsyslogd -N1 rejected the new configuration: previous files put back, rsyslog not restarted"
  fi
  ct_x "$c" systemctl restart rsyslog
  changed "$c: rsyslog restarted"
}

# ---------------------------------------------------------------------------
# honey
# ---------------------------------------------------------------------------
HONEY_PKGS=(python3.13 python3.13-venv rsyslog logrotate)

# OpenCanary held while a decoy is on a provisioning address (2026-12-10): a container restart
# there would start it (enabled) from a DHCP-pool address, and its lines would come from a
# sender opencanary isn't bound to (defcon >= 0.8.2: log-forgery, DEFCON 2, every monthly
# refresh-canary). Disabled before the provision restart, enabled and started again at live.
declare -A OC_HELD=()
oc_hold() { # CONTAINER (running or not)
  local c=$1
  [[ $(ct_state "$c") == RUNNING ]] || return 0
  if ct_x "$c" systemctl is-enabled --quiet opencanary.service 2>/dev/null; then
    ct_x "$c" systemctl disable --now --quiet opencanary.service || fail "$c: could not disable opencanary before provisioning"
    OC_HELD[$c]=1
  fi
}
oc_release() { # CONTAINER (running, at its live address)
  local c=$1
  [[ ${OC_HELD[$c]:-0} -eq 1 ]] || return 0
  ct_x "$c" systemctl enable --now --quiet opencanary.service ||
    say "WARNING: $c: opencanary didn't start again after provisioning (the role's steps below retry)"
  unset "OC_HELD[$c]"
}

# eth0 of honey: "provision" = the backnet by DHCP (apt/pip can reach the internet),
# "live" = the honeynet at [roles.honey].honeynet_ip (no egress). Restarts the container.
honey_net() {
  local mode=$1 c=$VH_CT_HONEY
  [[ $mode != provision ]] || oc_hold "$c"
  [[ $(ct_state "$c") != RUNNING ]] || incus stop "$c" >/dev/null
  if [[ -z $(incus config device get "$c" eth0 type 2>/dev/null || true) ]]; then
    incus config device override "$c" eth0 >/dev/null   # an instance-local copy of the profile's eth0
  fi
  if [[ $mode == provision ]]; then
    # one call: the network and the address change together (the honeynet address isn't
    # valid on the backnet, so two calls would leave a device Incus rejects)
    # anti-spoofing off while it has no fixed address (ipv4_filtering needs one); back on below
    incus config device set "$c" eth0 "network=$VH_BACKNET_BRIDGE" "ipv4.address=" "security.mac_filtering=false" "security.ipv4_filtering=false" ||
      { incus start "$c" >/dev/null 2>&1 || true; fail "honey: could not move eth0 to $VH_BACKNET_BRIDGE (container restarted as it was)"; }
    changed "honey: eth0 on $VH_BACKNET_BRIDGE (DHCP) to install packages; OpenCanary not running"
  else
    incus config device set "$c" eth0 "network=$VH_HONEYNET_BRIDGE" "ipv4.address=$VH_ROLES_HONEY_HONEYNET_IP" ||
      fail "honey: could not move eth0 back to $VH_HONEYNET_BRIDGE (container stopped: OpenCanary is not exposed)"
    changed "honey: eth0 back on $VH_HONEYNET_BRIDGE at $VH_ROLES_HONEY_HONEYNET_IP"
    ct_nic_filter "$c" eth0
  fi
  incus start "$c" >/dev/null
  local i
  for ((i = 0; i < 60; i++)); do
    ct_x "$c" sh -c "ip -4 route | grep -q '^default'" 2>/dev/null && break
    sleep 1
  done
  ct_x "$c" systemctl is-system-running --wait >/dev/null 2>&1 || true
  [[ $mode != live ]] || oc_release "$c"
}

# The venv's `pip freeze` compared with [honey].constraints: same packages, same versions
# (package names case-insensitive). Prints the differences; returns 1 if any.
oc_freeze_ok() { # NAME
  local dir=$VH_HONEY_INSTALL_DIR
  ct_x "$1" test -x "$dir/bin/pip" 2>/dev/null || { echo "no venv at $dir"; return 1; }
  ct_x "$1" "$dir/bin/pip" freeze 2>/dev/null > "$WORK/freeze" || { echo "pip freeze failed"; return 1; }
  python3 -I - "$CONSTRAINTS" "$WORK/freeze" <<'PY'
import sys
def load(p):
    out = {}
    for line in open(p):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, ver = line.partition("==")
        if not sep:
            out[line.lower()] = ("?", line)
            continue
        out[name.lower()] = (ver, line)
    return out
want, have = load(sys.argv[1]), load(sys.argv[2])
bad = []
for k in sorted(want.keys() | have.keys()):
    if k not in have:
        bad.append(f"  missing:  {want[k][1]}")
    elif k not in want:
        bad.append(f"  extra:    {have[k][1]}")
    elif want[k][0] != have[k][0]:
        bad.append(f"  version:  {have[k][1]} (constraints: {want[k][1]})")
print("\n".join(bad))
sys.exit(1 if bad else 0)
PY
}

oc_python() { # NAME: the venv's interpreter is Python 3.13
  ct_x "$1" "$VH_HONEY_INSTALL_DIR/bin/python" -c 'import sys; sys.exit(sys.version_info[:2] != (3, 13))' 2>/dev/null
}

# The OpenCanary environment. The constraints file is production's `pip freeze` from
# 2026-12-01 (opencanary 0.9.10, Python 3.13) with two changes (2026-12-04, SR-29): Twisted
# 26.10.0 (26.4.0 has unauthenticated DoS CVEs; OpenCanary pins ==26.4.0, so the hashed
# --no-deps install overrides that pin on purpose) and zope.interface 8.7 (Twisted 26.10
# needs >= 8). Upgrades: edit constraints.txt, regenerate the lock (python3 -I
# lib/lockhoney.py), install and test in the lab.
# pip's download cache holds the packages' descriptions ("Thinkst Canary"): readable by
# anyone with a shell in the decoy. Installs use --no-cache-dir; an old cache is removed.
no_pip_cache() { # NAME
  if ct_x "$1" test -e /root/.cache/pip; then
    ct_x "$1" rm -rf /root/.cache/pip
    changed "$1: /root/.cache/pip removed (it names the decoy's software)"
  fi
}

oc_venv() { # NAME
  local c=$1 dir=$VH_HONEY_INSTALL_DIR
  ct_x "$c" sh -c 'command -v python3.13' >/dev/null 2>&1 ||
    fail "$c: python3.13 is not available in the container: production runs OpenCanary on Python 3.13 (not falling back to another version)"
  ct_x "$c" systemctl stop opencanary.service >/dev/null 2>&1 || true
  ct_x "$c" rm -rf "$dir"
  ct_x "$c" python3.13 -m venv "$dir" || fail "$c: python3.13 -m venv $dir"
  incus file push -q --uid 0 --gid 0 --mode 0644 "$CONSTRAINTS" "$c$dir/constraints.txt" || fail "$c: push constraints.txt"
  # SR-23: every file sha256-pinned (requirements.lock, lib/lockhoney.py), no resolver
  # (--no-deps: OpenCanary's own twisted== pin can't pull another Twisted in, SR-29).
  # setuptools first and alone, then the rest without build isolation: the sdist-only
  # packages build with that hash-checked setuptools, nothing fetched unchecked.
  awk '/^[A-Za-z]/ {keep = ($0 ~ /^setuptools==/)} keep' "$LOCK" > "$WORK/build.lock"
  grep -q '^setuptools==' "$WORK/build.lock" || fail "$LOCK has no setuptools entry"
  incus file push -q --uid 0 --gid 0 --mode 0644 "$WORK/build.lock" "$c$dir/build.lock" || fail "$c: push build.lock"
  incus file push -q --uid 0 --gid 0 --mode 0644 "$LOCK" "$c$dir/requirements.lock" || fail "$c: push requirements.lock"
  ct_x "$c" sh -c "cd '$dir' && '$dir/bin/pip' install -q --no-cache-dir --require-hashes --no-deps -r build.lock" ||
    fail "$c: pip install --require-hashes setuptools (build.lock) failed"
  ct_x "$c" sh -c "cd '$dir' && '$dir/bin/pip' install -q --no-cache-dir --require-hashes --no-deps --no-build-isolation -r requirements.lock" ||
    fail "$c: pip install --require-hashes -r requirements.lock failed (a file whose sha256 isn't in the lock is refused)"
  ct_x "$c" "$dir/bin/pip" check >/dev/null 2>&1 || say "$c: pip check reports conflicts (expected: opencanary pins twisted==26.4.0; the lock's Twisted is chosen on purpose, SR-29)"
  changed "$c: OpenCanary $VH_HONEY_VERSION installed in $dir (Python 3.13, $(grep -c '^[A-Za-z]' "$LOCK") hash-pinned packages, $VH_HONEY_CONSTRAINTS)"
}

# opencanary.conf with the honeycreds filled in from the secrets file (never printed)
honey_conf() {
  local secret=$VH_SECRETS_HONEY_CREDS_FILE
  if [[ ! -f $secret ]]; then
    install -d -m 0700 "$(dirname "$secret")"
    # shellcheck disable=SC2086  # one user name per word
    (umask 077; python3 -I -c 'import json, secrets; import sys; print(json.dumps([{"username": u, "password": secrets.token_urlsafe(12)} for u in sys.argv[1:]]))' $VH_HONEY_CRED_USERNAMES > "$secret")
    changed "$secret created (0600; a random telnet honeycred; edit it to choose your own; not printed)"
  fi
  [[ $(stat -c '%a %U' "$secret") == "600 root" ]] || { chmod 0600 "$secret"; chown root:root "$secret"; changed "$secret mode 0600 root"; }
  (umask 077; python3 -I - "$RENDER/honey/etc/opencanaryd/opencanary.conf" "$secret" "$WORK/opencanary.conf" <<'PY'
import json, sys
conf, secret, out = sys.argv[1:4]
PLACEHOLDER = '[ { "username": "REPLACED_AT_INSTALL", "password": "REPLACED_AT_INSTALL" } ]'
creds = json.load(open(secret))
if not (isinstance(creds, list) and creds and all(
        isinstance(c, dict) and isinstance(c.get("username"), str) and isinstance(c.get("password"), str)
        for c in creds)):
    sys.exit(f"{secret}: must be a JSON list of {{\"username\": ..., \"password\": ...}} objects")
text = open(conf).read()
if text.count(PLACEHOLDER) != 1:
    sys.exit("rendered opencanary.conf: honeycreds placeholder not found exactly once")
text = text.replace(PLACEHOLDER, json.dumps(creds))
json.loads(text)   # still valid JSON
open(out, "w").write(text)
PY
  ) || fail "honey: opencanary.conf could not be prepared"
}

oc_constraints() {
  CONSTRAINTS=$ROOT/$VH_HONEY_CONSTRAINTS
  [[ -f $CONSTRAINTS ]] || fail "[honey].constraints: $CONSTRAINTS not found"
  grep -qix "opencanary==$VH_HONEY_VERSION" "$CONSTRAINTS" ||
    fail "[honey].version $VH_HONEY_VERSION is not the opencanary line in $VH_HONEY_CONSTRAINTS"
  LOCK=$(dirname -- "$CONSTRAINTS")/requirements.lock
  [[ -f $LOCK ]] || fail "no $LOCK next to the constraints: python3 -I lib/lockhoney.py (SR-23)"
  python3 -I "$ROOT/lib/lockhoney.py" --check "$CONSTRAINTS" "$LOCK" ||
    fail "$LOCK doesn't match $VH_HONEY_CONSTRAINTS: regenerate it (python3 -I lib/lockhoney.py)"
}

# NAME PORT...: wait until OpenCanary in NAME listens on every PORT (up to 30 s)
oc_listening() {
  local c=$1 i p missing; shift
  for ((i = 0; i < 30; i++)); do
    missing=""
    for p in "$@"; do ct_x "$c" ss -Hltn "sport = :$p" 2>/dev/null | grep -q . || missing+=" $p"; done
    [[ -z $missing ]] && return 0
    sleep 1
  done
  ct_x "$c" journalctl -u opencanary.service -n 15 --no-pager >&2 || true
  fail "$c: not listening on$missing/tcp after 30 s"
}

role_honey() {
  local c=$VH_CT_HONEY ip=$VH_ROLES_HONEY_HONEYNET_IP need=0 why=""
  oc_constraints
  incus network show "$VH_HONEYNET_BRIDGE" >/dev/null 2>&1 || fail "no Incus network $VH_HONEYNET_BRIDGE (05-incus first)"

  if ! incus info "$c" >/dev/null 2>&1; then
    incus init "$VH_INCUS_IMAGE" "$c" >/dev/null || fail "incus init $VH_INCUS_IMAGE $c"
    changed "container $c created from $VH_INCUS_IMAGE"
    need=1 why="new container"
  fi
  if [[ $need -eq 0 ]]; then
    [[ $(ct_state "$c") == RUNNING ]] || { incus start "$c" >/dev/null; changed "container $c started"; }
    local p missing=()
    for p in "${HONEY_PKGS[@]}"; do
      # shellcheck disable=SC2016  # ${Status} is dpkg-query's format
      ct_x "$c" dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then need=1 why="packages missing: ${missing[*]}"
    elif ! oc_python "$c"; then need=1 why="no Python 3.13 venv at $VH_HONEY_INSTALL_DIR"
    elif ! oc_freeze_ok "$c" > "$WORK/freeze.diff"; then need=1 why="venv differs from the constraints"
    fi
  fi

  if [[ $need -eq 1 ]]; then
    say "honey: install needed ($why)"
    [[ ! -s $WORK/freeze.diff ]] || sed 's/^/    /' "$WORK/freeze.diff"
    # Lift tight resource limits while OpenCanary is stopped and packages/venv install;
    # ct_limits re-applies and verifies them before honey returns to the honeynet.
    honey_net provision
    for _k in limits.memory limits.processes; do
      [[ -z $(incus config get "$c" "$_k" 2>/dev/null || true) ]] || incus config unset "$c" "$_k" >/dev/null
    done
    ct_pkg "$c" "${HONEY_PKGS[@]}" || true
    oc_venv "$c"
    if ! oc_freeze_ok "$c" > "$WORK/freeze.diff"; then
      say "honey: pip freeze after the install differs from $VH_HONEY_CONSTRAINTS:"
      sed 's/^/    /' "$WORK/freeze.diff" >&2
      ct_limits "$c" "${VH_ROLES_HONEY_LIMITS_MEMORY:-512MiB}" "${VH_ROLES_HONEY_LIMITS_CPU:-1}" "${VH_ROLES_HONEY_LIMITS_PROCESSES:-256}"
      honey_net live
      fail "honey: installed environment doesn't match production's freeze (OpenCanary not started)"
    fi
    say "honey: pip freeze = $VH_HONEY_CONSTRAINTS ($(grep -c '==' "$CONSTRAINTS") packages)"
    ct_limits "$c" "${VH_ROLES_HONEY_LIMITS_MEMORY:-512MiB}" "${VH_ROLES_HONEY_LIMITS_CPU:-1}" "${VH_ROLES_HONEY_LIMITS_PROCESSES:-256}"
    honey_net live
    ct_verify_memory_limit "$c" "${VH_ROLES_HONEY_LIMITS_MEMORY:-512MiB}"
  else
    ct_limits "$c" "${VH_ROLES_HONEY_LIMITS_MEMORY:-512MiB}" "${VH_ROLES_HONEY_LIMITS_CPU:-1}" "${VH_ROLES_HONEY_LIMITS_PROCESSES:-256}"
    unchanged "honey: OpenCanary $VH_HONEY_VERSION venv = $VH_HONEY_CONSTRAINTS (Python 3.13)"
  fi
  no_pip_cache "$c"
  ct_nic_filter "$c" eth0   # an existing install too (2026-12-11)
  [[ $(incus config device get "$c" eth0 network) == "$VH_HONEYNET_BRIDGE" &&
     $(incus config device get "$c" eth0 ipv4.address) == "$ip" ]] ||
    fail "honey: eth0 is not on $VH_HONEYNET_BRIDGE at $ip"
  unchanged "container $c: eth0 $VH_HONEYNET_BRIDGE $ip"

  common_ct "$c" honey
  local rsy=$RSYSLOG_CHANGED oc=0 unit=0
  ct_install_file "$c" honey /etc/rsyslog.d/40-opencanary.conf && rsy=1
  [[ $rsy -eq 0 ]] || ct_rsyslog_apply "$c" /etc/rsyslog.d/40-opencanary.conf /etc/rsyslog.d/50-forward.conf
  honey_conf
  ct_install_src "$c" "$WORK/opencanary.conf" /etc/opencanaryd/opencanary.conf 0600 && oc=1
  ct_install_file "$c" honey /etc/systemd/system/opencanary.service && unit=1
  [[ $unit -eq 0 ]] || ct_x "$c" systemctl daemon-reload
  if ! ct_unit_enable_now "$c" opencanary.service && [[ $oc -eq 1 || $unit -eq 1 ]]; then
    ct_x "$c" systemctl restart opencanary.service
    changed "$c: opencanary restarted (configuration changed)"
  fi
  # twistd takes a few seconds to bind every service
  # shellcheck disable=SC2046  # one port per word
  oc_listening "$c" $(honey_ports | tr ',' ' ')
  say "$c: OpenCanary listening ($(honey_ports | tr ',' ' '))"
}

# ---------------------------------------------------------------------------
# canary (required): the internal canary on the backnet
# ---------------------------------------------------------------------------
# The same OpenCanary environment as honey, with fake SSH, SMB (Samba + full_audit),
# MySQL and an HTTP admin page. The firewall (03) lets any backnet or WireGuard source
# reach it and lets it reach only logmon:514 and DHCP: everything else is CANARY-OUT.
# Those rules key on [roles.canary].backnet_ip, so while packages install the container
# runs on a dynamic DHCP address instead (OpenCanary stopped), then goes back to it.
# apt's timers are masked: with egress blocked they would only produce CANARY-OUT.
CANARY_PKGS=(python3.13 python3.13-venv rsyslog logrotate samba)

canary_net() { # provision | live
  local c=$VH_CT_CANARY
  [[ $1 != provision ]] || oc_hold "$c"
  [[ $(ct_state "$c") != RUNNING ]] || incus stop "$c" >/dev/null
  [[ -n $(incus config device get "$c" eth0 type 2>/dev/null || true) ]] || incus config device override "$c" eth0 >/dev/null
  # SR-18: live, its fixed MAC, which the firewall's IPv6 canary rules match. To provision, a
  # fresh random locally administered MAC: with the fixed one dnsmasq hands back the canary's
  # own lease (its static address), where CANARY-OUT drops everything and apt hangs
  local mac=$VH_ROLES_CANARY_HWADDR
  [[ $1 == provision ]] && mac=$(printf '02:%02x:%02x:%02x:%02x:%02x' $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)) $((RANDOM % 256)))
  incus config device set "$c" eth0 "hwaddr=$mac" || fail "canary: could not set hwaddr $mac"
  if [[ $1 == provision ]]; then
    incus config device set "$c" eth0 "network=$VH_BACKNET_BRIDGE" "ipv4.address=" "security.mac_filtering=false" "security.ipv4_filtering=false" ||
      { incus start "$c" >/dev/null 2>&1 || true; fail "canary: could not drop its static address"; }
    changed "canary: eth0 on a dynamic address to install packages; OpenCanary not running"
  else
    incus config device set "$c" eth0 "network=$VH_BACKNET_BRIDGE" "ipv4.address=$VH_ROLES_CANARY_BACKNET_IP" ||
      fail "canary: could not set $VH_ROLES_CANARY_BACKNET_IP (container stopped)"
    changed "canary: eth0 back at $VH_ROLES_CANARY_BACKNET_IP"
    ct_nic_filter "$c" eth0
  fi
  incus start "$c" >/dev/null
  local i
  for ((i = 0; i < 60; i++)); do ct_x "$c" sh -c "ip -4 route | grep -q '^default'" 2>/dev/null && break; sleep 1; done
  ct_x "$c" systemctl is-system-running --wait >/dev/null 2>&1 || true
  [[ $1 != live ]] || oc_release "$c"
}

role_canary() {
  local c=$VH_CT_CANARY ip=$VH_ROLES_CANARY_BACKNET_IP need=0 why="" share=/srv/samba/$VH_CANARY_SMB_SHARE
  oc_constraints
  if ! incus info "$c" >/dev/null 2>&1; then
    incus init "$VH_INCUS_IMAGE" "$c" >/dev/null || fail "incus init $VH_INCUS_IMAGE $c"
    changed "container $c created from $VH_INCUS_IMAGE"
    need=1 why="new container"
  fi
  if [[ $need -eq 0 ]]; then
    [[ $(ct_state "$c") == RUNNING ]] || { incus start "$c" >/dev/null; changed "container $c started"; }
    local p missing=()
    for p in "${CANARY_PKGS[@]}"; do
      # shellcheck disable=SC2016  # ${Status} is dpkg-query's format
      ct_x "$c" dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then need=1 why="packages missing: ${missing[*]}"
    elif ! oc_python "$c"; then need=1 why="no Python 3.13 venv at $VH_HONEY_INSTALL_DIR"
    elif ! oc_freeze_ok "$c" > "$WORK/freeze.diff"; then need=1 why="venv differs from the constraints"
    fi
  fi
  if [[ $need -eq 1 ]]; then
    say "canary: install needed ($why)"
    [[ ! -s $WORK/freeze.diff ]] || sed 's/^/    /' "$WORK/freeze.diff"
    # Lift tight resource limits while OpenCanary is stopped and packages/venv install;
    # ct_limits re-applies and verifies them before canary returns to its live address.
    canary_net provision
    for _k in limits.memory limits.processes; do
      [[ -z $(incus config get "$c" "$_k" 2>/dev/null || true) ]] || incus config unset "$c" "$_k" >/dev/null
    done
    ct_pkg "$c" "${CANARY_PKGS[@]}" || true
    oc_venv "$c"
    if ! oc_freeze_ok "$c" > "$WORK/freeze.diff"; then
      sed 's/^/    /' "$WORK/freeze.diff" >&2
      ct_limits "$c" "${VH_ROLES_CANARY_LIMITS_MEMORY:-512MiB}" "${VH_ROLES_CANARY_LIMITS_CPU:-1}" "${VH_ROLES_CANARY_LIMITS_PROCESSES:-256}"
      canary_net live
      fail "canary: installed environment doesn't match production's freeze (OpenCanary not started)"
    fi
    say "canary: pip freeze = $VH_HONEY_CONSTRAINTS ($(grep -c '==' "$CONSTRAINTS") packages)"
    ct_limits "$c" "${VH_ROLES_CANARY_LIMITS_MEMORY:-512MiB}" "${VH_ROLES_CANARY_LIMITS_CPU:-1}" "${VH_ROLES_CANARY_LIMITS_PROCESSES:-256}"
    canary_net live
    ct_verify_memory_limit "$c" "${VH_ROLES_CANARY_LIMITS_MEMORY:-512MiB}"
  else
    ct_limits "$c" "${VH_ROLES_CANARY_LIMITS_MEMORY:-512MiB}" "${VH_ROLES_CANARY_LIMITS_CPU:-1}" "${VH_ROLES_CANARY_LIMITS_PROCESSES:-256}"
    unchanged "canary: OpenCanary $VH_HONEY_VERSION venv = $VH_HONEY_CONSTRAINTS (Python 3.13)"
  fi
  no_pip_cache "$c"
  ct_nic_filter "$c" eth0   # an existing install too (2026-12-11)
  if [[ $(incus config device get "$c" eth0 hwaddr 2>/dev/null || true) != "$VH_ROLES_CANARY_HWADDR" ]]; then
    canary_net live   # restarts it with the fixed MAC (SR-18)
    changed "canary: eth0 hwaddr $VH_ROLES_CANARY_HWADDR (the firewall's IPv6 canary rules)"
  fi
  [[ $(incus config device get "$c" eth0 network) == "$VH_BACKNET_BRIDGE" &&
     $(incus config device get "$c" eth0 ipv4.address) == "$ip" &&
     $(ct_x "$c" cat /sys/class/net/eth0/address) == "$VH_ROLES_CANARY_HWADDR" ]] ||
    fail "canary: eth0 is not on $VH_BACKNET_BRIDGE at $ip with MAC $VH_ROLES_CANARY_HWADDR"
  unchanged "container $c: eth0 $VH_BACKNET_BRIDGE $ip $VH_ROLES_CANARY_HWADDR"

  local t
  for t in apt-daily.timer apt-daily-upgrade.timer; do
    if [[ $(ct_x "$c" systemctl is-enabled "$t" 2>/dev/null || true) == masked ]]; then unchanged "$c: $t masked"
    else ct_x "$c" systemctl mask --now "$t" >/dev/null 2>&1; changed "$c: $t masked (no egress: it would only log CANARY-OUT)"; fi
  done
  common_ct "$c" canary
  local rsy=$RSYSLOG_CHANGED oc=0 smb=0 unit=0
  ct_install_file "$c" canary /etc/rsyslog.d/40-opencanary.conf && rsy=1
  ct_install_file "$c" canary /etc/rsyslog.d/30-samba-audit.conf && rsy=1
  [[ $rsy -eq 0 ]] || ct_rsyslog_apply "$c" /etc/rsyslog.d/40-opencanary.conf /etc/rsyslog.d/30-samba-audit.conf /etc/rsyslog.d/50-forward.conf

  # the share: read-only, a few decoy files (their content is meaningless on purpose)
  # ([canary].decoy_files: a .txt names the last other file; the rest are random bytes, sizes
  # derived from the names so they're stable; existing files are never rewritten)
  local f made="" size other=""
  for f in $VH_CANARY_DECOY_FILES; do [[ $f == *.txt ]] || other=$f; done
  ct_x "$c" install -d -m 0755 "$share"
  for f in $VH_CANARY_DECOY_FILES; do
    ct_x "$c" test -f "$share/$f" && continue
    if [[ $f == *.txt ]]; then
      printf 'see %s\n' "${other:-the other files}" | ct_x "$c" sh -c "cat > '$share/$f'"
    else
      size=$(( 4096 + $(printf '%s' "$f" | cksum | cut -d' ' -f1) % 61440 ))
      ct_x "$c" sh -c "head -c $size /dev/urandom > '$share/$f'"
    fi
    ct_x "$c" chmod 0444 "$share/$f"
    made+=" $f"
  done
  if [[ -n $made ]]; then changed "$c:$share decoy files:$made"; else unchanged "$c:$share (decoy files)"; fi
  ct_install_file "$c" canary /etc/samba/smb.conf && smb=1
  if [[ $smb -eq 1 ]]; then
    ct_x "$c" testparm -s >/dev/null 2>"$WORK/testparm" || { sed 's/^/    /' "$WORK/testparm" >&2; ct_restore "$c" /etc/samba/smb.conf; fail "canary: testparm rejected smb.conf (previous file put back)"; }
  fi
  if [[ $(ct_x "$c" systemctl is-enabled nmbd.service 2>/dev/null || true) == masked ]]; then unchanged "$c: nmbd masked"
  else ct_x "$c" systemctl mask --now nmbd.service >/dev/null 2>&1 || true; changed "$c: nmbd masked (no NetBIOS broadcasts)"; fi
  if ! ct_unit_enable_now "$c" smbd.service && [[ $smb -eq 1 ]]; then
    ct_x "$c" systemctl restart smbd.service; changed "$c: smbd restarted"
  fi

  ct_install_file "$c" canary /etc/opencanaryd/opencanary.conf && oc=1
  ct_install_file "$c" canary /etc/systemd/system/opencanary.service && unit=1
  [[ $unit -eq 0 ]] || ct_x "$c" systemctl daemon-reload
  if ! ct_unit_enable_now "$c" opencanary.service && [[ $oc -eq 1 || $unit -eq 1 ]]; then
    ct_x "$c" systemctl restart opencanary.service
    changed "$c: opencanary restarted (configuration changed)"
  fi
  # shellcheck disable=SC2086  # one port per word
  oc_listening "$c" $VH_CANARY_PORTS
  say "canary: listening ($VH_CANARY_PORTS)"
}

# Monthly (docs/STATUS.md decision 32): security updates for the canary. Its apt timers are
# masked and it has no egress, so nothing else updates it. Moves it to a dynamic address
# (OpenCanary stopped), apt full-upgrade, back to its address, then the normal role run
# (venv still = the constraints, files, services, listening).
do_refresh_canary() {
  local c=$VH_CT_CANARY
  incus info "$c" >/dev/null 2>&1 || fail "no canary container: run apply first"
  oc_constraints
  ct_x "$c" systemctl stop opencanary.service >/dev/null 2>&1 || true
  canary_net provision
  local ip4
  ip4=$(ct_x "$c" ip -4 -o addr show eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)
  [[ -n $ip4 && $ip4 != "$VH_ROLES_CANARY_BACKNET_IP" ]] ||
    { canary_net live; fail "canary: no dynamic address (got '${ip4:-none}'): its own address has no egress"; }
  say "canary: dynamic address $ip4"
  ct_x "$c" env DEBIAN_FRONTEND=noninteractive timeout 600 apt-get -o Acquire::http::Timeout=30 update -qq >/dev/null || { canary_net live; fail "canary: apt-get update failed"; }
  local before after
  # shellcheck disable=SC2016  # ${Package}/${Version} are dpkg-query's format
  before=$(ct_x "$c" dpkg-query -W -f='${Package}=${Version}\n' | sha256sum | cut -c1-12)
  ct_x "$c" env DEBIAN_FRONTEND=noninteractive apt-get full-upgrade -y -qq \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold >/dev/null ||
    { canary_net live; fail "canary: apt-get full-upgrade failed"; }
  # shellcheck disable=SC2016
  after=$(ct_x "$c" dpkg-query -W -f='${Package}=${Version}\n' | sha256sum | cut -c1-12)
  if [[ $before == "$after" ]]; then unchanged "canary: packages already current"
  else changed "canary: packages upgraded (apt full-upgrade)"; fi
  canary_net live
  role_canary
  # 12-updates installed: refresh the canary's (and every role's) pending count for the
  # digest and defcon now, not at the next nightly run (scan only: upgrades nothing)
  if [[ -x /usr/local/sbin/vh-ct-update ]]; then
    if /usr/local/sbin/vh-ct-update --scan-only >/dev/null; then say "update status refreshed (vh-ct-update --scan-only)"
    else say "WARNING: vh-ct-update --scan-only failed (journalctl -t vh-updates)"; fi
  fi
  phase_done
}

# ---------------------------------------------------------------------------
# ns
# ---------------------------------------------------------------------------
ns_zone() { # CONTAINER ZONEPATH -> $WORK/zone: what to install
  local c=$1 zone=$2
  ct_x "$c" cat "$zone" > "$WORK/zone.installed" 2>/dev/null || : > "$WORK/zone.installed"
  python3 -I - "$RENDER/ns$zone" "$WORK/zone.installed" "$WORK/zone" <<'PY' || fail "ns: can't work out the zone serial"
import re, sys
rendered, installed, out = sys.argv[1:4]
SER = re.compile(r"^(\s*)(\d{10})(\s*; serial.*)$", re.M)
new = open(rendered).read()
old = open(installed).read()
m_new, m_old = SER.search(new), SER.search(old)
if not m_new:
    sys.exit("rendered zone has no serial line")
strip = lambda t: SER.sub(r"\1SERIAL\3", t)
if m_old and strip(new) == strip(old):
    open(out, "w").write(old)                   # only the serial differs: keep the installed zone
else:
    serial = int(m_new.group(2))
    if m_old and serial <= int(m_old.group(2)):
        serial = int(m_old.group(2)) + 1        # same day (or a clock behind): above the installed one
    open(out, "w").write(SER.sub(lambda m: f"{m.group(1)}{serial}{m.group(3)}", new, count=1))
PY
}

role_ns() {
  local c=$VH_CT_NS zone domain
  domain=$VH_SITE_DOMAIN
  zone=/var/lib/bind/db.$domain
  ct_ensure "$c" "$VH_BACKNET_BRIDGE" "$VH_ROLES_NS_BACKNET_IP"
  ct_pkg "$c" bind9 bind9-utils || true
  common_ct "$c" ns
  [[ $RSYSLOG_CHANGED -eq 0 ]] || ct_rsyslog_apply "$c" /etc/rsyslog.d/50-forward.conf
  local conf=0 zch=0
  ct_install_file "$c" ns /etc/bind/named.conf.local && conf=1
  ct_install_file "$c" ns /etc/bind/named.conf.options && conf=1
  local sb=0
  if ct_install_file "$c" ns /etc/systemd/system/named.service.d/zzzz-sandbox.conf; then
    sb=1; ct_x "$c" systemctl daemon-reload; changed "ns: systemd daemon-reload (named NoNewPrivileges drop-in)"
  fi
  # the zone's serial is rendered from today's date: a zone that differs from the installed
  # one only in its serial stays as it is (no rewrite, no reload, the same serial for the
  # secondaries); a zone whose content changed gets a serial above the installed one
  ns_zone "$c" "$zone"
  ct_install_src "$c" "$WORK/zone" "$zone" 0644 && zch=1
  if [[ $conf -eq 1 || $zch -eq 1 ]]; then
    if ! ct_x "$c" named-checkconf >"$WORK/chk" 2>&1 ||
       ! ct_x "$c" named-checkzone "$domain" "$zone" >>"$WORK/chk" 2>&1; then
      sed 's/^/    /' "$WORK/chk" >&2
      local f; for f in /etc/bind/named.conf.local /etc/bind/named.conf.options "$zone"; do ct_restore "$c" "$f"; done
      fail "ns: named-checkconf/named-checkzone rejected the new files: previous files put back, named not reloaded"
    fi
    say "ns: named-checkconf and named-checkzone ok"
  fi
  if ! ct_unit_enable_now "$c" named.service; then
    if [[ $conf -eq 1 ]]; then ct_x "$c" rndc reconfig; changed "ns: rndc reconfig"; fi
    if [[ $zch -eq 1 ]]; then ct_x "$c" rndc reload "$domain" >/dev/null; changed "ns: rndc reload $domain"; fi
  fi
  if [[ $sb -eq 1 ]]; then   # NoNewPrivileges only takes effect at a start (the new config is loaded by then)
    ct_x "$c" systemctl restart named.service; changed "ns: named restarted (NoNewPrivileges)"
  fi
  local want have i
  want=$(awk '/SOA/ {f=1} f && /[0-9]{10}/ {match($0, /[0-9]{10}/); print substr($0, RSTART, 10); exit}' "$WORK/zone")
  for ((i = 0; i < 10; i++)); do
    have=$(dig +short +time=2 +tries=1 @"$VH_ROLES_NS_BACKNET_IP" "$domain" SOA 2>/dev/null | awk '{print $3}')
    [[ $have == "$want" ]] && break
    sleep 1
  done
  [[ $have == "$want" ]] || fail "ns: named at $VH_ROLES_NS_BACKNET_IP serves serial '${have:-none}', the rendered zone has $want"
  say "ns: named serves $domain, serial $have"
}

# ---------------------------------------------------------------------------
# www
# ---------------------------------------------------------------------------
# Production's www runs Debian's caddy package (2.6.2 from trixie/main and trixie-security,
# stock modules, no xcaddy build). Not pinned to a Debian revision: it follows
# trixie-security through unattended-upgrades, like production. The version check catches
# an accidental third-party Caddy (another repo, a manual binary).
CADDY_SERIES=2.6.

role_www() {
  local c=$VH_CT_WWW v
  ct_ensure "$c" "$VH_BACKNET_BRIDGE" "$VH_ROLES_WWW_BACKNET_IP"
  ct_pkg "$c" caddy || true
  v=$(ct_x "$c" caddy version 2>/dev/null | awk '{print $1; exit}')
  v=${v#v}
  [[ $v == "$CADDY_SERIES"* ]] ||
    fail "www: caddy version is '${v:-unknown}', expected $CADDY_SERIES* (Debian trixie's package, as production): refusing"
  say "www: caddy $v (Debian package)"
  common_ct "$c" www
  local rsy=$RSYSLOG_CHANGED cf=0
  ct_install_file "$c" www /etc/rsyslog.d/40-caddy.conf && rsy=1
  [[ $rsy -eq 0 ]] || ct_rsyslog_apply "$c" /etc/rsyslog.d/40-caddy.conf /etc/rsyslog.d/50-forward.conf
  if [[ $(ct_x "$c" stat -c '%U %G %a' "$VH_SITE_WEB_ROOT" 2>/dev/null || true) == "root root 755" ]]; then
    unchanged "$c:$VH_SITE_WEB_ROOT root:root 0755 (content is yours)"
  else
    ct_x "$c" install -d -o root -g root -m 0755 "$VH_SITE_WEB_ROOT"
    changed "$c:$VH_SITE_WEB_ROOT root:root 0755 (content is yours)"
  fi
  local sb=0
  if ct_install_file "$c" www /etc/systemd/system/caddy.service.d/zzzz-sandbox.conf; then
    sb=1; ct_x "$c" systemctl daemon-reload; changed "www: systemd daemon-reload (caddy NoNewPrivileges drop-in)"
  fi
  ct_install_file "$c" www /etc/caddy/Caddyfile && cf=1
  if [[ $cf -eq 1 ]]; then
    if ! ct_x "$c" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >"$WORK/cv" 2>&1; then
      tail -n 5 "$WORK/cv" | sed 's/^/    /' >&2
      ct_restore "$c" /etc/caddy/Caddyfile
      fail "www: caddy validate rejected the new Caddyfile: previous file put back, caddy not reloaded"
    fi
    say "www: caddy validate ok"
  fi
  if ! ct_unit_enable_now "$c" caddy.service && [[ $cf -eq 1 ]]; then
    ct_x "$c" systemctl reload caddy.service
    changed "www: caddy reloaded (Caddyfile changed)"
  fi
  if [[ $sb -eq 1 ]]; then   # NoNewPrivileges only takes effect at a start
    ct_x "$c" systemctl restart caddy.service; changed "www: caddy restarted (NoNewPrivileges)"
  fi
  ct_x "$c" systemctl is-active --quiet caddy.service || fail "www: caddy.service is not running"
}

# ---------------------------------------------------------------------------
# znc
# ---------------------------------------------------------------------------
# znc.conf comes from [secrets].znc_config_file on the host (users and password hashes):
# pushed 0600 znc:znc, never printed. ZNC rewrites its own znc.conf (saveconfig, changes
# over IRC), so the phase doesn't compare the container's copy with the secret: it records
# the secret's sha256 when it installs it and installs again only when the secret changes
# (or the container's copy is missing). Changes made inside ZNC last until then.
role_znc() {
  local c=$VH_CT_ZNC dir=$VH_ROLES_ZNC_DATADIR secret=$VH_SECRETS_ZNC_CONFIG_FILE conf want rec=$STATE_DIR/znc.conf.sha256
  conf=$dir/configs/znc.conf
  [[ -f $secret ]] ||
    fail "znc: $secret is missing: create it (e.g. \`znc --makeconf\` anywhere, then copy its znc.conf there, 0600 root)"
  [[ $(stat -c '%a %U' "$secret") == "600 root" ]] || { chmod 0600 "$secret"; chown root:root "$secret"; changed "$secret mode 0600 root"; }
  grep -q '^[[:space:]]*<User ' "$secret" || fail "znc: $secret has no <User> block: not a znc.conf"
  ct_ensure "$c" "$VH_BACKNET_BRIDGE" "$VH_ROLES_ZNC_BACKNET_IP"
  ct_pkg "$c" znc || true
  common_ct "$c" znc
  [[ $RSYSLOG_CHANGED -eq 0 ]] || ct_rsyslog_apply "$c" /etc/rsyslog.d/50-forward.conf
  if ct_x "$c" id -u znc >/dev/null 2>&1; then
    unchanged "$c: user znc"
  else
    ct_x "$c" useradd --system --home-dir "$dir" --no-create-home --shell /usr/sbin/nologin znc
    changed "$c: system user znc"
  fi
  local d
  for d in "$dir" "$dir/configs"; do
    if [[ $(ct_x "$c" stat -c '%U %G %a' "$d" 2>/dev/null || true) == "znc znc 700" ]]; then unchanged "$c:$d znc:znc 0700"
    else ct_x "$c" install -d -o znc -g znc -m 0700 "$d"; changed "$c:$d znc:znc 0700"; fi
  done

  local restart=0
  want=$(sha256sum < "$secret" | cut -d' ' -f1)
  if [[ -f $rec && $(cat "$rec") == "$want" ]] && ct_x "$c" test -s "$conf"; then
    unchanged "$c:$conf (installed from $secret; ZNC's own edits kept)"
  else
    ct_x "$c" systemctl stop znc.service >/dev/null 2>&1 || true   # edit znc.conf only with ZNC stopped
    incus file push -q --uid "$(ct_x "$c" id -u znc)" --gid "$(ct_x "$c" id -g znc)" --mode 0600 "$secret" "$c$conf" ||
      fail "znc: push $conf"
    install -d -m 0700 "$STATE_DIR"
    echo "$want" > "$rec"
    changed "$c:$conf from $secret (0600 znc:znc; not printed)"
    restart=1
  fi
  # SR-03 (docs/security-review.md): ZNC logs no failed login on its own (lab, 2026-12-04).
  # Its global module adminlog writes "[user] failed to login from IP" to syslog (ident znc,
  # facility daemon): 50-forward.conf sends it (programname znc), defcon's znc-auth-fail
  # matches it. Added to the installed znc.conf (with ZNC stopped) and set to syslog.
  if ct_x "$c" grep -qE '^[[:space:]]*LoadModule[[:space:]]*=[[:space:]]*adminlog([[:space:]]|$)' "$conf"; then
    unchanged "$c: ZNC module adminlog loaded"
  else
    ct_x "$c" systemctl stop znc.service >/dev/null 2>&1 || true
    ct_x "$c" sed -i '0,/^[[:space:]]*<User /s//LoadModule = adminlog\n&/' "$conf"
    ct_x "$c" grep -qE '^LoadModule = adminlog$' "$conf" || fail "znc: couldn't add LoadModule = adminlog to $conf"
    changed "$c: ZNC module adminlog (failed logins to syslog: znc-auth-fail)"
    restart=1
  fi
  # ZNC keeps its own lines in the registry (path …): only the target line is ours
  local reg=$dir/moddata/adminlog/.registry
  if ct_x "$c" grep -qx 'target syslog' "$reg" 2>/dev/null; then
    unchanged "$c: adminlog target syslog"
  else
    ct_x "$c" systemctl stop znc.service >/dev/null 2>&1 || true
    ct_x "$c" install -d -o znc -g znc -m 0700 "$dir/moddata" "$dir/moddata/adminlog"
    ct_x "$c" sh -c "touch '$reg' && sed -i '/^target /d' '$reg' && echo 'target syslog' >> '$reg' && chown znc:znc '$reg' && chmod 0600 '$reg'"
    changed "$c: adminlog target syslog"
    restart=1
  fi
  if ct_x "$c" test -s "$dir/znc.pem"; then
    unchanged "$c:$dir/znc.pem"
  else
    ct_x "$c" runuser -u znc -- znc --makepem --datadir="$dir" >/dev/null 2>&1 || fail "znc: znc --makepem"
    ct_x "$c" chmod 0600 "$dir/znc.pem"
    changed "$c:$dir/znc.pem (self-signed)"
    restart=1
  fi
  local units=0
  ct_install_file "$c" znc /etc/systemd/system/znc.service && units=1
  ct_install_file "$c" znc /etc/systemd/system/znc.service.d/zzzz-sandbox.conf && units=1
  if [[ $units -eq 1 ]]; then
    ct_x "$c" systemctl daemon-reload
    restart=1
  fi
  if ! ct_unit_enable_now "$c" znc.service && [[ $restart -eq 1 ]]; then
    ct_x "$c" systemctl restart znc.service
    changed "$c: znc restarted"
  fi
  local i
  for ((i = 0; i < 20; i++)); do
    ct_x "$c" ss -Hltn "sport = :$VH_ROLES_ZNC_PORT" 2>/dev/null | grep -q . && break
    sleep 1
  done
  ct_x "$c" ss -Hltn "sport = :$VH_ROLES_ZNC_PORT" 2>/dev/null | grep -q . ||
    { ct_x "$c" journalctl -u znc.service -n 10 --no-pager >&2 || true; fail "znc: not listening on $VH_ROLES_ZNC_PORT/tcp (check the Listener in $secret)"; }
  say "znc: listening on $VH_ROLES_ZNC_PORT/tcp"
}

# ---------------------------------------------------------------------------
# manifest roles (roles/<name>/manifest.toml): one generic driver, from roles-install.json
# (lib/mroles.py: the manifests resolved against the config; docs/config-reference.md#manifest-roles)
# ---------------------------------------------------------------------------
MSTEPS() { python3 -I -B "$ROOT/lib/mroles.py" steps "$RENDER/roles-install.json" "$@"; }

# C DEV NETWORK IP: a NIC after eth0. Its networkd file first: DHCP for the address and the
# bridge's own route, never a second default route or resolver (eth0 keeps those)
mrole_nic() {
  local c=$1 dev=$2 net=$3 ip=$4 cur_net cur_ip i f
  if incus config device get "$c" "$dev" type >/dev/null 2>&1; then
    cur_net=$(incus config device get "$c" "$dev" network 2>/dev/null || true)
    cur_ip=$(incus config device get "$c" "$dev" ipv4.address 2>/dev/null || true)
    [[ $cur_net == "$net" && $cur_ip == "$ip" ]] ||
      fail "container $c has $dev '${cur_net:-?}' '${cur_ip:-?}', not $net $ip: refusing to renumber it"
    unchanged "container $c: $dev $net $ip"
  else
    f=$WORK/$dev.network
    printf '[Match]\nName=%s\n\n[Network]\nDHCP=ipv4\n\n[DHCPv4]\nUseGateway=no\nUseRoutes=no\nUseDNS=no\nUseDomains=no\n' "$dev" > "$f"
    ct_install_src "$c" "$f" "/etc/systemd/network/$dev.network" 0644 || true
    incus config device add "$c" "$dev" nic "network=$net" "ipv4.address=$ip" "name=$dev" >/dev/null ||
      fail "$dev for $c ($net, $ip)"
    ct_x "$c" networkctl reload >/dev/null 2>&1 || ct_x "$c" systemctl restart systemd-networkd
    changed "container $c: $dev on $net at $ip"
  fi
  for ((i = 0; i < 60; i++)); do
    ct_x "$c" sh -c "ip -4 -o addr show dev $dev | grep -q ' $ip/'" 2>/dev/null && break
    sleep 1
  done
  ct_x "$c" sh -c "ip -4 -o addr show dev $dev | grep -q ' $ip/'" 2>/dev/null || fail "container $c has no $ip on $dev after 60 s"
  [[ $(ct_x "$c" ip -4 route show default | grep -c .) -le 1 ]] || fail "container $c has more than one default route"
  ct_nic_filter "$c" "$dev"
}

# C NAME HOME SHELL: a system account, created once; an existing one must match
mrole_account() {
  local c=$1 n=$2 home=$3 sh=$4 have
  have=$(ct_x "$c" getent passwd "$n" 2>/dev/null || true)
  if [[ -n $have ]]; then
    [[ $(cut -d: -f6,7 <<<"$have") == "$home:$sh" ]] || fail "$c: account $n exists with $(cut -d: -f6,7 <<<"$have"), not $home:$sh"
    unchanged "$c: account $n"
    return
  fi
  if [[ $home == /nonexistent ]]; then ct_x "$c" useradd --system --user-group --no-create-home --home-dir "$home" --shell "$sh" "$n"
  else ct_x "$c" useradd --system --user-group --create-home --home-dir "$home" --shell "$sh" "$n"; fi || fail "$c: useradd $n"
  changed "$c: system account $n ($home, $sh)"
}

# C HOSTFILE DEST OWNER GROUP MODE REQUIRED: never printed; installed when its bytes or metadata differ
mrole_secret() {
  local c=$1 src=$2 dest=$3 own=$4 grp=$5 mode=$6 req=$7 want have
  if [[ -z $src || ! -r $src ]]; then
    [[ $req == 1 ]] && fail "$c: secret for $dest: ${src:-(no [secrets] key)} not readable on the host"
    say "$c: optional secret for $dest not set: skipped"; return
  fi
  want="$(sha256sum < "$src" | cut -d' ' -f1) ${mode#0} $own $grp"
  have=$(ct_x "$c" sh -c "[ -f '$dest' ] && echo \"\$(sha256sum < '$dest' | cut -d' ' -f1) \$(stat -c '%a %U %G' '$dest')\"" 2>/dev/null || true)
  if [[ $have == "$want" ]]; then unchanged "$c:$dest (secret)"; return; fi
  ct_x "$c" install -d -m 0755 "$(dirname "$dest")"
  incus file push --uid 0 --gid 0 --mode 0600 "$src" "$c$dest" >/dev/null || fail "$c: push secret $dest"
  { ct_x "$c" chown "$own:$grp" "$dest" && ct_x "$c" chmod "$mode" "$dest"; } || fail "$c: chown/chmod $dest"
  changed "$c:$dest (secret, $mode $own:$grp)"
}

# C NAME HOSTFILE SHA256 DEST: a pinned artefact; its sha256 checked on the host before it is pushed
mrole_artefact() {
  local c=$1 n=$2 src=$3 sha=$4 dest=$5 got
  [[ -n $sha ]] || fail "$c: artefact $n has no sha256 for this architecture"
  [[ -r $src ]] || fail "$c: artefact $n: ${src:-(no host_source_key)} not readable"
  got=$(sha256sum < "$src" | cut -d' ' -f1)
  [[ $got == "$sha" ]] || fail "$c: artefact $n: sha256 $got, the manifest pins $sha: refusing"
  ct_install_src "$c" "$src" "$dest" 0755 || true
}

# C NET DNS: no systemd-resolved in a manifest role container (operator decision 2026-12-11): it
# and its sockets masked, /etc/resolv.conf a plain file. DNS=1 (egress.allow_dns_host): it names the
# host's address on eth0's bridge NET (dnsmasq, stop-dns-rebind). DNS=0: no nameserver at all, the
# container resolves nothing (the firewall drops and logs its port 53 anyway). Nothing rewrites
# the file: networkd doesn't write resolv.conf, and resolved (which did, through the stub symlink)
# is masked. No 127.0.0.53 stub listens. Core containers keep resolved (ct_baseline).
# Checked by 65-roles ("resolver").
mrole_resolver() {
  local c=$1 net=$2 dns=$3 ns="" want have u line
  if [[ $dns == 1 ]]; then
    ns=$(incus network get "$net" ipv4.address 2>/dev/null | cut -d/ -f1)
    [[ $ns =~ ^[0-9.]+$ ]] || fail "$c: $net has no IPv4 address for its resolver"
  fi
  for u in systemd-resolved.service systemd-resolved-monitor.socket systemd-resolved-varlink.socket; do
    case $(ct_x "$c" systemctl is-enabled "$u" 2>/dev/null || true) in
      masked) unchanged "$c: $u masked" ;;
      "") ct_x "$c" systemctl cat "$u" >/dev/null 2>&1 || continue
          ct_x "$c" systemctl mask --now "$u" >/dev/null 2>&1 || fail "$c: mask $u"; changed "$c: $u masked" ;;
      *) ct_x "$c" systemctl mask --now "$u" >/dev/null 2>&1 || fail "$c: mask $u"; changed "$c: $u masked (stopped)" ;;
    esac
  done
  if [[ -n $ns ]]; then line="nameserver $ns"; else line="# no nameserver: egress.allow_dns_host = false, this container resolves nothing"; fi
  want=$(printf '# vanityhost 07-roles: static, systemd-resolved is masked (docs/security.md#role-container-resolver)\n%s\n' "$line")
  have=$(ct_x "$c" sh -c '[ -f /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ] && cat /etc/resolv.conf' 2>/dev/null || true)
  if [[ $have == "$want" ]]; then unchanged "$c: /etc/resolv.conf static (${ns:-no nameserver})"
  else
    ct_x "$c" sh -c "rm -f /etc/resolv.conf && printf '%s\n' \"\$1\" > /etc/resolv.conf && chmod 0644 /etc/resolv.conf" sh "$want" ||
      fail "$c: writing /etc/resolv.conf"
    changed "$c: /etc/resolv.conf static, ${ns:+nameserver $ns ($net)}${ns:-no nameserver}"
  fi
}

# C MODE NET IP [VERIFY_UNITS...]: temporary backnet DHCP provisioning for manifest roles
# that have no apt proxy and no live DNS/egress (e.g., rebuild-only decoys on honeynet),
# mirroring honey_net(). Only called when at least one required package is missing.
mrole_provision_net() {
  local c=$1 mode=$2 net=$3 ip=$4 i u
  shift 4
  if [[ $mode == provision ]]; then
    for u in "$@"; do
      if ct_x "$c" systemctl is-enabled --quiet "$u" 2>/dev/null; then
        ct_x "$c" systemctl disable --now --quiet "$u" || true
      fi
    done
    [[ $(ct_state "$c") != RUNNING ]] || incus stop "$c" >/dev/null
    [[ -n $(incus config device get "$c" eth0 type 2>/dev/null || true) ]] || incus config device override "$c" eth0 >/dev/null
    incus config device set "$c" eth0 "network=$VH_BACKNET_BRIDGE" "ipv4.address=" "security.mac_filtering=false" "security.ipv4_filtering=false" ||
      { incus start "$c" >/dev/null 2>&1 || true; fail "$c: could not move eth0 to $VH_BACKNET_BRIDGE for provisioning"; }
    changed "$c: eth0 on $VH_BACKNET_BRIDGE (DHCP) to install packages"
    incus start "$c" >/dev/null
    for ((i = 0; i < 60; i++)); do
      ct_x "$c" sh -c "ip -4 route | grep -q '^default'" 2>/dev/null && break
      sleep 1
    done
    ct_x "$c" systemctl is-system-running --wait >/dev/null 2>&1 || true
    # If mrole_resolver already stripped nameservers on a previous run, point at backnet DNS briefly.
    if ! ct_x "$c" grep -qE '^[[:space:]]*nameserver[[:space:]]' /etc/resolv.conf 2>/dev/null; then
      local bns
      bns=$(incus network get "$VH_BACKNET_BRIDGE" ipv4.address 2>/dev/null | cut -d/ -f1)
      [[ $bns =~ ^[0-9.]+$ ]] && ct_x "$c" sh -c "printf 'nameserver %s\n' \"\$1\" > /etc/resolv.conf" sh "$bns"
    fi
  else
    [[ $(ct_state "$c") != RUNNING ]] || incus stop "$c" >/dev/null
    incus config device set "$c" eth0 "network=$net" "ipv4.address=$ip" ||
      fail "$c: could not move eth0 back to $net at $ip (container left stopped)"
    changed "$c: eth0 back on $net at $ip"
    ct_nic_filter "$c" eth0
    incus start "$c" >/dev/null
    for ((i = 0; i < 60; i++)); do
      ct_x "$c" sh -c "ip -4 -o addr show dev eth0 | grep -q ' $ip/'" 2>/dev/null && break
      sleep 1
    done
    ct_x "$c" sh -c "ip -4 -o addr show dev eth0 | grep -q ' $ip/'" 2>/dev/null ||
      fail "$c: no $ip on eth0 after returning to $net"
    ct_x "$c" systemctl is-system-running --wait >/dev/null 2>&1 || true
  fi
}

mrole_unit() { # ROLE UNIT
  local r=$1 c=$2 k a b d e f g first=1 units=0 rsy=0 jrn=0 path mode net0="" ip0="" dns=0 proxy_on=0
  local -a st mpkgs=() vunits=() mlimits=()
  mapfile -t st < <(MSTEPS unit "$c") || fail "lib/mroles.py: no plan for $c"
  [[ ${#st[@]} -gt 0 ]] || fail "lib/mroles.py: empty plan for $c"
  local img=$VH_INCUS_IMAGE line
  # Pre-scan resolver/proxy/pkg/verify so isolated roles (no proxy, no live DNS/egress) can
  # install missing base/role packages via temporary backnet DHCP before common_ct runs.
  for line in "${st[@]}"; do
    IFS=$'\t' read -r k a _ <<<"$line"
    case $k in
      proxy) proxy_on=$a ;;
      resolver) dns=$a ;;
      pkg) local -a _pk; IFS=$'\t' read -r -a _pk <<<"${line#pkg$'\t'}"; mpkgs+=("${_pk[@]}") ;;
      verify) vunits+=("$a") ;;
    esac
  done
  for line in "${st[@]}"; do
    IFS=$'\t' read -r k a b d e f g _ <<<"$line"
    case $k in
      image) img=$a ;;
      nic)
        if [[ $first -eq 1 ]]; then
          [[ $a == eth0 ]] || fail "$c: the first NIC must be eth0"
          VH_INCUS_IMAGE=$img ct_ensure "$c" "$b" "$d"; first=0; net0=$b; ip0=$d
        else mrole_nic "$c" "$a" "$b" "$d"; fi ;;
      limit)
        # Deferred until after package provisioning (avoids OOM/fork-limit kills during apt-get
        # on tight roles such as tarpit 128MiB/64 procs), then applied and cgroup-verified
        # strictly before any verify unit is started or exposed.
        mlimits+=("$a"$'\t'"$b") ;;
      nesting)
        local nv=false cur; [[ $a == 1 ]] && nv=true
        cur=$(incus config get "$c" security.nesting 2>/dev/null || true)
        if [[ ${cur:-false} == "$nv" ]]; then
          unchanged "$c: security.nesting $nv"
        else incus config set "$c" "security.nesting=$nv"; changed "$c: security.nesting=$nv"; fi ;;
      proxy)
        # the update path before any package: 52security-only carries Acquire::http::Proxy
        if [[ -f $RENDER/$c/etc/apt/apt.conf.d/52security-only ]]; then
          ct_install_file "$c" "$c" /etc/apt/apt.conf.d/52security-only 0644 || true
        elif [[ $proxy_on -eq 0 && ( $net0 != "$VH_BACKNET_BRIDGE" || $dns -eq 0 ) ]]; then
          local p missing=()
          for p in rsyslog logrotate "${mpkgs[@]}"; do
            # shellcheck disable=SC2016  # ${Status} is dpkg-query's format
            ct_x "$c" dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
          done
          if [[ ${#missing[@]} -gt 0 ]]; then
            mrole_provision_net "$c" provision "$net0" "$ip0" "${vunits[@]}"
            for _k in limits.memory limits.processes; do
              [[ -z $(incus config get "$c" "$_k" 2>/dev/null || true) ]] || incus config unset "$c" "$_k" >/dev/null
            done
            ct_pkg "$c" "${missing[@]}" || true
            mrole_provision_net "$c" live "$net0" "$ip0" "${vunits[@]}"
          fi
        fi
        common_ct "$c" "$c"; rsy=$RSYSLOG_CHANGED
        for t in apt-daily.timer apt-daily-upgrade.timer; do   # the host drives updates (12-updates)
          if [[ $(ct_x "$c" systemctl is-enabled "$t" 2>/dev/null || true) == masked ]]; then unchanged "$c: $t masked"
          else ct_x "$c" systemctl mask --now "$t" >/dev/null 2>&1 || fail "$c: mask $t"; changed "$c: $t masked"; fi
        done ;;
      pkg) local -a pk; IFS=$'\t' read -r -a pk <<<"${line#pkg$'\t'}"; ct_pkg "$c" "${pk[@]}" || true ;;
      account) mrole_account "$c" "$a" "$b" "$d" ;;
      secret) mrole_secret "$c" "$a" "$b" "$d" "$e" "$f" "$g" ;;
      artefact) mrole_artefact "$c" "$a" "$b" "$d" "$e" ;;
      mask)
        if [[ $(ct_x "$c" systemctl is-enabled "$a" 2>/dev/null || true) == masked ]]; then unchanged "$c: $a masked"
        else ct_x "$c" systemctl mask --now "$a" >/dev/null 2>&1 || fail "$c: mask $a"; changed "$c: $a masked"; fi ;;
      resolver) dns=$a ;;
      verify|hook) ;;
      *) fail "lib/mroles.py: unknown step '$k' for $c" ;;
    esac
  done
  [[ $first -eq 0 ]] || fail "$c: no NIC in its plan"
  mrole_resolver "$c" "$net0" "$dns"   # after the packages: apt has used the image's resolver until here
  # the role's own files (roles/<r>/templates[/<suffix>]), every one rendered for this container
  while IFS=$'\t' read -r k path mode f <&3; do   # fd 3: incus reads stdin
    [[ $k == "$c" ]] || continue
    case $path in
      /etc/apt/apt.conf.d/52security-only|/etc/systemd/resolved.conf.d/50-local.conf) continue ;;
      /etc/systemd/system/service.d/zzzz-nnp.conf) continue ;;                # ct_baseline
      /etc/systemd/system/rsyslog.service.d/zzzz-sandbox.conf) continue ;;   # common_ct
    esac
    [[ " ${COMMON[*]} " == *" $path "* ]] && continue
    if ct_install_file "$c" "$c" "$path" "$mode"; then
      case $path in
        /etc/systemd/system/*) units=1 ;;
        /etc/systemd/journald.conf.d/*) jrn=1 ;;
        /etc/rsyslog.d/*) rsy=1 ;;
      esac
    fi
  done 3< "$RENDER/MANIFEST.tsv"
  [[ $units -eq 0 ]] || { ct_x "$c" systemctl daemon-reload; changed "$c: systemd daemon-reload"; }
  [[ $jrn -eq 0 ]] || { ct_x "$c" systemctl restart systemd-journald; changed "$c: systemd-journald restarted"; }
  [[ $rsy -eq 0 ]] || ct_rsyslog_apply "$c" /etc/rsyslog.d/50-forward.conf
  # Enforce container resource limits and verify the live cgroup memory.max strictly before
  # any role service is started or exposed (verify/hook).
  for line in "${mlimits[@]}"; do
    IFS=$'\t' read -r a b <<<"$line"
    if [[ $(incus config get "$c" "$a" 2>/dev/null || true) == "$b" ]]; then unchanged "$c: $a=$b"
    else incus config set "$c" "$a=$b" || fail "$c: $a=$b"; changed "$c: $a=$b"; fi
    [[ $a == limits.memory ]] && ct_verify_memory_limit "$c" "$b"
  done
  for line in "${st[@]}"; do
    IFS=$'\t' read -r k a b <<<"$line"
    case $k in
      verify)
        if ! ct_unit_enable_now "$c" "$a" && [[ $units -eq 1 ]]; then
          ct_x "$c" systemctl try-restart "$a"; changed "$c: $a restarted (its files changed)"
        fi
        # again after it had time to fail: a unit that exits at once is "active" for a moment
        sleep 3
        ct_x "$c" systemctl is-active --quiet "$a" ||
          fail "$c: $a is not running: $(ct_x "$c" journalctl -u "$a" -n 3 --no-pager -o cat 2>/dev/null | tr '\n' ' ')" ;;
      hook)
        [[ -f $ROOT/$a ]] || fail "$r: $a missing"
        VH_MROLE=$r VH_MROLE_CT=$c RENDER=$RENDER bash "$ROOT/$a" "$c" || fail "$r: $a failed for $c" ;;
    esac
  done
}

manifest_roles() {
  local r c n=0 want
  want=$(MSTEPS units) || fail "lib/mroles.py: can't read roles-install.json"
  while IFS=$'\t' read -r r c <&3; do   # fd 3: incus init reads stdin (a YAML config)
    [[ -n $c ]] || continue
    say "manifest role $r: container $c"
    mrole_unit "$r" "$c"
    n=$((n + 1))
  done 3<<<"$want"
  [[ $n -eq $(grep -c . <<<"$want" || true) ]] || fail "manifest roles: $n of $(grep -c . <<<"$want") containers installed"
}

# ---------------------------------------------------------------------------
# forwards
# ---------------------------------------------------------------------------
# BRIDGE LISTEN TARGET PROTO:PORTS...   e.g. forward incusbr0 198.51.100.221 10.10.10.221 tcp:53 udp:53
forward() {
  local bridge=$1 listen=$2 target=$3; shift 3
  local want have
  want=$(python3 -I - "$target" "$@" <<'PY'
import json, sys
target, specs = sys.argv[1], sys.argv[2:]
ports = []
for s in specs:
    proto, p = s.split(":", 1)
    ports.append({"description": "", "protocol": proto, "listen_port": p,
                  "target_port": "", "target_address": target})
print(json.dumps({"description": "", "config": {}, "ports": ports}, sort_keys=True))
PY
)
  if ! incus network forward show "$bridge" "$listen" >/dev/null 2>&1; then
    incus network forward create "$bridge" "$listen" >/dev/null || fail "forward create $bridge $listen"
    changed "forward $listen created on $bridge"
  fi
  have=$(incus query "/1.0/networks/$bridge/forwards/$listen" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
ports = sorted(({k: p.get(k, "") for k in ("description", "protocol", "listen_port", "target_port", "target_address")}
                for p in d.get("ports") or []), key=lambda p: (p["protocol"], p["listen_port"]))
print(json.dumps({"description": d.get("description", ""), "config": d.get("config") or {}, "ports": ports}, sort_keys=True))')
  want=$(python3 -I -c '
import json, sys
d = json.loads(sys.argv[1]); d["ports"].sort(key=lambda p: (p["protocol"], p["listen_port"]))
print(json.dumps(d, sort_keys=True))' "$want")
  if [[ $have == "$want" ]]; then
    unchanged "forward $listen on $bridge -> $target ($*)"
  else
    incus query -X PUT "/1.0/networks/$bridge/forwards/$listen" --data "$want" >/dev/null ||
      fail "forward $listen: update failed"
    changed "forward $listen on $bridge -> $target ($*)"
  fi
}

honey_ports() { echo "${VH_HONEY_PORTS// /,}"; }   # the enabled [honey.services] ports, sorted, comma-separated

forwards() {
  if on honey; then
    forward "$VH_HONEYNET_BRIDGE" "$VH_ROLES_HONEY_PUBLIC_IP" "$VH_ROLES_HONEY_HONEYNET_IP" "tcp:$(honey_ports)"
  fi
  if on ns; then
    forward "$VH_BACKNET_BRIDGE" "$VH_ROLES_NS_PUBLIC_IP" "$VH_ROLES_NS_BACKNET_IP" tcp:53 udp:53
  fi
  if on www; then
    local specs=() tp up
    tp=$(tr ' ' ',' <<<"$VH_ROLES_WWW_TCP_PORTS"); up=$(tr ' ' ',' <<<"${VH_ROLES_WWW_UDP_PORTS:-}")
    [[ -z $tp ]] || specs+=("tcp:$tp")
    [[ -z $up ]] || specs+=("udp:$up")
    forward "$VH_BACKNET_BRIDGE" "$VH_ROLES_WWW_PUBLIC_IP" "$VH_ROLES_WWW_BACKNET_IP" "${specs[@]}"
  fi
}

# ---------------------------------------------------------------------------
do_apply() {
  { command -v incus >/dev/null && incus info >/dev/null 2>&1; } || fail "Incus is not running (05-incus first)"
  [[ $(ct_state "$VH_CT_LOGMON") == RUNNING ]] || fail "logmon is not running (06-logmon first)"
  common_host
  role_canary
  on honey && role_honey
  on ns && role_ns
  on www && role_www
  on znc && role_znc
  manifest_roles
  forwards
  phase_done
}

do_status() {
  incus list -f csv -c ns4 | sed "s/^/$PHASE  container: /"
  local b
  for b in "$VH_BACKNET_BRIDGE" "$VH_HONEYNET_BRIDGE"; do
    incus network forward list "$b" -f csv 2>/dev/null | sed "s/^/$PHASE  forward $b: /"
  done
  say "canary: OpenCanary $(ct_x "$VH_CT_CANARY" "$VH_HONEY_INSTALL_DIR/bin/pip" show opencanary 2>/dev/null | awk '/^Version:/ {print $2}'), $(ct_x "$VH_CT_CANARY" systemctl is-active opencanary.service 2>/dev/null || true)"
  if incus info "$VH_CT_HONEY" >/dev/null 2>&1; then
    say "honey: OpenCanary $(ct_x "$VH_CT_HONEY" "$VH_HONEY_INSTALL_DIR/bin/pip" show opencanary 2>/dev/null | awk '/^Version:/ {print $2}'), $(ct_x "$VH_CT_HONEY" systemctl is-active opencanary.service 2>/dev/null || true)"
  fi
  if incus info "$VH_CT_WWW" >/dev/null 2>&1; then
    say "www: caddy $(ct_x "$VH_CT_WWW" caddy version 2>/dev/null | awk '{print $1}'), $(ct_x "$VH_CT_WWW" systemctl is-active caddy.service 2>/dev/null || true)"
  fi
  if incus info "$VH_CT_ZNC" >/dev/null 2>&1; then
    say "znc: $(ct_x "$VH_CT_ZNC" systemctl is-active znc.service 2>/dev/null || true)"
  fi
  if incus info "$VH_CT_NS" >/dev/null 2>&1; then
    say "ns: serial $(dig +short @"$VH_ROLES_NS_BACKNET_IP" "$VH_SITE_DOMAIN" SOA 2>/dev/null | awk '{print $3}')"
  fi
}

case $ACTION in
  apply) do_apply ;;
  refresh-canary) do_refresh_canary ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, refresh-canary, status)" >&2; exit 2 ;;
esac
