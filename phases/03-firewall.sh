#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# 03-firewall: nftables tables inet edge, ip edge_nat and bridge isolate, with auto-revert.
#
# usage: phases/03-firewall.sh [-c CONFIG] [apply|confirm|status]     (as root)
#
# apply (default)
#   1. Render; build one transaction from nftables.conf with nftables-isolate.nft inlined;
#      `nft -c` checks it. If the live tables and the rendered rules both equal the last
#      confirmed ones, nothing is loaded (idempotent); the /etc files and the unit are
#      checked as confirm would leave them.
#   2. Save the whole ruleset (`nft -s list ruleset`) to $FW/ruleset.before.nft, and the
#      three tables as they are now (or their absence) to $FW/rollback.nft; check that it
#      loads. Rollback restores exactly those three tables: other tables (Incus's) are
#      never touched, and nothing here or in the rollback flushes the ruleset.
#   3. Arm the rollback: `systemd-run --on-active=<[firewall].confirm_timeout_s>` runs
#      $FW/rollback.sh from PID 1, independent of the SSH session that applied.
#   4. Load the new tables: one `nft -f`, so all three change in one atomic transaction.
#   5. Nothing is written to /etc yet. Print how to confirm.
# confirm
#   Only from a NEW SSH session: its sshd process started after the apply (compared in
#   uptime, so a clock step after a VM restore or an NTP sync can't fool it), not the
#   applying sshd process, and in a different login session (audit session id). That proves new connections still get
#   in. Cancels the timer, checks the live tables are still the applied ones, then writes
#   /etc/nftables-isolate.nft, /etc/nftables.conf and the nftables.service drop-in (no
#   flush on stop), enables nftables.service and records the phase.
# status
#   pending (and the timer), confirmed, or rolled back.
#
# Exit: 0 ok (apply: tables loaded and pending, or nothing to do) · 1 failed or refused ·
# 2 usage or config error.

PHASE=03-firewall
# shellcheck source=phases/lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=lib/session.sh
. "$ROOT/lib/session.sh"
# shellcheck source=phases/revert.sh
. "$PHASES_DIR/revert.sh"
phase_init "$@"

FW=$STATE_DIR/firewall
TIMEOUT=${VH_FIREWALL_CONFIRM_TIMEOUT_S:-120}
REV_DIR=$FW REV_TIMER=vanityhost-fw-rollback REV_TIMEOUT=$TIMEOUT REV_DONE_MSG="previous tables restored"
TABLES=("inet edge" "ip edge_nat" "bridge isolate")
ISO_INCLUDE='include "/etc/nftables-isolate.nft"'

list_tables() { # the three tables as nft prints them (stateless), or "absent"
  local t fam name
  for t in "${TABLES[@]}"; do
    read -r fam name <<<"$t"
    echo "# table $fam $name"
    nft -s list table "$fam" "$name" 2>/dev/null || echo "# absent"
  done
}

# the tarpit's ports (addendum 8 §1): this period's, as vh-tarpit-rotate left them, so a re-run
# of this phase neither differs from the live set nor drops the rotating ports; the fixed ones
# before the first rotation
TP_INCLUDE='include "/etc/nftables.d/tarpit-ports.nft"'
TP_LIVE=/etc/nftables.d/tarpit-ports.nft
tp_src() { if [[ -s $TP_LIVE ]]; then echo "$TP_LIVE"; else echo "$RENDER/host/etc/vanityhost/tarpit-ports.default.nft"; fi; }

build_pending() { # -> $WORK/pending.nft
  local conf=$RENDER/host/etc/nftables.conf iso=$RENDER/host/etc/nftables-isolate.nft tp=/dev/null
  [[ $(grep -cxF "$ISO_INCLUDE" "$conf") -eq 1 ]] || fail "rendered nftables.conf lacks: $ISO_INCLUDE"
  if grep -q "^$TP_INCLUDE" "$conf"; then tp=$(tp_src); fi
  awk -v inc="$ISO_INCLUDE" -v iso="$iso" -v tpinc="$TP_INCLUDE" -v tp="$tp" '
    $0 == inc { while ((getline l < iso) > 0) if (l !~ /^#!/) print l; next }
    index($0, tpinc) == 1 { while ((getline l < tp) > 0) print l; next }
    { print }' "$conf" > "$WORK/pending.nft"
  nft -c -f "$WORK/pending.nft" || fail "nft -c rejected the rendered rules: nothing changed"
}

tarpit_files() { # the rotation and its include (only with the tarpit role)
  [[ -f $RENDER/host/usr/local/sbin/vh-tarpit-rotate ]] || return 0
  local u=0 f
  install_file host /etc/vanityhost/tarpit-ports.env 0644 || true
  install_file host /etc/vanityhost/tarpit-ports.default.nft 0644 || true
  install_file host /usr/local/lib/vanityhost/tarpit-ports 0755 || true
  install_file host /usr/local/sbin/vh-tarpit-rotate 0755 || true
  for f in vh-tarpit-rotate.service vh-tarpit-rotate.timer; do install_file host "/etc/systemd/system/$f" 0644 && u=1; done
  if [[ -s $TP_LIVE ]]; then unchanged "$TP_LIVE (vh-tarpit-rotate's)"
  else
    install -d -m 0755 "$(dirname "$TP_LIVE")"
    install -m 0644 "$RENDER/host/etc/vanityhost/tarpit-ports.default.nft" "$TP_LIVE"
    changed "$TP_LIVE: the fixed tarpit ports (vh-tarpit-rotate adds the rotating ones)"
  fi
  if [[ $u -eq 1 ]]; then systemctl daemon-reload; changed "systemd daemon-reload (vh-tarpit-rotate units)"; fi
  if [[ $(systemctl is-enabled vh-tarpit-rotate.timer 2>/dev/null || true) == enabled ]]; then unchanged "vh-tarpit-rotate.timer enabled"
  else systemctl enable --now vh-tarpit-rotate.timer >/dev/null 2>&1 || fail "systemctl enable --now vh-tarpit-rotate.timer"
    changed "vh-tarpit-rotate.timer enabled (daily; rotates when the period changes)"; fi
}

modules() {
  local m
  install_file host /etc/modules-load.d/vanityhost.conf 0644 || true
  while read -r m; do
    [[ -n $m && $m != \#* ]] || continue
    if [[ -d /sys/module/$m ]]; then
      unchanged "module $m loaded"
    else
      modprobe "$m" || fail "modprobe $m"
      changed "module $m loaded"
    fi
  done < /etc/modules-load.d/vanityhost.conf
}

persist() { # /etc files, drop-in, unit: as a confirmed install leaves them
  tarpit_files
  install_file host /etc/nftables-isolate.nft 0644 || true
  install_file host /etc/nftables.conf 0755 || true
  if install_file host /etc/systemd/system/nftables.service.d/vanityhost.conf 0644; then
    systemctl daemon-reload
    changed "systemd daemon-reload (nftables.service drop-in)"
  fi
  [[ -z $(systemctl show -p ExecStop --value nftables.service) ]] ||
    fail "nftables.service still has an ExecStop (would flush the ruleset)"
  if [[ $(systemctl is-enabled nftables.service 2>/dev/null || true) == enabled ]]; then
    unchanged "nftables.service enabled"
  else
    systemctl enable nftables.service >/dev/null 2>&1 || fail "systemctl enable nftables"
    changed "nftables.service enabled (loads /etc/nftables.conf at boot)"
  fi
  if [[ $(systemctl is-active nftables.service 2>/dev/null || true) == active ]]; then
    unchanged "nftables.service active"
  else
    # loads /etc/nftables.conf: the same tables that are live now, replaced atomically
    systemctl start nftables.service || fail "systemctl start nftables"
    changed "nftables.service started"
  fi
}

session_warning() { # will the applying session's address still get in after this ruleset?
  vh_session
  [[ $VH_SESSION_KIND == ssh && -n $VH_SESSION_SOURCE ]] || return 0
  local src=$VH_SESSION_SOURCE
  if [[ $VH_ADMIN_HOME_SSH_FALLBACK == 1 && $src == "$VH_ADMIN_HOME_IP" ]]; then
    say "session: SSH from $src = home_ip: admitted by the break-glass rule"
  elif python3 -I -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]) not in ipaddress.ip_network(sys.argv[2]))' "$src" "$VH_WG_NET" 2>/dev/null; then
    say "session: SSH from $src over WireGuard: admitted"
  else
    say "WARNING: new SSH connections from $src are NOT admitted by these rules; without a confirm they roll back in ${TIMEOUT}s"
  fi
}

# Hash the rendered firewall files (without inlining vh-tarpit-rotate's rotating ports file)
# so weekly port rotation doesn't make a subsequent 03-firewall re-run think the rules drifted.
pending_hash() {
  cat "$RENDER/host/etc/nftables.conf" "$RENDER/host/etc/nftables-isolate.nft" | sha256sum | cut -d' ' -f1
}

# Compare live tables against confirmed.list. If ip edge_nat has set tarpit_ports AND its live
# elements match TARPIT_ALL_PORTS in tp_src, canonicalize that set block so weekly port rotation
# doesn't look like drift (manual tampering that disagrees with tp_src still looks like drift).
list_tables_cmp() {
  local raw live want
  raw=$(list_tables)
  if grep -q 'set tarpit_ports {' <<<"$raw"; then
    live=$(nft -j list set ip edge_nat tarpit_ports 2>/dev/null | python3 -I -c 'import json,sys
try:
    e = [x for x in json.load(sys.stdin)["nftables"] if "set" in x][0]["set"].get("elem", [])
    print(" ".join(map(str, sorted(e))))
except Exception: print("")')
    want=$(python3 -I -c 'import re,sys
txt = open(sys.argv[1]).read()
m = re.search(r"define\s+TARPIT_ALL_PORTS\s*=\s*\{([^}]+)\}", txt)
print(" ".join(map(str, sorted(int(x) for x in re.findall(r"\d+", m.group(1))))) if m else "")' "$(tp_src)" 2>/dev/null || true)
    if [[ -n $live && $live == "$want" ]]; then
      awk '
        /^[[:space:]]*set tarpit_ports \{/ { print "\t# set tarpit_ports == tp_src"; skip=1; next }
        skip && /^[[:space:]]*\}/ { skip=0; next }
        !skip { print }
      ' <<<"$raw"
      return
    fi
  fi
  printf '%s\n' "$raw"
}

do_apply() {
  revert_busy
  modules
  build_pending
  local want
  want=$(pending_hash)
  if [[ -f $FW/confirmed.sha256 && -f $FW/confirmed.list && $(cat "$FW/confirmed.sha256") == "$want" ]] &&
     [[ "$(list_tables_cmp)" == "$(cat "$FW/confirmed.list")" ]]; then
    unchanged "live tables = confirmed rules ($want)"
    persist
    phase_done
    return
  fi

  install -d -m 0700 "$FW"
  local t fam name
  (umask 077
   nft -s list ruleset > "$FW/ruleset.before.nft"
   for t in "${TABLES[@]}"; do
     read -r fam name <<<"$t"
     echo "table $fam $name"
     echo "delete table $fam $name"
     nft -s list table "$fam" "$name" 2>/dev/null || true
   done > "$FW/rollback.nft")
  changed "saved $FW/ruleset.before.nft (whole ruleset) and $FW/rollback.nft (the three tables)"
  nft -c -f "$FW/rollback.nft" || fail "the rollback file would not load: refusing to apply"

  # shellcheck disable=SC2016  # $D is expanded by rollback.sh, not here
  revert_arm '  nft -f "$D/rollback.nft"' "$want"
  cp "$WORK/pending.nft" "$FW/pending.nft"
  if ! nft -f "$FW/pending.nft"; then
    revert_disarm
    fail "nft -f failed: the transaction was not applied, rollback cancelled"
  fi
  list_tables_cmp > "$FW/pending.list"
  changed "loaded inet edge, ip edge_nat, bridge isolate (one transaction)"
  session_warning
  say "PENDING: confirm from a NEW SSH session within ${TIMEOUT}s:  sudo $0 -c $CONFIG confirm"
  say "done: $N_CHANGED changed, $N_UNCHANGED unchanged (not confirmed yet)"
}

do_confirm() {
  revert_require_new_session
  revert_cancel
  [[ "$(list_tables_cmp)" == "$(cat "$FW/pending.list")" ]] ||
    fail "live tables differ from the applied ones (changed meanwhile): run apply again"

  build_pending
  [[ $(pending_hash) == "$REV_APPLY_SHA256" ]] ||
    fail "the rendered rules changed since the apply: run apply again"
  persist
  list_tables_cmp > "$FW/confirmed.list"   # as loaded from /etc/nftables.conf by the unit
  cmp -s "$FW/confirmed.list" "$FW/pending.list" ||
    fail "tables loaded from /etc/nftables.conf differ from the applied ones"
  mv -f "$FW/pending.nft" "$FW/confirmed.nft"
  rm -f "$FW/pending.list"
  echo "$REV_APPLY_SHA256" > "$FW/confirmed.sha256"
  revert_finish
  changed "confirmed ($REV_APPLY_SHA256)"
  phase_done
}

do_status() {
  revert_status
  if [[ -f $FW/confirmed.sha256 ]]; then
    say "confirmed: $(cat "$FW/confirmed.sha256")"
    if [[ "$(list_tables_cmp)" == "$(cat "$FW/confirmed.list")" ]]; then
      say "live tables = confirmed"
    else
      say "live tables DIFFER from the confirmed ones (run apply)"
    fi
  elif [[ ! -f $FW/pending.env ]]; then
    say "never confirmed"
  fi
  return 0
}

case $ACTION in
  apply) do_apply ;;
  confirm) do_confirm ;;
  status) do_status ;;
  *) echo "$PHASE: unknown action '$ACTION' (apply, confirm, status)" >&2; exit 2 ;;
esac
