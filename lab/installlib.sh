# SPDX-License-Identifier: MIT OR Apache-2.0
# shellcheck shell=bash
# lab/installlib.sh: install.sh in the lab VM until it is done, as an operator runs it.
# Sourced after LAB=(…/vbox-lab.sh), HERE, indent(). Used by test-m1-acceptance.sh and
# test-backup.sh.
#
#   install_until_done CFG VM_WG LOGPREFIX   sets INSTALL_RC (0 done) and INSTALL_RUNS
#
# Each run is its own SSH session. A run that stops for a confirm (exit 3) keeps its session
# open (the remote command sleeps after install.sh), as the operator keeps theirs: the next
# run, a NEW session over the path the phase switched to (04: the tunnel), confirms while
# the applying one is still open; only then is the old session closed.
# shellcheck disable=SC2034  # INSTALL_RC, INSTALL_RUNS: read by the caller
install_until_done() {
  local cfg=$1 vm_wg=$2 logp=$3 via="" prev="" cur log n t0
  INSTALL_RC=1
  INSTALL_RUNS=0
  for n in 1 2 3 4 5 6; do
    INSTALL_RUNS=$n
    echo "    -- run $n${via:+ (over the tunnel, $via)}"
    if [[ -n $via ]]; then
      "$HERE/route-guard.sh" "$via" >/dev/null || { echo "    route-guard refused $via"; INSTALL_RC=1; break; }
      t0=$SECONDS
      until timeout 3 bash -c "</dev/tcp/$via/22" 2>/dev/null; do
        [[ $((SECONDS - t0)) -lt 90 ]] || { echo "    no SSH over the tunnel"; INSTALL_RC=1; break 2; }
        sleep 3
      done
    fi
    log=$logp-run$n.log
    : > "$log"
    VH_LAB_VIA=$via "${LAB[@]}" run bash -c "./install.sh -c $cfg; echo INSTALL_RC=\$?; sleep 900" > "$log" 2>&1 &
    cur=$!
    for _ in $(seq 900); do grep -q '^INSTALL_RC=' "$log" && break; kill -0 "$cur" 2>/dev/null || break; sleep 2; done
    INSTALL_RC=$(sed -n 's/^INSTALL_RC=//p' "$log"); INSTALL_RC=${INSTALL_RC:-1}
    grep -E '^install\.sh: |  FAIL  |  done: ' "$log" | indent
    if [[ -n $prev ]]; then kill "$prev" 2>/dev/null || true; wait "$prev" 2>/dev/null || true; fi
    prev=$cur
    case $INSTALL_RC in
      0) break ;;
      3) if grep -q 'OVER THE WIREGUARD TUNNEL' "$log"; then via=$vm_wg; else via=""; fi ;;
      *) break ;;
    esac
  done
  if [[ -n $prev ]]; then kill "$prev" 2>/dev/null || true; wait "$prev" 2>/dev/null || true; fi
}
